"""Build derived indexes before switching the active SQL pointer in a short transaction."""

import gzip
import json
import re
import time
from collections import Counter
from contextlib import contextmanager
from uuid import UUID, uuid4, uuid5

import yaml
from filelock import FileLock
from sqlalchemy import insert, select, text, update

from app.config import settings
from app.db.database import SessionLocal, engine
from app.rag import tables as t
from app.rag.ingestion.parsers import parse
from app.rag.ingestion.sources import BUNDLE, PARSER_VERSION, atomic_write, inside, read_lock, registry, save_json, utc_now
from app.rag.repository import active_snapshot
from app.rag.schemas import Link, Record, digest

CHUNKER = "section-window-2"
NAMESPACE = UUID("bc5029b1-b8cc-46bb-a631-4307532bda19")


def chunk_record(record, tokenizer=None):
    title = record.title + " [" + record.native_id + "]"
    body = record.body
    if tokenizer:
        offsets = tokenizer(
            body, add_special_tokens=False, return_offsets_mapping=True, truncation=False, verbose=False
        )["offset_mapping"]
        width = min(500, tokenizer.model_max_length, 512) - len(tokenizer.encode(title)) - 6
    else:
        offsets = [m.span() for m in re.finditer(r"\S+", body)]
        width = 480
    if width < 80 or not offsets:
        raise ValueError("invalid_chunk_window")
    start = 0
    while start < len(offsets):
        end = min(start + width, len(offsets))
        excerpt = body[offsets[start][0] : offsets[end - 1][1]]
        content = title + "\n" + excerpt
        ordinal = start // (width - 64)
        sha = digest(content.encode())
        yield {
            "id": str(uuid5(NAMESPACE, f"{record.version_id}/{CHUNKER}/{ordinal}/{sha}")),
            "version_id": record.version_id,
            "ordinal": ordinal,
            "section": record.provenance.locator,
            "text": content,
            "text_sha256": sha,
            "token_count": len(tokenizer.encode(content)) if tokenizer else len(content.split()),
        }
        if end == len(offsets):
            break
        start = end - 64


def collect():
    records, relations, manifest = {}, [], {}
    locked = read_lock()["sources"]
    for identifier, src in registry().items():
        if not src["enabled"]:
            continue
        entry = locked.get(identifier, {})
        if (
            entry.get("parser_version") != PARSER_VERSION
            or entry.get("license") != src.get("license")
            or entry.get("canonical_url") != src["url"]
            or entry.get("parser") != src["parser"]
            or set(entry.get("files", {})) != set(src["files"])
        ):
            raise ValueError("missing_or_stale_lock: " + identifier)
        count = 0
        for name, item in entry["files"].items():
            raw = inside(settings.rag_knowledge_dir / "raw", item["sha256"]).read_bytes()
            if digest(raw) != item["sha256"]:
                raise ValueError("snapshot_hash_mismatch: " + name)
            for obj in parse(src, entry, name, raw):
                if isinstance(obj, Link):
                    relations.append(obj)
                elif obj.active and obj.review_status != "quarantined":
                    if obj.document_id in records:
                        raise ValueError("duplicate_document: " + obj.document_id)
                    records[obj.document_id] = obj
                    count += 1
        if not count:
            raise ValueError("empty_enabled_source: " + identifier)
        required = {
            "sysmon_docs": {"event-1", "event-3", "event-11", "event-12", "event-13", "event-14"},
            "zeek_docs": {
                s + suffix for s in ("conn", "dns", "http", "ssl") for suffix in (".log", ".fields")
            },
            "mitre_enterprise": {"T1547.001", "T1053.005", "T1543.003", "T1071.001", "T1071.004"},
            "windows_artifacts": {
                "WindowsRunKeys",
                "WindowsStartupFolders",
                "WindowsScheduledTasks",
                "WindowsServices",
            },
        }
        if any(identifier + ":" + native not in records for native in required.get(identifier, set())):
            raise ValueError("incomplete_primary_source: " + identifier)
        manifest[identifier] = entry
    for item in yaml.safe_load((BUNDLE / "curated/links.yaml").read_bytes()):
        if item["from_id"] in records and item["to_id"] in records:
            relations.append(Link.model_validate(item))
    if not records:
        raise ValueError("empty_manifest")
    return records, relations, manifest


STARTER = BUNDLE / "starter-bm25.json.gz"


def package_bm25(path):
    """Pack normalized records from verified sources that reproduce the active snapshot."""
    records, links, manifest = collect()
    with SessionLocal() as db:
        expected = active_snapshot(db)
    if not expected:
        raise ValueError("no_active_snapshot")
    corpus = records, links, manifest
    _build("bm25", True, False, None, time.monotonic(), None, corpus, expected)
    data = {"format": 1, "snapshot_id": expected, "manifest": manifest,
            "records": [r.model_dump(mode="json") for r in records.values()],
            "links": [link.model_dump() for link in links]}
    raw = json.dumps(data, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()
    atomic_write(path, gzip.compress(raw, mtime=0))
    return {"snapshot_id": expected, "documents": len(records), "bytes": path.stat().st_size}


def load_starter():
    with gzip.open(STARTER, "rt", encoding="utf-8") as stream:
        data = json.load(stream)
    if data["format"] != 1 or not re.fullmatch(r"[a-f0-9]{64}", data["snapshot_id"]):
        raise ValueError("invalid_starter_format")
    records = [Record.model_validate(row) for row in data["records"]]
    links = [Link.model_validate(row) for row in data["links"]]
    return ({r.document_id: r for r in records}, links, data["manifest"]), data["snapshot_id"]


@contextmanager
def publisher(wait=False):
    root = settings.rag_knowledge_dir
    root.mkdir(parents=True, exist_ok=True)
    with FileLock(str(root / "publisher.lock"), timeout=-1 if wait else 1), engine.connect() as conn:
        pg = conn.dialect.name == "postgresql"
        if pg:
            if wait:
                conn.execute(text("SELECT pg_advisory_lock(72419423)"))
            elif not conn.scalar(text("SELECT pg_try_advisory_lock(72419423)")):
                raise RuntimeError("publisher_busy")
        try:
            yield
        finally:
            if pg:
                conn.execute(text("SELECT pg_advisory_unlock(72419423)"))


def set_active(db, identifier):
    if not db.scalar(
        select(t.snapshots.c.id).where(t.snapshots.c.id == identifier, t.snapshots.c.status == "ready")
    ):
        raise ValueError("snapshot_not_ready")
    if not db.execute(update(t.active).where(t.active.c.slot == 1).values(snapshot_id=identifier)).rowcount:
        db.execute(insert(t.active).values(slot=1, snapshot_id=identifier))


def rollback(identifier):
    with publisher(), SessionLocal.begin() as db:
        set_active(db, identifier)
    return {"active_snapshot": identifier}


def add_missing(db, table, rows):
    existing = set(db.scalars(select(table.c.id)))
    missing = [r for r in rows if r["id"] not in existing]
    if missing:
        db.execute(insert(table), missing)


def discard_failed_staging(build_id):
    with SessionLocal() as db:
        name = db.scalar(select(t.builds.c.collection).where(t.builds.c.id == build_id))
        if not name or db.scalar(select(t.snapshots.c.id).where(t.snapshots.c.collection == name)):
            return "none"
    from app.rag.retrieval.dense import vector_client

    try:
        client = vector_client(settings.rag_qdrant_url, settings.rag_knowledge_dir)
        if client.collection_exists(name):
            client.delete_collection(name)
        return "cleared"
    except Exception:
        return "requires_review"


def starter_input(mode, started):
    corpus, expected = load_starter()
    if mode == "hybrid":
        # The packaged checksum identifies the lexical snapshot, before model-specific chunking.
        _build("bm25", True, False, None, started, None, corpus, expected)
        return corpus, None
    return corpus, expected


def build(mode="bm25", dry_run=False, rebuild=False, dense=None, *, seed_if_empty=False, from_starter=False):
    started = time.monotonic()
    if dry_run:
        inputs = starter_input(mode, started) if from_starter else (None, None)
        return _build(mode, True, rebuild, dense, started, None, *inputs)
    with publisher(wait=seed_if_empty):
        corpus = expected = None
        if seed_if_empty:
            with SessionLocal() as db:
                if current := active_snapshot(db):
                    return {"snapshot_id": current, "reused": True}
        if seed_if_empty or from_starter:
            corpus, expected = starter_input(mode, started)
        build_id = uuid4().hex
        with SessionLocal.begin() as db:
            db.execute(insert(t.builds).values(id=build_id, started_at=utc_now(), status="staging"))
        try:
            summary = _build(mode, dry_run, rebuild, dense, started, build_id, corpus, expected)
        except Exception as exc:
            reason = str(exc).partition(":")[0]
            failure = {
                "status": "failed",
                "at": utc_now(),
                "error": type(exc).__name__,
                "staging_cleanup": discard_failed_staging(build_id),
                "reason": reason if re.fullmatch("[a-z_]{1,64}", reason) else "build_failed",
            }
            with SessionLocal.begin() as db:
                db.execute(
                    update(t.builds)
                    .where(t.builds.c.id == build_id)
                    .values(status="failed", finished_at=utc_now(), details=failure)
                )
            save_json(settings.rag_knowledge_dir / "last-build.json", failure)
            raise
        save_json(settings.rag_knowledge_dir / "last-build.json", summary)
        return summary


def _build(mode, dry_run, rebuild, dense, started, build_id, corpus=None, expected=None):
    records, relations, manifest = corpus if corpus is not None else collect()
    if mode == "hybrid" and dense is None:
        from app.rag.retrieval.dense import DenseIndex

        dense = DenseIndex.configured()
    signature = dense.signature if dense else None
    sets, rows, chunked = [], [], 0
    with SessionLocal() as db:
        prior_sets = (
            {} if dry_run else dict(db.execute(select(t.chunk_sets.c.id, t.chunk_sets.c.chunk_ids)).all())
        )
        for rec in records.values():
            set_id = digest([rec.version_id, CHUNKER, signature])
            if set_id in prior_sets:
                batch = [
                    dict(c)
                    for c in db.execute(
                        select(t.chunks)
                        .where(t.chunks.c.id.in_(prior_sets[set_id]))
                        .order_by(t.chunks.c.ordinal)
                    ).mappings()
                ]
            else:
                batch = list(chunk_record(rec, dense.tokenizer if dense else None))
                chunked += 1
                sets.append(
                    {"id": set_id, "version_id": rec.version_id, "chunk_ids": [c["id"] for c in batch]}
                )
            rows.extend((rec, c) for c in batch)
    identifier = digest(
        [
            CHUNKER,
            PARSER_VERSION,
            sorted(c["id"] for _, c in rows),
            signature,
            [r.model_dump() for r in relations],
            manifest,
        ]
    )
    if expected is not None and identifier != expected:
        raise ValueError("starter_snapshot_mismatch")
    if rebuild:  # New physical collection even for a damaged existing index.
        identifier = digest([identifier, uuid4().hex])
    counts = {
        "documents": len(records),
        "chunks": len(rows),
        "links": len(relations),
        "sources": dict(Counter(r.provenance.source_id for r in records.values())),
    }
    summary = {
        "snapshot_id": identifier,
        "mode": mode,
        "counts": counts,
        "embedded": 0,
        "documents_chunked": chunked,
        "dry_run": dry_run,
    }
    if dry_run:
        return summary
    with SessionLocal.begin() as db:
        if db.scalar(select(t.snapshots.c.id).where(t.snapshots.c.id == identifier)):
            if dense:
                collection = db.scalar(select(t.snapshots.c.collection).where(t.snapshots.c.id == identifier))
                dense.verify(collection, [c["id"] for _, c in rows])
            add_missing(db, t.chunk_sets, sets)
            set_active(db, identifier)
            summary.update(reused=True, duration_ms=round((time.monotonic() - started) * 1000))
            db.execute(
                update(t.builds)
                .where(t.builds.c.id == build_id)
                .values(status="ready", snapshot_id=identifier, finished_at=utc_now(), details=summary)
            )
            return summary
    collection = collection_name(identifier) + "_" + uuid4().hex[:8] if dense else None
    if dense:
        with SessionLocal.begin() as db:
            db.execute(
                update(t.builds)
                .where(t.builds.c.id == build_id)
                .values(snapshot_id=identifier, collection=collection)
            )
        summary["embedded"] = dense.build(collection, rows)
    with SessionLocal.begin() as db:
        add_missing(db, t.sources, [{"id": s} for s in manifest])
        add_missing(
            db,
            t.documents,
            [
                {"id": k, "source_id": r.provenance.source_id, "native_id": r.native_id}
                for k, r in records.items()
            ],
        )
        add_missing(
            db,
            t.versions,
            [
                {"id": r.version_id, "document_id": k, "record": r.model_dump(mode="json")}
                for k, r in records.items()
            ],
        )
        add_missing(db, t.chunks, [c for _, c in rows])
        add_missing(db, t.chunk_sets, sets)
        db.execute(
            insert(t.snapshots).values(
                id=identifier,
                status="ready",
                manifest=manifest,
                signature=signature,
                counts=counts,
                collection=collection,
                created_at=utc_now(),
            )
        )
        db.execute(insert(t.members), [{"snapshot_id": identifier, "chunk_id": c["id"]} for _, c in rows])
        if relations:
            db.execute(
                insert(t.links),
                [
                    {"snapshot_id": identifier, "id": digest(r.model_dump()), "data": r.model_dump()}
                    for r in relations
                ],
            )
        set_active(db, identifier)
        summary.update(reused=False, duration_ms=round((time.monotonic() - started) * 1000))
        db.execute(
            update(t.builds)
            .where(t.builds.c.id == build_id)
            .values(status="ready", snapshot_id=identifier, finished_at=utc_now(), details=summary)
        )
    return summary


def collection_name(identifier):
    return "security_kb_" + settings.deployment_environment + "_" + identifier[:24]
