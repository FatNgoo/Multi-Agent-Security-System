"""Administrative CLI. All network access to sources/weights is explicit."""

import argparse
import json
import sys
from pathlib import Path

from app.config import settings
from app.db.database import SessionLocal, init_db
from app.rag.ingestion.publish import build, package_bm25, rollback
from app.rag.ingestion.sources import read_lock, registry, sync
from app.rag.repository import active_snapshot
from app.rag.schemas import Search
from app.rag.service import KnowledgeService, status


def main():
    parser = argparse.ArgumentParser(prog="python -m app.rag.cli")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("sources").add_argument("action", choices=["list"])
    fetch = commands.add_parser("sync")
    choice = fetch.add_mutually_exclusive_group(required=True)
    choice.add_argument("--source", action="append")
    choice.add_argument("--all-enabled", action="store_true")
    fetch.add_argument("--resolve", action="store_true")
    fetch.add_argument("--allow-network", action="store_true")
    model = commands.add_parser("model")
    model.add_argument("action", choices=["prepare"])
    model.add_argument("--allow-network", action="store_true")
    model.add_argument("--reranker", action="store_true")
    for name in ("ingest", "rebuild"):
        cmd = commands.add_parser(name)
        cmd.add_argument("--mode", choices=["bm25", "hybrid"], default="bm25")
        cmd.add_argument("--dry-run", action="store_true")
        cmd.add_argument("--from-starter", action="store_true", help="Index the bundled knowledge corpus")
    commands.add_parser("rollback").add_argument("--snapshot-id", required=True)
    commands.add_parser("package-bm25").add_argument("--output", type=Path, required=True)
    commands.add_parser("status")
    search = commands.add_parser("search")
    search.add_argument("--query", required=True)
    search.add_argument("--mode", choices=["legacy", "bm25", "dense", "hybrid", "hybrid_rerank"])
    search.add_argument("--top-k", type=int, default=5)
    search.add_argument("--snapshot-id")
    args = parser.parse_args()
    if args.command == "sources":
        result = {"registry": registry(), "lock": read_lock()}
    elif args.command == "package-bm25":
        result = package_bm25(args.output)
    elif args.command == "sync":
        ids = args.source or [k for k, v in registry().items() if v["enabled"]]
        result = sync(ids, args.resolve, args.allow_network)
    elif args.command == "model":
        from app.rag.retrieval.dense import DenseIndex, model_path, prepare, reranker

        name = settings.rag_rerank_model if args.reranker else settings.rag_embedding_model
        rev = settings.rag_rerank_revision if args.reranker else settings.rag_embedding_revision
        result = prepare(name, rev, args.allow_network)
        if args.reranker:
            reranker(model_path(name, rev))
        else:
            model = DenseIndex.configured()
            if len(model.encode(["reference"], query=True)[0]) != model.dim:
                raise ValueError("embedding_dimension_mismatch")
            result["signature"] = model.signature
    else:
        if not getattr(args, "dry_run", False):
            init_db()
        if args.command in {"ingest", "rebuild"}:
            result = build(args.mode, args.dry_run, rebuild=args.command == "rebuild",
                           from_starter=args.from_starter)
        elif args.command == "rollback":
            result = rollback(args.snapshot_id)
        elif args.command == "status":
            result = status()
        else:
            with SessionLocal() as db:
                identifier = args.snapshot_id or active_snapshot(db)
            result = KnowledgeService().search(
                Search(query=args.query, mode=args.mode, top_k=args.top_k), identifier
            )
    print(json.dumps(result, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print(
            json.dumps(
                {
                    "status": "error",
                    "code": type(exc).__name__,
                    "reason": str(exc)[:250] if isinstance(exc, (KeyError, ValueError)) else "command_failed",
                }
            ),
            file=sys.stderr,
        )
        sys.exit(1)
