"""Versioned additive migrations for the v0.4 SQLite/PostgreSQL schema."""
from sqlalchemy import func, inspect, text, select, update


def migrate(connection, metadata):
    from app.rag import tables  # register additive knowledge tables before create_all
    if connection.dialect.name == "postgresql":
        connection.execute(text("SELECT pg_advisory_xact_lock(72419421)"))
    metadata.create_all(connection)
    connection.execute(text(
        "CREATE TABLE IF NOT EXISTS schema_migrations "
        "(version VARCHAR(32) PRIMARY KEY, applied_at VARCHAR(40) NOT NULL)"
    ))
    additions = {
        "investigations": {"case_number": "INTEGER", "name": "VARCHAR(160)", "severity": "VARCHAR(20)",
                           "attempt_count": "INTEGER NOT NULL DEFAULT 0", "next_retry_at": "TIMESTAMP WITH TIME ZONE" if connection.dialect.name == "postgresql" else "TIMESTAMP",
                           "checkpoint": "JSON"},
        "datasets": {"sha256": "VARCHAR(64)", "metadata_json": "JSON"},
        "events": {"log_source": "VARCHAR(20)", "normalized": "JSON", "source_ip": "VARCHAR(45)",
                   "dest_ip": "VARCHAR(45)", "process_guid": "VARCHAR(128)"},
    }
    for table, columns in additions.items():
        existing = {column["name"] for column in inspect(connection).get_columns(table)}
        for name, sql_type in columns.items():
            if name not in existing:
                connection.execute(text(f"ALTER TABLE {table} ADD COLUMN {name} {sql_type}"))
    for table, columns in {"datasets": ["sha256"], "events": ["source_ip", "dest_ip", "process_guid"]}.items():
        for name in columns:
            connection.execute(text(f"CREATE INDEX IF NOT EXISTS ix_{table}_{name} ON {table} ({name})"))
    from app.common import iso, suggested_name, utcnow
    # Legacy open states remain in the audit trail. Only the current status is normalized.
    connection.execute(text("UPDATE alerts SET status='new' WHERE status IN ('acknowledged', 'investigating')"))
    jobs, files = metadata.tables["investigations"], metadata.tables["datasets"]
    number = connection.scalar(select(func.max(jobs.c.case_number))) or 0
    while True:
        legacy = connection.execute(select(jobs.c.id, jobs.c.request).where(jobs.c.case_number.is_(None))
                                    .order_by(jobs.c.created_at, jobs.c.id).limit(500)).all()
        if not legacy:
            break
        for identifier, request in legacy:
            scope = request or {}
            dataset_id = scope.get("dataset_id") or next(iter(scope.get("dataset_ids") or []), None)
            filename = connection.scalar(select(files.c.filename).where(files.c.id == dataset_id)) if dataset_id else None
            # PostgreSQL JSON operators reject escaped NULs in legacy evidence.
            # Decode one report at a time in Python during the one-time backfill.
            result = connection.scalar(select(jobs.c.result).where(jobs.c.id == identifier)) or {}
            number += 1
            connection.execute(update(jobs).where(jobs.c.id == identifier).values(
                case_number=number, name=suggested_name(scope, filename), severity=result.get("risk", {}).get("severity")))
    connection.execute(text("CREATE UNIQUE INDEX IF NOT EXISTS ix_investigations_case_number ON investigations (case_number)"))
    connection.execute(text("CREATE INDEX IF NOT EXISTS ix_investigations_queue ON investigations (status, next_retry_at, created_at)"))
    if not connection.scalar(text("SELECT version FROM schema_migrations WHERE version='0003_resilient_jobs'")):
        connection.execute(text("INSERT INTO schema_migrations (version, applied_at) VALUES (:version, :at)"),
                           {"version": "0003_resilient_jobs", "at": iso(utcnow())})
    if not connection.scalar(text("SELECT version FROM schema_migrations WHERE version='0002_multisource'")):
        from app.ingestion.normalize import normalize_sysmon
        events, datasets = metadata.tables["events"], metadata.tables["datasets"]
        while True:
            rows = connection.execute(select(events.c.id, events.c.raw).join(datasets, events.c.dataset_id == datasets.c.id)
                                      .where(events.c.normalized.is_(None), datasets.c.source == "sysmon").limit(500)).all()
            if not rows:
                break
            for identifier, raw in rows:
                try:
                    normalized = normalize_sysmon(raw)
                except ValueError:
                    # Legacy JSONL allowed arbitrary optional fields; retain raw evidence unchanged.
                    normalized = {}
                connection.execute(update(events).where(events.c.id == identifier).values(
                    normalized=normalized, source_ip=normalized.get("source_ip"),
                    dest_ip=normalized.get("dest_ip"), process_guid=normalized.get("process_guid")))
        connection.execute(text(
            "INSERT INTO schema_migrations (version, applied_at) VALUES (:version, :at)"
        ), {"version": "0002_multisource", "at": iso(utcnow())})
