import copy
import re
import json
import math
from contextlib import asynccontextmanager
from typing import Literal
from uuid import uuid4
from fastapi import Depends, FastAPI, File, Form, HTTPException, Query, Response, UploadFile
from fastapi.responses import PlainTextResponse, JSONResponse
from pydantic import AwareDatetime
from sqlalchemy import String, cast, select, func, text, insert, or_, case
from app.config import settings
from app.common import case_code, configure_logging, iso, utc, utcnow
from app.ingestion.upload import LogImport
from app.db.database import SessionLocal, init_db, engine
from app.db.models import Dataset, Event, event_source, Investigation, Finding, Alert, AuditEntry
from app.schemas.investigation import CaseRename, InvestigationRequest, InvestigationResponse
from app.schemas.domain import AlertUpdate, CaseRiskReview, ReviewUpdate
from app.services.alerts import handling_options, sync_alert
from app.services.investigations import create_job, wait_for_job, JobWorker, SUCCESS
from app.services.finding_text import finding_for_display
from app.services.reports import markdown_report
from app.services.overview import overview
from app.tools.shared import SharedTools, serialize_event
from app.services.risk import SEVERITY_ORDER
from app.tools.attack import lookup, CORPUS_VERSION
from app.rag.api import router as knowledge_router

configure_logging()


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    if settings.rag_enabled and settings.rag_seed_on_startup:
        from app.rag.ingestion.publish import build
        build(seed_if_empty=True)
    current_worker = JobWorker()
    current_worker.start()
    yield
    current_worker.stop()


app = FastAPI(title="Persistence and C2 Investigation", version="1.0.0", lifespan=lifespan)
app.include_router(knowledge_router)


@app.get("/health")
def health():
    with SessionLocal() as db:
        db.execute(text("SELECT 1"))
    return {"status": "healthy", "environment": settings.deployment_environment,
            "mode": settings.agent_mode, "database": engine.dialect.name,
            "worker_enabled": settings.worker_enabled, "knowledge_version": CORPUS_VERSION}


LogSource = Literal["auto", "sysmon", "zeek_conn", "zeek_dns", "zeek_http", "zeek_other", "zeek_combined", "windows_event", "web_access"]


def matching_import(db, upload, source):
    rows = db.execute(select(Dataset.id, Dataset.metadata_json)
                      .where(Dataset.sha256 == upload.sha256, Dataset.source == source)
                      .order_by(Dataset.created_at, Dataset.id))
    return next((identifier for identifier, meta in rows if (meta or {}).get("field_map", {}) == upload.mapping), None)


@app.post("/api/v1/logs/preview")
def preview_log(file: UploadFile = File(...), source_type: LogSource = Form("auto"), field_map: str = Form("")):
    upload = LogImport(file, source_type, field_map)
    source, count, meta = upload.summarize()
    sha256 = upload.sha256
    with SessionLocal() as db:
        duplicate = matching_import(db, upload, source)
    return {"filename": upload.filename, "source": source, "records": count, "sha256": sha256,
            "source_counts": meta["source_counts"], "missing_timezone": meta["missing_timezone"], "untimed_zeek": meta["untimed_zeek"],
            "start_time": meta["start_time"], "end_time": meta["end_time"], "duplicate_of": duplicate}


@app.post("/api/v1/logs/upload", status_code=201)
def upload_log(file: UploadFile = File(...), source_type: LogSource = Form("auto"),
               reuse_existing: bool = Form(False), field_map: str = Form("")):
    upload = LogImport(file, source_type, field_map)
    source_type, count, metadata = upload.summarize()
    filename, sha256 = upload.filename, upload.sha256
    identifier = str(uuid4())
    with SessionLocal.begin() as db:
        if reuse_existing:
            if db.bind.dialect.name == "postgresql":
                db.execute(text("SELECT pg_advisory_xact_lock(:key)"), {"key": int(sha256[:15], 16)})
            else:
                db.execute(text("BEGIN IMMEDIATE"))
        duplicate = matching_import(db, upload, source_type)
        if reuse_existing and duplicate:
            return {"dataset_id": duplicate, "filename": filename, "source": source_type, "status": "reused",
                    "imported_records": 0, "sha256": sha256, "metadata": metadata}
        metadata["duplicate_of"] = duplicate
        db.add(Dataset(id=identifier, filename=filename[:255], source=source_type, total_records=count,
                       created_at=utcnow(), sha256=sha256, metadata_json=metadata))
        db.flush()
        batch = []
        for idx, ts, host, eid, description, normalized, raw, source in upload.rows():
            batch.append(dict(id=str(uuid4()), dataset_id=identifier, record_index=idx, timestamp=ts,
                              host=host, event_id=eid, description=description, raw=raw, normalized=normalized,
                              log_source=source, source_ip=normalized.get("source_ip"), dest_ip=normalized.get("dest_ip"),
                              process_guid=normalized.get("process_guid")))
            if len(batch) == 250:
                db.execute(insert(Event), batch)
                batch.clear()
        if batch:
            db.execute(insert(Event), batch)
    return {"dataset_id": identifier, "filename": filename, "source": source_type,
            "imported_records": count, "status": "completed", "sha256": sha256, "metadata": metadata}


def time_range(start_time: AwareDatetime | None = None, end_time: AwareDatetime | None = None):
    if (start_time is None) != (end_time is None):
        raise HTTPException(422, "Cần cả thời điểm bắt đầu và kết thúc.")
    if start_time is None:
        return None
    if start_time > end_time:
        raise HTTPException(422, "Thời điểm bắt đầu phải trước hoặc bằng thời điểm kết thúc.")
    return utc(start_time), utc(end_time)


def between(column, window):
    return [column.between(*window)] if window else []


@app.get("/api/v1/datasets")
def datasets(response: Response, limit: int = Query(200, ge=1, le=1000), offset: int = Query(0, ge=0),
             ids: list[str] | None = Query(None, max_length=20), window=Depends(time_range),
             q: str = Query("", max_length=255), source: str | None = Query(None, max_length=32)):
    with SessionLocal() as db:
        criteria = between(Dataset.created_at, window)
        if ids:
            criteria.append(Dataset.id.in_(ids))
        if term := q.strip():
            criteria.append(or_(Dataset.filename.icontains(term, autoescape=True),
                                Dataset.id.icontains(term, autoescape=True),
                                cast(Dataset.metadata_json, String).icontains(term, autoescape=True)))
        if source:
            criteria.append(or_(Dataset.source == source, Dataset.metadata_json["source_counts"][source].as_integer() > 0))
        response.headers["X-Total-Count"] = str(db.scalar(select(func.count()).select_from(Dataset).where(*criteria)))
        rows = db.scalars(select(Dataset).where(*criteria).order_by(Dataset.created_at.desc(), Dataset.id).offset(offset).limit(limit)).all()
        return [{"dataset_id": d.id, "filename": d.filename, "source": d.source, "total_records": d.total_records,
                 "created_at": iso(d.created_at), "sha256": d.sha256, "metadata": d.metadata_json or {}} for d in rows]


@app.get("/api/v1/events")
def events(response: Response, dataset_id: str, start_time: AwareDatetime, end_time: AwareDatetime,
           host: str | None = None, ip: str | None = None,
           limit: int = Query(100, ge=1, le=1000), offset: int = Query(0, ge=0)):
    try:
        request = InvestigationRequest(dataset_id=dataset_id, host=host, ip=ip, start_time=start_time, end_time=end_time)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
    tools = SharedTools(request)
    with SessionLocal() as db:
        if db.get(Dataset, dataset_id) is None:
            raise HTTPException(404, "Dataset not found")
        query = select(Event, event_source).join(Dataset).where(*tools.conditions())
        total = db.scalar(select(func.count()).select_from(query.subquery()))
        response.headers["X-Total-Count"] = str(total)
        response.headers["X-Has-More"] = str(offset + limit < total).lower()
        rows = db.execute(query.order_by(Event.timestamp, Event.record_index).offset(offset).limit(limit)).all()
        return [serialize_event(e, source) for e, source in rows]


@app.get("/api/v1/evidence/{evidence_id}")
def evidence(evidence_id: str):
    with SessionLocal() as db:
        row = db.execute(select(Event, event_source).join(Dataset).where(Event.id == evidence_id)).first()
        if row is None:
            raise HTTPException(404, "Evidence not found")
        return serialize_event(*row)


def _create(request):
    try:
        return create_job(request)
    except LookupError as exc:
        raise HTTPException(404, str(exc)) from exc
    except OverflowError as exc:
        raise HTTPException(429, str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc


def _job(db, identifier, lock=False):
    if lock and db.bind.dialect.name == "sqlite":
        db.execute(text("BEGIN IMMEDIATE"))
    query = select(Investigation).where(Investigation.id == identifier)
    row = db.scalar(query.with_for_update() if lock else query)
    if row is None:
        raise HTTPException(404, "Investigation not found")
    return row


def case_identity(job):
    return {"name": job.name, "case_code": case_code(job.case_number)}


def named_result(job):
    if not job.result:
        return None
    result = {**job.result, **case_identity(job), "status": job.status}
    if "findings" in result:
        result["findings"] = [finding_for_display(item) for item in result["findings"]]
    return result


@app.post("/api/v1/investigate", response_model=InvestigationResponse)
def investigate(request: InvestigationRequest):
    identifier = _create(request)
    if wait_for_job(identifier) == "pending":
        return JSONResponse(status_code=202, content={"investigation_id": identifier, "status": "pending"})
    with SessionLocal() as db:
        job = _job(db, identifier)
        if job.status not in SUCCESS:
            raise HTTPException(504 if job.status == "timed_out" else 502,
                                {"investigation_id": identifier, "status": job.status, "error": job.error})
        return named_result(job)


@app.post("/api/v1/investigations", status_code=202)
def enqueue(request: InvestigationRequest):
    return {"investigation_id": _create(request), "status": "queued"}


@app.get("/api/v1/investigations")
def history(response: Response, limit: int = Query(50, ge=1, le=200), offset: int = Query(0, ge=0),
            sort: Literal["recent", "severity"] = "recent",
            q: str = Query("", max_length=255), status: str | None = None, window=Depends(time_range)):
    primary = func.coalesce(Investigation.request["dataset_id"].as_string(),
                            Investigation.request["dataset_ids"][0].as_string())
    query = select(Investigation.id, Investigation.case_number, Investigation.name, Investigation.created_at,
                   Investigation.status, Investigation.progress, Investigation.request,
                   Investigation.severity,
                   Dataset.filename).outerjoin(Dataset, Dataset.id == primary).where(*between(Investigation.created_at, window))
    if status:
        query = query.where(Investigation.status == status)
    if term := q.strip():
        columns = (Investigation.name, Investigation.id, Dataset.filename,
                   Investigation.request["host"].as_string(), Investigation.request["ip"].as_string())
        conditions = [col.icontains(term, autoescape=True) for col in columns]
        if match := re.fullmatch(r"(?:DT-)?(\d{1,12})", term, re.IGNORECASE):
            conditions.append(Investigation.case_number == int(match[1]))
        query = query.where(or_(*conditions))
    with SessionLocal() as db:
        response.headers["X-Total-Count"] = str(db.scalar(select(func.count()).select_from(query.subquery())))
        if sort == "severity":
            query = query.order_by(case(SEVERITY_ORDER, value=Investigation.severity, else_=-2).desc())
        rows = db.execute(query.order_by(Investigation.created_at.desc(), Investigation.id).offset(offset).limit(limit))
        return [{"investigation_id": r.id, "case_code": case_code(r.case_number), "name": r.name,
                 "filename": r.filename, "status": r.status, "progress": r.progress,
                 "created_at": iso(r.created_at), "severity": r.severity, "scope": r.request} for r in rows]


@app.patch("/api/v1/investigations/{identifier}")
def rename_investigation(identifier: str, request: CaseRename):
    with SessionLocal.begin() as db:
        job = _job(db, identifier, lock=True)
        job.name = request.name
        return case_identity(job)


@app.get("/api/v1/investigations/{identifier}")
def job_status(identifier: str):
    with SessionLocal() as db:
        job = _job(db, identifier)
        return {**case_identity(job), "scope": job.request, "investigation_id": job.id, "status": job.status, "progress": job.progress,
                "created_at": iso(job.created_at), "started_at": iso(job.started_at), "finished_at": iso(job.finished_at),
                "error": job.error, "config": job.config_snapshot, "result": named_result(job),
                "attempt_count": job.attempt_count, "next_retry_at": iso(job.next_retry_at)}


@app.post("/api/v1/investigations/{identifier}/cancel")
def cancel(identifier: str):
    with SessionLocal.begin() as db:
        job = _job(db, identifier, lock=True)
        if job.status in {"queued", "running"}:
            job.status, job.progress, job.finished_at, job.lease_until = "cancelled", "cancelled", utcnow(), None
            if job.result:
                job.result = {**job.result, "status": "cancelled",
                              "publication": {"detection": "complete", "enrichment": "interrupted"}}
        return {"investigation_id": identifier, "status": job.status}


@app.get("/api/v1/investigations/{identifier}/report")
def export_report(identifier: str, format: Literal["json", "markdown"] = "json"):
    with SessionLocal() as db:
        job = _job(db, identifier)
        if not job.result:
            raise HTTPException(409, "Investigation result is not ready")
        if format == "markdown":
            return PlainTextResponse(markdown_report(named_result(job)), media_type="text/markdown",
                                     headers={"Content-Disposition": f'attachment; filename="{case_code(job.case_number) or identifier}.md"'})
        return named_result(job)


def alert_entries(level: list[str] | None = Query(None), confidence: list[str] | None = Query(None),
                  q: str = Query("", max_length=255), status: str | None = None, alert_id: str | None = Query(None, max_length=36),
                  scope: Literal["issued", "monitor", "unalerted"] = "issued", window=Depends(time_range)):
    severity = func.coalesce(Alert.severity, Investigation.severity)
    recorded_at = func.coalesce(Alert.created_at, Investigation.finished_at, Investigation.created_at)
    query = select(
        Alert.id.label("alert_id"), Investigation.id.label("investigation_id"), Investigation.name,
        Investigation.case_number, severity.label("severity"), Alert.confidence,
        func.coalesce(Alert.status, "not_issued").label("status"), Alert.detected_at,
        Alert.created_at.label("alert_created_at"), recorded_at.label("recorded_at"), Investigation.finished_at,
        Alert.acknowledged_at, Alert.detection_to_alert_ms, Alert.history,
    ).select_from(Investigation).join(Alert, Alert.investigation_id == Investigation.id, isouter=scope != "issued")
    filters = between(recorded_at, window)
    if scope != "issued":
        tracking_case = ((Investigation.status.in_(SUCCESS)) & Investigation.severity.in_(["informational", "unknown"])
                         & Alert.id.is_(None))
        filters.append(tracking_case if scope == "unalerted" else or_(Alert.id.is_not(None), tracking_case))
    if level:
        filters.append(severity.in_(level))
    if confidence:
        filters.append(func.coalesce(Alert.confidence, "unrated").in_(confidence))
    if status:
        filters.append(func.coalesce(Alert.status, "not_issued") == status)
    if alert_id:
        filters.append(Alert.id == alert_id)
    if term := q.strip():
        matches = [col.icontains(term, autoescape=True) for col in
                   (Investigation.name, Investigation.id, Investigation.request["host"].as_string(),
                    Investigation.request["ip"].as_string(), Alert.id)]
        if code := re.fullmatch(r"(?:DT-)?(\d{1,12})", term, re.IGNORECASE):
            matches.append(Investigation.case_number == int(code[1]))
        filters.append(or_(*matches))
    return query.where(*filters).subquery()


@app.get("/api/v1/alerts/summary")
def alert_summary(group_by: Literal["status", "severity"] = "status", entries=Depends(alert_entries)):
    with SessionLocal() as db:
        group = entries.c[group_by]
        rows = db.execute(select(group, func.count()).group_by(group))
        return dict(rows.all())


@app.get("/api/v1/alerts")
def alerts(response: Response, limit: int = Query(100, ge=1, le=500),
           offset: int = Query(0, ge=0), entries=Depends(alert_entries)):
    with SessionLocal() as db:
        response.headers["X-Total-Count"] = str(db.scalar(select(func.count()).select_from(entries)))
        rows = db.execute(select(entries).order_by(entries.c.recorded_at.desc(), entries.c.alert_id, entries.c.investigation_id)
                          .offset(offset).limit(limit)).mappings()
        items = []
        for row in rows:
            item = dict(row)
            item["case_code"] = case_code(item.pop("case_number"))
            for field in ("detected_at", "alert_created_at", "recorded_at", "finished_at", "acknowledged_at"):
                item[field] = iso(item[field])
            items.append(item)
        return items


@app.get("/api/v1/alerts/{identifier}/recommendations")
def alert_recommendations(identifier: str):
    with SessionLocal() as db:
        result = db.scalar(select(Investigation.result).join(Alert).where(Alert.id == identifier))
        if result is None:
            raise HTTPException(404, "Alert not found")
        return list(handling_options(result).values())


@app.patch("/api/v1/alerts/{identifier}")
def update_alert(identifier: str, request: AlertUpdate):
    with SessionLocal.begin() as db:
        if db.bind.dialect.name == "sqlite":
            db.execute(text("BEGIN IMMEDIATE"))
        alert = db.scalar(select(Alert).where(Alert.id == identifier).with_for_update())
        if alert is None:
            raise HTTPException(404, "Alert not found")
        note = request.note.strip()
        if request.status != "closed" and (request.action_ids or note):
            raise HTTPException(422, "Chỉ ghi biện pháp đã áp dụng khi chọn Đã Xử Lý.")
        actions = []
        if request.action_ids:
            result = db.scalar(select(Investigation.result).where(Investigation.id == alert.investigation_id))
            options = handling_options(result)
            if not set(request.action_ids) <= options.keys():
                raise HTTPException(422, "Biện pháp đã chọn không thuộc đề xuất của hồ sơ này.")
            actions = [options[key] for key in dict.fromkeys(request.action_ids)]
        last = alert.history[-1] if alert.history else {}
        if alert.status == request.status and last.get("note", "") == note and last.get("actions", []) == actions:
            return {"alert_id": identifier, "status": alert.status}
        if request.history_version is not None and request.history_version != len(alert.history):
            raise HTTPException(409, "Cảnh báo vừa được cập nhật. Hãy tải lại để xem thay đổi trước khi lưu.")
        alert.history = [*alert.history, {"status": request.status, "note": note, "actions": actions,
                                         "actor": request.actor, "at": iso(utcnow()), "previous_status": alert.status}]
        alert.status = request.status
        if request.status == "closed" and alert.acknowledged_at is None:
            alert.acknowledged_at = utcnow()
        return {"alert_id": identifier, "status": alert.status}


def update_reviewed_risk(db, job, result):
    risk = result["risk"]
    review = risk.get("case_review")
    risk["severity"] = review["severity"] if review else max(
        (f["severity"] for f in result["findings"]), key=SEVERITY_ORDER.get, default="unknown")
    risk["reason"] = review["note"] if review else "Mức chung được lấy theo dấu vết có mức nguy hiểm cao nhất."
    job.severity = risk["severity"]
    result["summary"] = (f"Đã ghi nhận {len(result['findings'])} dấu vết trong {len(result['evidence'])} bản ghi. "
                         "Mức nguy hiểm đã được cập nhật sau khi đánh giá lại.")
    sync_alert(db, job, result)
    job.result = result


@app.patch("/api/v1/investigations/{identifier}/risk")
def review_case_risk(identifier: str, request: CaseRiskReview):
    with SessionLocal.begin() as db:
        job = _job(db, identifier, lock=True)
        if job.status not in SUCCESS:
            raise HTTPException(409, "Investigation result is not ready")
        result = copy.deepcopy(job.result)
        previous = result["risk"]["severity"]
        if request.severity is None:
            result["risk"].pop("case_review", None)
        else:
            result["risk"]["case_review"] = request.model_dump()
        update_reviewed_risk(db, job, result)
        db.add(AuditEntry(id=str(uuid4()), investigation_id=identifier, action="case_risk_review",
                          details={"previous": previous, **request.model_dump()}, created_at=utcnow()))
        return result["risk"]


@app.patch("/api/v1/investigations/{identifier}/findings/{finding_id}")
def review_finding(identifier: str, finding_id: str, request: ReviewUpdate):
    with SessionLocal.begin() as db:
        job = _job(db, identifier, lock=True)
        if job.status not in SUCCESS:
            raise HTTPException(409, "Investigation result is not ready")
        result = copy.deepcopy(job.result)
        item = next((f for f in result["findings"] if f["id"] == finding_id), None)
        if item is None:
            raise HTTPException(404, "Finding not found")
        previous = {"severity": item["severity"]}
        if request.severity:
            item.update(severity=request.severity, severity_reason=f"Analyst review: {request.note}")
            update_reviewed_risk(db, job, result)
        if request.recommendation_id:
            recommendation = next((r for r in item["recommendations"] if r["id"] == request.recommendation_id), None)
            if recommendation is None:
                raise HTTPException(404, "Recommendation not found")
            if request.recommendation_status is None:
                raise HTTPException(422, "recommendation_status is required")
            previous["recommendation_status"] = recommendation["status"]
            recommendation["status"] = request.recommendation_status
        if not request.severity and not request.recommendation_id:
            raise HTTPException(422, "Supply severity or recommendation_id")
        row = db.get(Finding, finding_id)
        if row is None:
            db.add(Finding(id=finding_id, investigation_id=identifier, payload=item))
        else:
            row.payload = item
        job.result = result
        db.add(AuditEntry(id=str(uuid4()), investigation_id=identifier, action="finding_review",
                          details={"finding_id": finding_id, "previous": previous, **request.model_dump()}, created_at=utcnow()))
        return finding_for_display(item)


@app.get("/api/v1/investigations/{identifier}/audit")
def audit(identifier: str):
    with SessionLocal() as db:
        _job(db, identifier)
        rows = db.scalars(select(AuditEntry).where(AuditEntry.investigation_id == identifier).order_by(AuditEntry.created_at)).all()
        return [{"action": a.action, "details": a.details, "created_at": iso(a.created_at)} for a in rows]


@app.get("/api/v1/knowledge")
def knowledge(query: str = Query("persistence c2", max_length=200)):
    return {"version": CORPUS_VERSION, "results": lookup(query)}


@app.get("/api/v1/overview")
def dashboard_overview(source: Literal["all", "sysmon", "zeek_conn", "zeek_dns", "zeek_http", "zeek_other", "zeek_combined", "windows_event", "web_access"] = "all",
                       hours: int = Query(0, ge=0, le=8760), window=Depends(time_range)):
    with SessionLocal() as db:
        return overview(db, source, hours, window)


@app.get("/api/v1/metrics")
def metrics(window=Depends(time_range)):
    with SessionLocal() as db:
        # Read scalar columns. PostgreSQL JSON traversal can fail on raw evidence containing NUL.
        timings = db.execute(select(Investigation.started_at, Investigation.finished_at, Alert.detection_to_alert_ms)
                             .outerjoin(Alert, Alert.investigation_id == Investigation.id)
                             .where(Investigation.status.in_(SUCCESS), *between(Investigation.created_at, window))
                             .order_by(Investigation.finished_at.desc(), Investigation.id).limit(1000)).all()
        latency = sorted(round(ms, 3) for _, _, ms in timings if ms is not None)
        runtime = sorted(round((end - start).total_seconds() * 1000, 3) for start, end, _ in timings
                         if start is not None and end is not None)

        def distribution(values):
            return {"samples": len(values), "p50_ms": values[math.ceil(len(values) * 0.5) - 1] if values else None,
                    "p95_ms": values[math.ceil(len(values) * 0.95) - 1] if values else None}

        def counts(column, created_at, *conditions):
            return dict(db.execute(select(column, func.count()).where(*conditions, *between(created_at, window)).group_by(column)).all())

        def daily(created_at):
            day = func.date(created_at)
            return {str(d): count for d, count in db.execute(select(day, func.count()).where(*between(created_at, window))
                                                             .group_by(day).order_by(day))}

        datasets, events = db.execute(select(func.count(), func.coalesce(func.sum(Dataset.total_records), 0))
                                      .select_from(Dataset).where(*between(Dataset.created_at, window))).one()
        return {"datasets": datasets, "events": events,
                "investigations": counts(Investigation.status, Investigation.created_at),
                "completed_severity": counts(Investigation.severity, Investigation.created_at,
                                             Investigation.status.in_(SUCCESS), Investigation.severity.is_not(None)),
                "alerts": counts(Alert.status, Alert.created_at), "severity": counts(Alert.severity, Alert.created_at),
                "daily_investigations": daily(Investigation.created_at), "daily_alerts": daily(Alert.created_at),
                "detection_to_alert": distribution(latency), "runtime": distribution(runtime),
                "sample_policy": "Latest 1000 completed investigations; alert timing ends at server alert creation."}
