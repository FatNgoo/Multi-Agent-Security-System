import logging
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta
from uuid import uuid4
from sqlalchemy import select, update, func, text
from app.services.alerts import sync_alert
from app.config import settings, runtime_snapshot, job_settings, WORKFLOW_VERSION
from app.common import iso, utcnow, utc, suggested_name
from app.db.database import SessionLocal
from app.db.models import Dataset, Investigation, Finding
from app.schemas.investigation import InvestigationRequest
from app.tools.correlation import match_observations
from app.tools.shared import SharedTools, BudgetExceeded, Cancelled
from app.services.workflow import investigation_graph
from app.rag.repository import pin

logger = logging.getLogger(__name__)
TERMINAL = {"completed", "completed_with_warnings", "failed", "cancelled", "timed_out"}
SUCCESS = {"completed", "completed_with_warnings"}


def create_job(request):
    mode = "offline" if request.strategy == "heuristic" else request.mode or settings.agent_mode
    if mode not in {"offline", "gemini", "deepseek"}:
        raise ValueError("Invalid AGENT_MODE configuration")
    with SessionLocal.begin() as db:
        if db.bind.dialect.name == "sqlite":
            db.execute(text("BEGIN IMMEDIATE"))
        elif db.bind.dialect.name == "postgresql":
            db.execute(text("SELECT pg_advisory_xact_lock(72419422)"))
        found = dict(db.execute(select(Dataset.id, Dataset.filename).where(Dataset.id.in_(request.dataset_ids))).all())
        if set(found) != set(request.dataset_ids):
            raise LookupError("Dataset not found")
        pending = db.scalar(select(func.count()).select_from(Investigation).where(Investigation.status.in_(["queued", "running"])))
        if pending >= settings.max_pending_jobs:
            raise OverflowError("Investigation queue is full")
        identifier = str(uuid4())
        snapshot = {"mode": mode, "strategy": request.strategy, "knowledge": pin(db),
                    "model": getattr(settings, f"{mode}_model", None),
                    "runtime": runtime_snapshot(), "workflow_version": WORKFLOW_VERSION,
                    "rule_version": "triage-1.0", "prompt_version": "grounded-hypotheses-2",
                    "max_records": settings.max_records, "max_tool_calls": settings.max_tool_calls,
                    "deadline_seconds": settings.investigation_timeout_seconds,
                    "max_agent_iterations": settings.max_agent_iterations,
                    "max_llm_calls": settings.max_llm_calls, "max_llm_tokens": settings.max_llm_tokens,
                    "llm_timeout_seconds": settings.llm_timeout_seconds,
                    "llm_max_retries": settings.llm_max_retries,
                    "gemini_reasoning_effort": settings.gemini_reasoning_effort,
                    "max_output_tokens": settings.max_output_tokens,
                    "beacon_min_connections": settings.beacon_min_connections,
                    "beacon_max_cv": settings.beacon_max_cv}
        number = (db.scalar(select(func.max(Investigation.case_number))) or 0) + 1
        scope = request.model_dump(mode="json")
        name = request.name or suggested_name(scope, found[request.dataset_ids[0]])
        db.add(Investigation(id=identifier, case_number=number, name=name, status="queued", request=scope,
                             config_snapshot=snapshot, progress="queued", created_at=utcnow(),
                             worker_id=None, started_at=None, lease_until=None))
    return identifier


def queue_lock(db):
    # All claims (including synchronous compatibility requests) share one capacity gate.
    if db.bind.dialect.name == "sqlite":
        db.execute(text("BEGIN IMMEDIATE"))
    elif db.bind.dialect.name == "postgresql":
        db.execute(text("SELECT pg_advisory_xact_lock(72419422)"))


def claim_job(identifier, owner):
    now = utcnow()
    with SessionLocal.begin() as db:
        queue_lock(db)
        running = db.scalar(select(func.count()).select_from(Investigation).where(Investigation.status == "running"))
        if running >= settings.max_concurrent_jobs:
            return False
        changed = db.execute(update(Investigation).where(
            Investigation.id == identifier, Investigation.status == "queued",
            (Investigation.next_retry_at.is_(None) | (Investigation.next_retry_at <= now)))
            .values(status="running", worker_id=owner,
                    started_at=func.coalesce(Investigation.started_at, now), progress="starting",
                    attempt_count=Investigation.attempt_count + 1, next_retry_at=None,
                    lease_until=now + timedelta(seconds=settings.lease_seconds))).rowcount
    return changed == 1


def recover_expired_jobs():
    now = utcnow()
    with SessionLocal.begin() as db:
        queue_lock(db)
        expired = db.scalars(select(Investigation).where(
            Investigation.status == "running", Investigation.lease_until < now).with_for_update()).all()
        for job in expired:
            exhausted = job.attempt_count >= settings.max_job_attempts
            job.status = "failed" if exhausted else "queued"
            job.progress = "retry_exhausted" if exhausted else "recovering"
            job.error = "Worker lease expired; " + ("retry limit reached" if exhausted else "automatic recovery scheduled")
            job.worker_id, job.lease_until = None, None
            job.finished_at = now if exhausted else None
            job.next_retry_at = None if exhausted else now + timedelta(seconds=settings.job_retry_delay_seconds)
            if job.result:
                result = dict(job.result)
                result["status"] = job.status
                result["publication"] = {"detection": "complete", "enrichment": "interrupted"}
                job.result = result


def result_for(identifier, state, tools, status):
    request, mode = tools.request, state["mode"]
    findings, events = state["findings"], tools.events()
    warnings = []
    if mode == "offline":
        warnings.append("OFFLINE: deterministic investigation; no LLM was called.")
    if state["route"] == "evidence_only":
        warnings.append("Nguồn này dùng để tra bằng chứng. Các luật Persistence/C2 hiện áp dụng cho Sysmon và Zeek.")
    if not events:
        warnings.append("Insufficient evidence: no records match the requested scope.")
    windows = tools.coverage.get("network_windows", {})
    if "sysmon" in windows and "zeek_conn" in windows:
        latest_start = max(datetime.fromisoformat(w["first"]) for w in windows.values())
        earliest_end = min(datetime.fromisoformat(w["last"]) for w in windows.values())
        if (latest_start - earliest_end).total_seconds() > 2:
            warnings.append("Khoảng thu Sysmon Event ID 3 và Zeek conn cách nhau hơn 2 giây. Xem thời gian UTC trong tab Bằng chứng.")
    if tools.coverage["truncated"]:
        warnings.append("Evidence coverage is partial: record limit reached. Narrow the time window or datasets.")
    if len(state["relationships"]) >= 500:
        warnings.append("Relationship presentation reached its 500-link cap; narrow the investigation scope.")
    if request.host and not request.ip and not request.host_mappings:
        warnings.append("Host scope has no explicit IP mapping. Zeek events cannot be attributed to this host.")
    for assessment in state["assessments"]:
        if assessment["status"] not in {"completed", "offline"}:
            detail = assessment.get("error_message") or assessment.get("error") or assessment["status"]
            warnings.append(f"AI {assessment['agent']}: {detail}")
    result = {
        "investigation_id": identifier, "status": status, "route": state["route"],
        "dataset_id": request.dataset_id or request.dataset_ids[0], "dataset_ids": request.dataset_ids,
        "host": request.host, "scope": request.model_dump(mode="json"), "mode": mode,
        "strategy": request.strategy, "summary": f"{len(findings)} findings from {len(events)} scoped records. Overall triage: {state['risk']['severity']}.",
        "evidence": events, "flow_matches": match_observations(events), "findings": findings, "relationships": state["relationships"],
        "risk": state["risk"], "assessments": state["assessments"], "plan": state["plan"],
        "process_tree": state["process_tree"],
        "response_plan": state["response_plan"],
        "knowledge": tools.knowledge.report(state["assessments"], state["response_plan"]),
        "coverage": tools.coverage, "warning": " ".join(warnings) or None,
        "warnings": warnings, "verification": state["verification"],
        "hypotheses": state.get("hypotheses", []),
        "publication": {"detection": "complete", "enrichment": "pending" if status == "running" else (
            "incomplete" if status == "completed_with_warnings" else "complete")},
        "timeline": [{key: event.get(key) for key in ("timestamp", "source", "host", "description", "evidence_id", "dataset_id")}
                     for event in events],
        "tool_trace": [f"{t['agent']}/{t['tool']}: {t['result_count']} results in {t['runtime_ms']} ms" for t in tools.trace],
        "timings": {"analysis_ms": round((tools.elapsed_before + time.monotonic() - tools.started) * 1000, 3),
                    "tool_trace": tools.trace, "llm_calls": tools.llm_calls, "tokens": tools.tokens,
                    "unreported_token_reservation": tools.unreported_tokens,
                    "detected_at": state["detected_at"], "alert_created_at": None, "detection_to_alert_ms": None},
    }
    return result


def run_claimed_job(identifier, owner):
    try:
        with SessionLocal() as db:
            job = db.get(Investigation, identifier)
            if job is None or job.status != "running" or job.worker_id != owner:
                return
            snapshot = job.config_snapshot
        with job_settings(snapshot):
            _execute_job(identifier, owner)
    except Exception as exc:
        logger.exception("investigation_configuration_failed", extra={"investigation_id": identifier})
        with SessionLocal.begin() as db:
            db.execute(update(Investigation).where(Investigation.id == identifier,
                Investigation.status == "running", Investigation.worker_id == owner).values(
                status="failed", progress="failed", error=f"{type(exc).__name__}: {str(exc)[:300]}",
                finished_at=utcnow(), lease_until=None))


def _execute_job(identifier, owner):
    with SessionLocal() as db:
        job = db.get(Investigation, identifier)
        request = InvestigationRequest.model_validate(job.request)
        snapshot, saved = job.config_snapshot, job.checkpoint or {}

    def cancelled():
        with SessionLocal() as db:
            job = db.get(Investigation, identifier)
            return (job is None or job.status != "running" or job.worker_id != owner
                    or job.lease_until is None or utc(job.lease_until) <= utcnow())

    def progress(name):
        with SessionLocal.begin() as db:
            db.execute(update(Investigation).where(Investigation.id == identifier,
                Investigation.status == "running", Investigation.worker_id == owner,
                Investigation.lease_until > utcnow()).values(progress=name))

    tools = SharedTools(request, cancelled, progress, snapshot.get("knowledge"))
    tools.deferred_ai = True
    tools.elapsed_before = saved.get("elapsed_seconds", 0)
    tools.calls, tools.llm_calls = saved.get("calls", 0), saved.get("llm_calls", 0)
    tools.tokens = saved.get("tokens", tools.tokens)
    tools.unreported_tokens = saved.get("unreported_tokens", 0)
    tools.trace = saved.get("trace", [])
    tools.ai_coverage = saved.get("ai_coverage", {})
    tools.reserved_llm_calls = 1 if snapshot["mode"] != "offline" else 0
    state = saved.get("state", {})
    if state:
        # Evidence is persisted once with the published result; checkpoints store stage state.
        with SessionLocal() as db:
            result = db.get(Investigation, identifier).result or {}
        tools.cache = result.get("evidence", [])
        tools.coverage = result.get("coverage", {})
        tools.coverage["ai"] = tools.ai_coverage
    knowledge = saved.get("knowledge", {})
    tools.knowledge.references = knowledge.get("references", {})
    tools.knowledge.seen = {key: set(value) for key, value in knowledge.get("seen", {}).items()}
    tools.knowledge.trace = knowledge.get("trace", [])
    tools.knowledge.searches = knowledge.get("searches", 0)
    last_state = dict(state)

    def persist(current=None, status="running"):
        nonlocal last_state
        tools.checkpoint()
        if current is not None:
            last_state = {key: value for key, value in current.items() if key not in {"tools", "resume"}}
        if not last_state:
            return
        checkpoint = {"state": last_state, "elapsed_seconds": tools.elapsed_before + time.monotonic() - tools.started,
                      "calls": tools.calls, "llm_calls": tools.llm_calls, "tokens": dict(tools.tokens),
                      "unreported_tokens": tools.unreported_tokens,
                      "trace": tools.trace, "ai_coverage": tools.ai_coverage,
                      "knowledge": {"references": tools.knowledge.references,
                                    "seen": {key: sorted(value) for key, value in tools.knowledge.seen.items()},
                                    "trace": tools.knowledge.trace, "searches": tools.knowledge.searches}}
        result = result_for(identifier, last_state, tools, status) if current is not None else None
        with SessionLocal.begin() as db:
            if db.bind.dialect.name == "sqlite":
                db.execute(text("BEGIN IMMEDIATE"))
            job = db.scalar(select(Investigation).where(Investigation.id == identifier).with_for_update())
            if (job.status != "running" or job.worker_id != owner or job.lease_until is None
                    or utc(job.lease_until) <= utcnow()):
                raise Cancelled("Worker no longer owns this attempt")
            job.checkpoint = checkpoint
            if result is None:
                return
            if job.result:
                # Preserve previously saved review metadata on replay.
                previous = job.result
                if previous.get("risk", {}).get("case_review"):
                    result["risk"]["case_review"] = previous["risk"]["case_review"]
                    result["risk"]["severity"] = previous["risk"]["severity"]
            sync_alert(db, job, result)
            job.severity, job.checkpoint = result["risk"]["severity"], checkpoint
            for item in result["findings"]:
                db.merge(Finding(id=item["id"], investigation_id=identifier, payload=item))
            if status in SUCCESS:
                job.finished_at = utcnow()
                result["timings"].update(started_at=iso(job.started_at), finished_at=iso(job.finished_at),
                    total_ms=round((utc(job.finished_at) - utc(job.started_at)).total_seconds() * 1000, 3))
                job.status, job.progress, job.lease_until, job.error = status, status, None, None
                job.checkpoint = None
            job.result = result

    tools.persist = persist
    heartbeat_stop = threading.Event()
    lease_seconds = settings.lease_seconds

    def heartbeat():
        while not heartbeat_stop.wait(max(0.1, lease_seconds / 3)):
            try:
                now = utcnow()
                with SessionLocal.begin() as db:
                    db.execute(update(Investigation).where(Investigation.id == identifier,
                        Investigation.status == "running", Investigation.worker_id == owner,
                        Investigation.lease_until > now).values(lease_until=now + timedelta(seconds=lease_seconds)))
            except Exception:
                logger.exception("worker_heartbeat_failed", extra={"investigation_id": identifier})

    heartbeat_thread = threading.Thread(target=heartbeat, daemon=True)
    heartbeat_thread.start()
    try:
        state = investigation_graph.invoke({**state, "tools": tools, "mode": snapshot["mode"], "resume": bool(state)},
                                           {"recursion_limit": 24})
        degraded = any(item["status"] not in {"completed", "offline"} for item in state["assessments"])
        persist(state, "completed_with_warnings" if degraded else "completed")
    except Exception as exc:
        status = "cancelled" if isinstance(exc, Cancelled) else "timed_out" if isinstance(exc, BudgetExceeded) else "failed"
        logger.exception("investigation_failed", extra={"investigation_id": identifier})
        with SessionLocal.begin() as db:
            if db.bind.dialect.name == "sqlite":
                db.execute(text("BEGIN IMMEDIATE"))
            job = db.scalar(select(Investigation).where(Investigation.id == identifier).with_for_update())
            if job.status == "running" and job.worker_id == owner and job.lease_until and utc(job.lease_until) > utcnow():
                if job.result and status != "cancelled":
                    status = "completed_with_warnings"
                if job.result:
                    result = dict(job.result)
                    result["status"] = status
                    result["publication"] = {"detection": "complete", "enrichment": "incomplete"}
                    result["warnings"] = [*result.get("warnings", []), f"Enrichment incomplete: {type(exc).__name__}"]
                    result["warning"] = " ".join(result["warnings"])
                    if result.get("response_plan", {}).get("status") == "pending":
                        result["response_plan"] = {**result["response_plan"], "status": "unavailable",
                                                   "error_message": "Enrichment stopped; showing the saved local playbook."}
                    result["timings"] = {**result["timings"], "started_at": iso(job.started_at),
                        "finished_at": iso(utcnow()), "total_ms": round((utcnow() - utc(job.started_at)).total_seconds() * 1000, 3)}
                    job.result = result
                job.status, job.progress, job.finished_at, job.lease_until = status, status, utcnow(), None
                job.error = f"{type(exc).__name__}: {str(exc)[:300]}"
    finally:
        heartbeat_stop.set()
        heartbeat_thread.join(timeout=3)


class JobWorker:
    """Durable queue consumer; capacity and attempt ownership live in the database."""
    def __init__(self, target=None):
        self.target = target
        self.stop_event = threading.Event()
        self.thread = None
        self.executor = None

    def start(self, force=False):
        if not settings.worker_enabled and not force:
            return
        self.executor = ThreadPoolExecutor(max_workers=settings.max_concurrent_jobs, thread_name_prefix="investigation")
        self.thread = threading.Thread(target=self._loop, daemon=True)
        self.thread.start()

    def _loop(self):
        active = {}
        try:
            while not self.stop_event.is_set():
                try:
                    for key, future in list(active.items()):
                        if future.done():
                            del active[key]
                            future.result()
                    recover_expired_jobs()
                    with SessionLocal() as db:
                        if self.target:
                            job = db.get(Investigation, self.target)
                            if job is None or job.status in TERMINAL:
                                return
                        query = select(Investigation.id).where(Investigation.status == "queued",
                            (Investigation.next_retry_at.is_(None) | (Investigation.next_retry_at <= utcnow())))
                        if self.target:
                            query = query.where(Investigation.id == self.target)
                        candidates = db.scalars(query.order_by(Investigation.created_at)
                            .limit(settings.max_concurrent_jobs - len(active))).all()
                    for identifier in candidates:
                        if identifier in active:
                            continue
                        owner = str(uuid4())  # Fence old attempts, including retries on this same worker.
                        if claim_job(identifier, owner):
                            active[identifier] = self.executor.submit(run_claimed_job, identifier, owner)
                except Exception:
                    logger.exception("worker_tick_failed")
                self.stop_event.wait(0.1)
        finally:
            self.executor.shutdown(wait=False, cancel_futures=True)

    def stop(self):
        self.stop_event.set()
        if self.thread:
            self.thread.join(timeout=3)


def wait_for_job(identifier):
    # Compatibility endpoint still consumes the same queue and global capacity.
    # A targeted consumer also permits local/offline use with the general worker disabled.
    consumer = JobWorker(target=identifier)
    consumer.start(force=True)
    deadline = time.monotonic() + settings.investigation_timeout_seconds
    while time.monotonic() < deadline:
        with SessionLocal() as db:
            job = db.get(Investigation, identifier)
            if job.status in TERMINAL:
                return job.status
        time.sleep(0.05)
    # The consumer continues in the background; callers receive 202 and can poll.
    return "pending"
