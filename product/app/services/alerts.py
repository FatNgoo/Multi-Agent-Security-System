from datetime import datetime
from hashlib import sha256
import json
from uuid import uuid4

from sqlalchemy import select

from app.common import iso, utc, utcnow
from app.config import settings
from app.db.models import Alert
from app.services.risk import SEVERITY_ORDER
from app.services.recommendations import consolidated_playbook

CONFIDENCE_ORDER = {"low": 0, "medium": 1, "high": 2}


def handling_options(result):
    plan = result.get("response_plan") or consolidated_playbook(result.get("findings", []))
    options = {}
    for step in plan.get("steps", []):
        option = {k: step.get(k, "") for k in ("title", "action", "condition")}
        identifier = sha256(json.dumps(option, sort_keys=True, ensure_ascii=False).encode()).hexdigest()
        options[identifier] = {"id": identifier, **option}
    return options


def sync_alert(db, job, result):
    """Run under the investigation row lock, on publication and on severity reviews."""
    risk, timings = result["risk"], result["timings"]
    policy = risk.setdefault("alert_policy", {"severity": settings.alert_min_severity,
                                              "confidence": settings.alert_min_confidence})
    review = risk.get("case_review")
    candidates = [review] if review else result["findings"]
    eligible = [item for item in candidates
                if SEVERITY_ORDER[item["severity"]] >= SEVERITY_ORDER[policy["severity"]]
                and CONFIDENCE_ORDER[item["confidence"]] >= CONFIDENCE_ORDER[policy["confidence"]]]
    alert = db.scalar(select(Alert).where(Alert.investigation_id == job.id).with_for_update())
    risk["meets_alert_threshold"] = bool(eligible)
    if not eligible and alert is None:
        return
    # A previously issued alert keeps its identity, dates and handling history after a downgrade.
    if eligible or candidates:
        strongest = max(eligible or candidates, key=lambda f: (SEVERITY_ORDER[f["severity"]], CONFIDENCE_ORDER[f["confidence"]]))
        severity, confidence = strongest["severity"], strongest["confidence"]
    else:
        severity, confidence = "unknown", "low"
    if alert is None:
        created = utcnow()
        detected = utc(datetime.fromisoformat(timings["detected_at"])) if timings.get("detected_at") else created
        latency = max(0, (created - detected).total_seconds() * 1000)
        alert = Alert(id=str(uuid4()), investigation_id=job.id, status="new", history=[], detected_at=detected,
                      created_at=created, detection_to_alert_ms=latency)
        db.add(alert)
    alert.severity, alert.confidence = severity, confidence
    timings.update(alert_created_at=iso(alert.created_at), detection_to_alert_ms=round(alert.detection_to_alert_ms, 3))
    risk["alert_severity"] = severity
