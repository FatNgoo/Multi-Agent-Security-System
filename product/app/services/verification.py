"""Separate reference integrity, reproducible rule checks and analyst conclusions."""
import ntpath
import re

from app.tools.detection import persistence_findings, c2_findings


def check_hypothesis(check, event):
    if event.get("source") != "sysmon" or event.get("event_id") != 1:
        return False
    n = event.get("normalized", {})
    image = ntpath.basename(str(n.get("image") or "")).lower()
    command = str(n.get("command_line") or "").lower()
    if check == "encoded_powershell":
        return image in {"powershell.exe", "pwsh.exe"} and bool(re.search(r"(?:^|\s)-(?:enc|encodedcommand)\s+\S+", command))
    if check == "remote_mshta":
        return image == "mshta.exe" and bool(re.search(r"https?://\S+", command))
    if check == "certutil_download":
        return image == "certutil.exe" and "-urlcache" in command and bool(re.search(r"https?://\S+", command))
    return False


def verify_hypotheses(assessments, events):
    by_id = {event["evidence_id"]: event for event in events}
    proposals = []
    seen = set()
    for assessment in assessments:
        for proposal in (assessment.get("assessment") or {}).get("hypotheses", []):
            ids = proposal["evidence_ids"]
            key = (proposal["check"], tuple(sorted(ids)))
            if key in seen:
                continue
            seen.add(key)
            valid = bool(ids) and set(ids) <= by_id.keys()
            supported = valid and all(check_hypothesis(proposal["check"], by_id[ref]) for ref in ids)
            proposals.append({**proposal, "agent": assessment["agent"], "source": "ai",
                              "reference_integrity": "passed" if valid else "failed",
                              "status": "supported_observation" if supported else "unverified",
                              "analyst_review": "pending", "affects_alert": False,
                              "limitation": "Checks confirm recorded command shape, not malicious intent. Shadow evaluation only."})
    return proposals


def verify_findings(findings, relationships, tools):
    events = tools.events()
    known = {event["evidence_id"] for event in events}
    for item in findings + relationships:
        if not item["evidence_ids"] or not set(item["evidence_ids"]) <= known:
            raise ValueError("Evidence validation failed")
    expected = persistence_findings(events) + c2_findings(events, tools.beacons())
    signatures = {(f["rule_id"], frozenset(f["evidence_ids"])) for f in expected}
    checks = []
    for item in findings:
        supported = (item["rule_id"], frozenset(item["evidence_ids"])) in signatures
        checks.append({"finding_id": item["id"], "reference_integrity": "passed",
                       "rule_support": "passed" if supported else "failed", "analyst_review": "pending"})
    if any(item["rule_support"] == "failed" for item in checks):
        raise ValueError("Finding is not supported by the cited rule evidence")
    return {"status": "checks_passed", "reference_integrity": "passed", "rule_support": "passed",
            "checked_findings": len(findings), "findings": checks,
            "coverage": {key: tools.coverage.get(key) for key in ("matching_records", "scanned_records", "scan_status")},
            "semantic_correctness": "not_established", "analyst_review": "pending",
            "limitations": ["Rule checks establish matching observations, not malicious intent or model accuracy.",
                            "Relationship references are checked; causal interpretation still needs analyst review."]}
