"""Investigate C2 indicators using shared endpoint and network tools."""
from app.agents.specialists import interpret
from app.tools.detection import c2_findings
from app.schemas.investigation_state import InvestigationState


def run_c2_agent(state: InvestigationState) -> dict:
    tools = state["tools"]
    events = tools.run("c2", "query_events")
    statistics = tools.run("c2", "beacon_statistics")
    findings = c2_findings(events, statistics)
    context = {"findings": findings, "persistence_findings": state["findings"], "beacon_statistics": statistics}
    assessments = list(state["assessments"])
    if getattr(tools, "deferred_ai", False):
        return {"findings": state["findings"] + findings, "assessments": assessments}
    if tools.request.strategy == "single_agent":
        assessments.append(interpret("single_agent", tools, state["mode"], context))
    elif tools.request.strategy == "multi_agent" and any(event["source"].startswith("zeek") for event in events):
        assessments.append(interpret(
            "c2", tools, state["mode"], context,
        ))
    return {
        "findings": state["findings"] + findings,
        "assessments": assessments,
    }
