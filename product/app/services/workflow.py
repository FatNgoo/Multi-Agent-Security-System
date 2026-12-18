"""Compose investigation agents, verification and reporting with LangGraph."""
from langgraph.graph import StateGraph, START, END
from app.agents.supervisor_agent import run_supervisor as supervisor
from app.agents.persistence_agent import investigate_persistence as persistence
from app.agents.c2_agent import run_c2_agent as c2
from app.agents.correlation_agent import run_correlation_agent as correlation
from app.services.risk import assess
from app.common import iso, utcnow
from app.tools.attack import lookup
from app.services.recommendations import recommend
from app.agents.response_agent import propose_response
from app.schemas.investigation_state import InvestigationState
from app.agents.specialists import interpret
from app.services.verification import verify_findings, verify_hypotheses
from app.services.recommendations import consolidated_playbook


def verify(state):
    tools = state["tools"]
    tools.checkpoint()
    tools.progress("verification")
    verification = verify_findings(state["findings"], state["relationships"], tools)
    risk = assess(state["findings"], state["relationships"], tools.request)
    return {"risk": risk, "verification": verification,
            "detected_at": iso(utcnow()) if state["findings"] else None}


def publish(state):
    tools = state["tools"]
    recommend(state["findings"])
    plan = {**consolidated_playbook(state["findings"]), "source": "local_playbook", "provider": None,
            "status": "offline" if state["mode"] == "offline" else "pending"}
    for finding in state["findings"]:
        finding.setdefault("attack", [])
    tools.persist({**state, "response_plan": plan, "hypotheses": []})
    return {"response_plan": plan, "hypotheses": []}


def enrich(state):
    tools = state["tools"]
    if tools.request.strategy == "heuristic":
        return {}
    context = {"findings": state["findings"], "relationships": state["relationships"]}
    if tools.request.strategy == "single_agent":
        roles = ["single_agent"] if tools.events() else []
    else:
        roles = [role for role in ("persistence", "c2", "correlation") if role in state["plan"]]
    assessments = list(state["assessments"])
    for role in roles:
        if any(item["agent"] == role for item in assessments):
            continue
        if role == "c2":
            context["beacon_statistics"] = tools.beacons()
        context["specialist_assessments"] = list(assessments)
        assessments.append(interpret(role, tools, state["mode"], context))
        hypotheses = verify_hypotheses(assessments, tools.events())
        tools.persist({**state, "assessments": assessments, "hypotheses": hypotheses})
    return {"assessments": assessments, "hypotheses": verify_hypotheses(assessments, tools.events())}


def response(state):
    tools = state["tools"]
    tools.checkpoint()
    tools.progress("response")
    if any(item["agent"] == "response" for item in state["assessments"]):
        return {}
    plan = propose_response(state["findings"], state["relationships"], state["risk"], tools, state["mode"])
    assessment = {"agent": "response", "status": plan["status"], "error": plan.get("error"),
                  "error_code": plan.get("error_code"), "error_message": plan.get("error_message"),
                  "assessment": {"text": plan["summary"], "limitations": plan.get("limitations", []),
                                 "evidence_ids": list(dict.fromkeys(ref for step in plan["steps"] for ref in step["evidence_ids"]))}
                  if plan["source"] == "ai" else None}
    result = {"response_plan": plan, "assessments": state["assessments"] + [assessment]}
    tools.persist({**state, **result})
    return result


def report(state):
    tools = state["tools"]
    tools.checkpoint()
    tools.progress("report")
    for item in state["findings"]:
        item["attack"] = [record for technique in item["technique_ids"]
                          for record in lookup(technique) if record["technique_id"] == technique]
        cfg = tools.knowledge.config
        if cfg["enabled"] and cfg.get("snapshot_id"):
            from app.rag.repository import document
            item["knowledge_mapping"] = [doc for technique in item["technique_ids"]
                if (doc := document(cfg["snapshot_id"], "mitre_enterprise:" + technique))]
    return {}


def build_graph():
    graph = StateGraph(InvestigationState)
    nodes = {"supervisor": supervisor, "persistence": persistence, "c2": c2,
             "correlation": correlation, "verification": verify, "publish": publish,
             "enrichment": enrich, "response": response, "report": report}
    for name, action in nodes.items():
        graph.add_node(name, action)
    graph.add_conditional_edges(START, lambda state: "enrichment" if state.get("resume") else "supervisor")
    graph.add_conditional_edges("supervisor", lambda state: state["plan"][0])
    graph.add_conditional_edges("persistence", lambda state: "c2" if "c2" in state["plan"] else "verification")
    graph.add_conditional_edges("c2", lambda state: "correlation" if "correlation" in state["plan"] else "verification")
    graph.add_edge("correlation", "verification")
    graph.add_edge("verification", "publish")
    graph.add_edge("publish", "enrichment")
    graph.add_edge("enrichment", "response")
    graph.add_edge("response", "report")
    graph.add_edge("report", END)
    return graph.compile()


investigation_graph = build_graph()
