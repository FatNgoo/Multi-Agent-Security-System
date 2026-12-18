def markdown_report(result):
    title = " · ".join(x for x in (result.get("case_code"), result.get("name")) if x)
    lines = ["# Investigation report", "", title, "", result["summary"], "",
             f"Investigation `{result['investigation_id']}`", "",
             f"Severity **{result['risk']['severity']}**", "",
             f"Mode `{result['mode']}` / strategy `{result['strategy']}`", "",
             "## Scope", "", f"Datasets: {', '.join(result['dataset_ids'])}",
             f"UTC range: {result['scope']['start_time']} to {result['scope']['end_time']}",
             "", "## Coverage and limitations", "", str(result["coverage"])]
    lines += [f"- {warning}" for warning in result["warnings"]]
    lines += ["", "## Publication and verification", "", str(result.get("publication", {})),
              str(result.get("verification", {})),
              "Rule and reference checks do not establish malicious intent or model accuracy."]
    for proposal in result.get("hypotheses", []):
        lines += ["", "### AI hypothesis (shadow evaluation)", "", proposal["statement"],
                  f"Check: {proposal['status']}; does not affect alerts.",
                  "Benign explanation: " + proposal["benign_explanation"],
                  "Next evidence: " + proposal["next_evidence"],
                  "Evidence: " + ", ".join(proposal["evidence_ids"])]
    plan = result.get("response_plan")
    if plan:
        lines += ["", "## Response recommendations — Biện pháp đề xuất tổng hợp", "",
                  f"Nguồn: {plan['source']} / {plan.get('provider') or 'offline'}; trạng thái: {plan['status']}",
                  "", plan["summary"]]
        if plan.get("error"):
            lines += ["", f"AI chưa hoàn tất: {plan['error']}. Hiển thị playbook thay thế."]
        for index, step in enumerate(plan["steps"], 1):
            lines += ["", f"### {index}. {step['title']}", "", step["action"],
                      "", f"Điều kiện và ảnh hưởng: {step['condition']}",
                      f"Kiểm tra kết quả: {step['verification']}", "Evidence: " + ", ".join(step["evidence_ids"])]
            if step.get("knowledge_ref_ids"):
                lines.append("Knowledge refs: " + ", ".join(step["knowledge_ref_ids"]))
        lines += [f"- Giới hạn: {line}" for line in plan.get("limitations", [])]
    for finding in result["findings"]:
        lines += ["", f"## {finding['title']}", "",
                  f"Severity {finding['severity']}, confidence {finding['confidence']}, classification {finding['classification']}",
                  "", finding["severity_reason"], "", "Evidence: " + ", ".join(finding["evidence_ids"])]
        lines += [f"- Limitation: {item}" for item in finding["limitations"]]
        lines += [f"- ATT&CK candidate [{item['technique_id']}]({item['source']})" for item in finding["attack"]]
        for mapping in finding.get("knowledge_mapping", []):
            src = mapping["provenance"]
            lines.append(f"- Snapshot candidate {mapping['native_id']} · {src['locator']} · {src['source_revision']}")
        if not plan:
            lines += ["", "### Response recommendations", ""]
            for action in finding["recommendations"]:
                lines += [f"- **{action['phase']}** {action['action']} ({action['status']})",
                          f"  Condition: {action['condition']}", f"  Impact: {action['operational_impact']}",
                          f"  Verify: {action['verification']}"]
    knowledge = result.get("knowledge")
    if knowledge:
        lines += ["", "## Nguồn tri thức", "", f"Snapshot `{knowledge.get('snapshot_id')}` · "
                  f"{knowledge['requested_mode']} → {knowledge.get('effective_mode')} · {knowledge['status']}"]
        for assessment in result.get("assessments", []):
            refs = (assessment.get("assessment") or {}).get("knowledge_ref_ids", [])
            if refs:
                lines.append(f"- {assessment['agent']}: " + ", ".join(refs))
        for ref in knowledge.get("references", []):
            lines += ["", f"- `{ref['knowledge_ref_id']}` · {ref['title']} · {ref['locator']} · "
                      + ("đã trích dẫn" if ref['cited'] else "đã gửi"), ref['excerpt'],
                      f"Nguồn {ref['source_url']} · revision `{ref['source_revision']}`"]
        for trace in knowledge.get("retrieval_trace", []):
            lines.append(f"- {trace['agent']} · {trace['trigger']} · {trace['status']} · "
                         f"{len(trace['injected_refs'])} đoạn · {trace.get('fallback_reason') or ''}")
    lines += ["", "## Relationships", ""]
    for relationship in result["relationships"]:
        lines += [f"- {relationship['type']}, {relationship['confidence']}: {relationship['reason']}",
                  "  Evidence: " + ", ".join(relationship["evidence_ids"])]
    lines += ["", "## Timeline", ""]
    lines += [f"- {event['timestamp']} [{event['source']}] {event['description']} ({event['evidence_id']})" for event in result["timeline"]]
    lines += ["", "## Runtime and alert timing", "", str(result["timings"])]
    return "\n".join(lines)
