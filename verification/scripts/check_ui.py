"""Streamlit AppTest against a running local API seeded with synthetic data."""
from scripts.paths import ARTIFACTS
from scripts.target import VERIFICATION_API, require_verification_api
import argparse
import json
import os
import sys
import time
from datetime import datetime, timedelta
from pathlib import Path
import requests


def main():
    sys.stdout.reconfigure(encoding="utf-8")
    parser = argparse.ArgumentParser()
    parser.add_argument("--api-url", default=VERIFICATION_API)
    parser.add_argument("--result", default=str(ARTIFACTS / "demo-result.json"))
    parser.add_argument("--output", default=str(ARTIFACTS / "ui-check.json"))
    args = parser.parse_args()
    require_verification_api(args.api_url)
    os.environ["API_BASE_URL"] = args.api_url
    from streamlit.testing.v1 import AppTest
    result = json.loads(Path(args.result).read_text(encoding="utf-8"))
    app = AppTest.from_file(str(Path(__file__).resolve().parents[2] / "product/frontend/app.py"), default_timeout=30).run()
    assert not app.exception, [e.message for e in app.exception]
    assert not app.error, [e.value for e in app.error]
    def button(label):
        return next(item for item in app.button if item.label == label)

    def field(elements, label):
        return next(item for item in elements if item.label == label)

    def clean():
        assert not app.exception, [e.message for e in app.exception]
        assert not app.error, [e.value for e in app.error]

    # Exercise real callbacks and validation rather than only rendering pages.
    assert app.title[0].value == "Dashboard giám sát"
    app.button(key="nav_upload_file").click().run()
    clean()
    app.button(key="nav_troubleshoot").click().run()
    button("Phân tích mới").click().run()
    assert button("Phân tích log").disabled
    for icon in ["inbox", "folder_open", "monitoring", "account_tree"]:
        app.button(key=f"nav_{icon}").click().run()
        clean()
    app.button(key="nav_troubleshoot").click().run()
    button("Phân tích mới").click().run()
    app.multiselect(key="scope_datasets").set_value(result["dataset_ids"]).run()
    start = datetime.fromisoformat(result["scope"]["start_time"])
    end = datetime.fromisoformat(result["scope"]["end_time"])
    app.text_input(key="scope_name").set_value("Ca trực kiểm thử")
    app.text_input(key="scope_host").set_value("WIN-LAB-01")
    app.text_input(key="scope_ip").set_value("192.0.2.10")
    app.checkbox(key="scope_mapping").set_value(True)
    app.date_input(key="analysis_bounds_from_day").set_value(end.date() + timedelta(days=1))
    app.date_input(key="analysis_bounds_to_day").set_value(end.date())
    button("Phân tích log").click().run()
    assert any("bắt đầu phải trước" in error.value for error in app.error)
    app.date_input(key="analysis_bounds_from_day").set_value(start.date())
    app.text_input(key="analysis_bounds_from_time").set_value(start.time().isoformat())
    app.text_input(key="analysis_bounds_to_time").set_value(end.time().isoformat())
    app.radio(key="scope_mode").set_value("offline")
    app.text_area(key="scope_extra_mappings").set_value("[]")
    button("Phân tích log").click().run()
    deadline = time.monotonic() + 15
    while not app.session_state["last_result"] and time.monotonic() < deadline:
        time.sleep(0.1)
        app.run()
    clean()
    fresh = app.session_state["last_result"]
    identifier = fresh["investigation_id"]
    assert fresh["status"] == "completed" and fresh["risk"]["severity"] == "high"
    assert fresh["name"] == "Ca trực kiểm thử" and fresh["case_code"].startswith("DT-")
    assert fresh["scope"]["host_mappings"][0]["ip"] == "192.0.2.10"
    assert [tab.label for tab in app.tabs] == ["Nhận định", "Bằng chứng", "Biện pháp", "Báo cáo"]
    print("PASS new-investigation callback, scope validation, date/time form, host mapping and completion")

    app.selectbox(key=f"finding_{identifier}").set_value(1).run()
    clean()
    evidence_tables = lambda: [table for table in app.dataframe if "Evidence ID" in table.value.columns]
    before = len(evidence_tables())
    app.text_input(key="evidence_search").set_value("no-evidence-matches-this").run()
    clean()
    assert len(evidence_tables()) == before - 1
    app.text_input(key="evidence_search").set_value("")
    app.multiselect(key="evidence_sources").set_value(["zeek_conn"]).run()
    clean()
    table = next(table for table in evidence_tables() if set(table.value['Nguồn']) == {'Zeek · Kết nối'})
    assert set(table.value["Nguồn"]) == {"Zeek · Kết nối"}
    assert len(table.value) == sum(e["source"] == "zeek_conn" for e in fresh["evidence"])
    print("PASS finding selection, evidence search, source filter and empty state")

    assert not any(item.label in {"Chọn biện pháp", "Tiến độ thực hiện"} for item in app.selectbox)
    plan = fresh["response_plan"]
    assert plan["source"] == "local_playbook" and plan["status"] == "offline"
    markdown = " ".join(item.value for item in app.markdown)
    for step in plan["steps"]:
        assert step["title"] in markdown
    print("PASS consolidated recommendations visible without a selector")
    field(app.selectbox, "Mức nguy hiểm sau đánh giá").set_value("medium")
    field(app.text_area, "Lý do điều chỉnh").set_value("Synthetic UI verification: analyst context review.")
    button("Lưu đánh giá").click().run()
    clean()
    fresh = app.session_state["last_result"]
    assert fresh["findings"][1]["severity"] == "medium"
    assert app.session_state[f"markdown_{identifier}"]
    assert len(app.get("download_button")) == 2
    app.checkbox(key=f"audit_{identifier}").check().run()
    clean()
    response = requests.get(f"{args.api_url}/api/v1/investigations/{identifier}/audit", timeout=10)
    response.raise_for_status()
    assert len(response.json()) >= 1
    print("PASS consolidated response plan, severity review, refreshed result, reports and audit")

    app.button(key="nav_inbox").click().run()
    alert = next(a for a in requests.get(f"{args.api_url}/api/v1/alerts", timeout=10).json()
                 if a["investigation_id"] == identifier)
    app.text_input(key="alert_query").set_value(alert["case_code"]).run()
    app.button(key=f"inspect_{alert['alert_id']}").click().run()
    field(app.radio, "Trạng thái xử lý").set_value("closed").run()
    field(app.text_area, "Ghi chú biện pháp khác (nếu có)").set_value("Synthetic UI verification: alert handled.")
    button("Lưu trạng thái").click().run()
    clean()
    alerts = requests.get(f"{args.api_url}/api/v1/alerts", timeout=10).json()
    assert next(a for a in alerts if a["investigation_id"] == identifier)["status"] == "closed"
    button("Mở kết quả điều tra").click().run()
    clean()
    assert app.session_state["nav"] == "Phân tích"
    assert app.session_state["last_result"]["investigation_id"] == identifier
    print("PASS alert handling and navigation to investigation result")

    button("Phân tích lại với phạm vi này").click().run()
    clean()
    assert set(app.multiselect(key="scope_datasets").value) == set(fresh["dataset_ids"])
    assert app.text_input(key="analysis_bounds_from_time").value == start.time().isoformat()
    app.button(key="nav_troubleshoot").click().run()
    clean()
    assert not app.tabs and app.session_state["analysis_view"] == "list"
    app.button(key=f"case_{identifier}").click().run()
    clean()
    assert app.session_state["active_job"] == identifier
    button("Phân tích mới").click().run()
    clean()
    assert app.session_state["active_job"] is None and app.session_state["last_result"] is None
    assert not app.tabs

    app.button(key="nav_menu_book").click().run()
    clean()
    field(app.text_input, "Câu hỏi hoặc mã tài liệu").set_value("Sysmon Event ID 13")
    button("Tìm tài liệu").click().run()
    clean()
    if requests.get(args.api_url+"/api/v1/knowledge/status", timeout=10).json().get("enabled"):
        assert any("Sysmon" in str(item.value) for item in app.markdown)
    print("PASS read-only knowledge search screen and submit")

    target = Path(args.output)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps({"status": "passed", "investigation_id": identifier, "navigation_pages": 8, "result_tabs": 4,
                                 "checks": ["render", "navigation", "scope validation", "date/time", "host mapping", "offline execution", "finding selection", "evidence filtering", "consolidated response plan", "severity review", "alert review", "reports", "audit"],
                                 "knowledge_search": "passed", "visual_browser_check": "not covered by AppTest"}, indent=2), encoding="utf-8")
    print("PASS eight navigation destinations, four result tabs and analyst interactions")


if __name__ == "__main__":
    main()
