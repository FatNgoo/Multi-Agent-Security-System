from pathlib import Path
from urllib.parse import urlsplit

import requests
from fastapi.testclient import TestClient
from streamlit.testing.v1 import AppTest

from app.config import settings
from app.main import app
from tests.helpers import upload_case


def test_monitor_lists_unalerted_cases_and_keeps_one_row_after_a_review(monkeypatch):
    monkeypatch.setattr(settings, "alert_min_severity", "critical")
    with TestClient(app) as client:
        case = client.post("/api/v1/investigate", json=upload_case(client)).json()
        base = "/api/v1/investigations/" + case["investigation_id"]
        filters = {"q": case["case_code"], "scope": "monitor"}
        for level in ("informational", "unknown"):
            review = {"severity": level, "confidence": "medium", "note": "Đối chiếu kết quả."}
            assert client.patch(base + "/risk", json=review).status_code == 200
            params = {**filters, "level": level}
            rows = client.get("/api/v1/alerts", params=params)
            assert rows.headers["X-Total-Count"] == "1"
            row, = rows.json()
            assert row["alert_id"] is None and row["investigation_id"] == case["investigation_id"]
            assert row["recorded_at"] == row["finished_at"] and row["alert_created_at"] is None
            assert client.get("/api/v1/alerts/summary", params={**params, "group_by": "severity", "confidence": "unrated",
                              "start_time": row["recorded_at"], "end_time": row["recorded_at"]}).json() == {level: 1}
            for more in ({"scope": "issued"}, {"confidence": "high"}, {"offset": 1}):
                assert client.get("/api/v1/alerts", params={**params, **more}).json() == []
        for level in ("critical", "informational"):
            assert client.patch(base + "/risk", json={**review, "severity": level}).status_code == 200
            row, = client.get("/api/v1/alerts", params=filters).json()
            assert row["alert_id"] and row["severity"] == level
            assert client.get("/api/v1/alerts", params={**filters, "scope": "unalerted"}).json() == []


def test_review_updates_the_result_alert_groups_and_dashboard(monkeypatch):
    monkeypatch.setattr(settings, "alert_min_severity", "critical")
    frontend = Path(__file__).resolve().parents[2] / "product/frontend/app.py"
    monkeypatch.syspath_prepend(str(frontend.parent))
    with TestClient(app) as client:
        case = client.post("/api/v1/investigate", json=upload_case(client)).json()
        base = "/api/v1/investigations/" + case["investigation_id"]
        filters = {"q": case["case_code"], "group_by": "severity"}
        assert client.get("/api/v1/alerts/summary", params=filters).json() == {}

        def local_request(method, url, **kwargs):
            kwargs.pop("timeout", None)
            target = urlsplit(url)
            actual = client.request(method, target.path + ("?" + target.query if target.query else ""), **kwargs)
            response = requests.Response()
            response.status_code, response._content = actual.status_code, actual.content
            return response

        monkeypatch.setattr(requests, "request", local_request)
        ui = AppTest.from_file(str(frontend), default_timeout=30)
        ui.session_state["nav"] = "Phân tích"
        ui.session_state["active_job"] = case["investigation_id"]
        ui.session_state["analysis_view"] = "detail"
        ui.run()

        def widget(items, label):
            return next(item for item in items if item.label == label)

        def submit(button):
            widget(ui.button, button).click().run()
            assert not ui.exception and not ui.error

        widget(ui.selectbox, "Mức nguy hiểm sau đánh giá").set_value("critical")
        widget(ui.text_area, "Lý do điều chỉnh").set_value("Đã đối chiếu bằng chứng.")
        submit("Lưu đánh giá")
        assert ui.session_state["last_result"]["risk"]["severity"] == "critical"
        alert = client.get("/api/v1/alerts", params=filters).json()[0]
        assert alert["severity"] == "critical"
        assert client.get("/api/v1/alerts/summary", params=filters).json() == {"critical": 1}

        widget(ui.selectbox, "Mức chung sau đánh giá").set_value("low")
        widget(ui.text_area, "Căn cứ đánh giá mức chung").set_value("Đã xác nhận ngữ cảnh vận hành.")
        submit("Lưu mức của cuộc điều tra")
        assert client.get(base).json()["result"]["risk"]["severity"] == "low"
        assert client.get("/api/v1/alerts/summary", params=filters).json() == {"low": 1}
        assert client.get("/api/v1/alerts/summary", params={**filters, "level": "critical"}).json() == {}
        updated = client.get("/api/v1/alerts", params={**filters, "level": "low", "confidence": "medium"}).json()
        assert len(updated) == 1 and updated[0]["alert_id"] == alert["alert_id"]
        assert updated[0]["alert_created_at"] == alert["alert_created_at"]
        assert client.get("/api/v1/metrics").json()["severity"]["low"] >= 1
        assert len(client.get(base + "/audit").json()) == 2

        ui.button(key="nav_inbox").click().run()
        ui.text_input(key="alert_query").set_value(case["case_code"]).run()
        assert any("Chưa Xử Lý</span>" in m.value for m in ui.markdown)
        ui.button(key="inspect_" + alert["alert_id"]).click().run()
        assert not any(e.label == "Theo dõi xử lý" for e in ui.expander)
        handling = widget(ui.radio, "Trạng thái xử lý")
        assert handling.options == ["Chưa Xử Lý", "Đã Xử Lý"]
        handling.set_value("closed").run()
        option_url = "/api/v1/alerts/" + alert["alert_id"]
        options = client.get(option_url + "/recommendations").json()
        assert options[0]["title"] == case["response_plan"]["steps"][0]["title"]
        widget(ui.checkbox, options[0]["title"]).check()
        widget(ui.text_area, "Ghi chú biện pháp khác (nếu có)").set_value("Đã trao đổi với chủ máy.")
        submit("Lưu trạng thái")
        submit("Danh sách cảnh báo")
        assert any("Đã Xử Lý</span>" in m.value for m in ui.markdown)
        ui.button(key="inspect_" + alert["alert_id"]).click().run()
        assert widget(ui.checkbox, options[0]["title"]).value
        assert widget(ui.text_area, "Ghi chú biện pháp khác (nếu có)").value == "Đã trao đổi với chủ máy."
        assert all("Lịch sử xử lý" not in m.value for m in ui.markdown)
        assert client.patch(option_url, json={"status": "closed", "action_ids": ["missing"]}).status_code == 422
        assert client.patch(option_url, json={"status": "new", "history_version": 0}).status_code == 409
        widget(ui.radio, "Trạng thái xử lý").set_value("new").run()
        assert not ui.checkbox and not ui.text_area
        submit("Lưu trạng thái")
        item, = client.get("/api/v1/alerts", params={"alert_id": alert["alert_id"]}).json()
        assert item["status"] == "new"
        assert item["history"][-2]["actions"] == [options[0]]
        assert item["history"][-1]["actions"] == []
        submit("Mở kết quả điều tra")
        assert ui.session_state["last_result"]["risk"]["severity"] == "low"
        assert client.patch(base + "/risk", json={"severity": None, "confidence": "medium", "note": "Tính lại."}).json()["severity"] == "critical"
        assert client.get("/api/v1/alerts/summary", params=filters).json() == {"critical": 1}
