"""Light, task-focused workspace for importing logs and reviewing investigations."""
import html
import ipaddress
import json
import os
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path

import altair as alt
import pandas as pd
import requests
import streamlit as st

import import_ui
import overview_ui
from records_ui import record_table
from time_ui import bounds_inputs, range_filter

API_BASE_URL = os.getenv("API_BASE_URL", "http://localhost:8000").rstrip("/")
SOURCES = list(overview_ui.SOURCE_NAMES)
SOURCE_NAMES = overview_ui.SOURCE_NAMES
SEVERITIES = ["critical", "high", "medium", "low", "informational", "unknown"]
LEVELS = dict(zip(SEVERITIES, ["Nghiêm trọng", "Cao", "Trung bình", "Thấp", "Thông tin", "Chưa xác định"]))
HANDLING = {"new": "Chưa Xử Lý", "closed": "Đã Xử Lý"}
STATUS = {"queued": "Đang chờ", "running": "Đang điều tra", "completed": "Hoàn thành", "failed": "Thất bại",
          "cancelled": "Đã hủy", "cancel_requested": "Đang hủy", "pending": "Chưa thực hiện", "in_progress": "Đang thực hiện", "skipped": "Bỏ qua"}
STATUS.update({"completed_with_warnings": "Hoàn tất, có giới hạn", "timed_out": "Hết thời gian", "unavailable": "Chưa hoàn tất", "llm_budget_exhausted": "Hết ngân sách AI",
               "iteration_limit": "Chưa đủ lượt xử lý", "insufficient_evidence": "Chưa đủ bằng chứng"})
CONFIDENCE = {"high": "Cao", "medium": "Trung bình", "low": "Thấp"}
FINDING_CLASSIFICATIONS = {"observed": "Đã ghi nhận trong log", "hypothesis": "Giả thuyết cần xác minh",
                           "benign_possible": "Có thể là hoạt động hợp lệ"}
FINDING_AGENTS = {"persistence": "Persistence", "c2": "C2"}
PHASES = {"verify": "Xác minh", "preserve": "Bảo toàn bằng chứng", "contain": "Cô lập", "remediate": "Khắc phục", "recover": "Khôi phục", "monitor": "Giám sát"}
NAV_GROUPS = {
    "Giám sát": [("Tổng quan", "space_dashboard"), ("Cảnh báo", "inbox"), ("Thống kê", "monitoring")],
    "Điều tra": [("Phân tích", "troubleshoot")],
    "Dữ liệu": [("Nhập log", "upload_file"), ("Kho log", "folder_open")],
    "Tra cứu": [("MITRE ATT&CK", "account_tree"), ("Kho tri thức", "menu_book")],
}
FINDING_TITLES = {
    "run_key": "Có cấu hình tự chạy khi đăng nhập", "startup": "Có thay đổi trong thư mục khởi động",
    "scheduled_task": "Có dấu hiệu tạo tác vụ định kỳ", "service": "Có dấu hiệu cấu hình dịch vụ",
    "registry_change": "Có thay đổi registry cần kiểm tra", "periodic_connection": "Có kết nối mạng lặp lại đều đặn",
    "long_dns_label": "Có truy vấn DNS dài bất thường",
}
FINDING_NOTES = {
    "run_key": "Log ghi nhận thay đổi cấu hình tự chạy khi đăng nhập. Cần xác minh người tạo và mục đích sử dụng.",
    "startup": "Log ghi nhận thay đổi tại thư mục khởi động. Kiểm tra tệp và phần mềm đã tạo thay đổi.",
    "scheduled_task": "Có dấu hiệu cấu hình tác vụ. Đối chiếu lịch chạy và lệnh thực thi.",
    "service": "Có dấu hiệu cấu hình dịch vụ. Kiểm tra đường dẫn chương trình và người thực hiện.",
    "registry_change": "Registry có thay đổi. Cần thêm ngữ cảnh để xác định thay đổi có hợp lệ hay không.",
    "periodic_connection": "Các kết nối lặp lại theo chu kỳ. Đây cũng có thể là hoạt động cập nhật hoặc giám sát hợp lệ.",
    "long_dns_label": "Một truy vấn DNS có nhãn dài. Hình dạng tên miền chưa đủ để kết luận có dữ liệu bị gửi ra ngoài.",
}
WARNINGS = {
    "Insufficient evidence: no records match the requested scope.": "Không có bản ghi khớp với phạm vi đã chọn.",
    "Evidence coverage is partial: record limit reached. Narrow the time window or datasets.": "Đã chạm giới hạn bản ghi. Hãy thu hẹp thời gian hoặc chọn ít tệp hơn.",
    "Relationship presentation reached its 500-link cap; narrow the investigation scope.": "Đã chạm giới hạn 500 liên kết. Hãy thu hẹp phạm vi.",
    "Host scope has no explicit IP mapping. Zeek events cannot be attributed to this host.": "Thiếu ánh xạ máy và IP để đối chiếu log Zeek.",
}


st.set_page_config(page_title="Multi Agent System Security", page_icon="◈", layout="wide")
st.markdown(f"<style>{Path(__file__).with_name('style.css').read_text(encoding='utf-8')}</style>", unsafe_allow_html=True)


def esc(value):
    return html.escape(str(value if value is not None else "—"))


def api(method, path, **kwargs):
    try:
        response = requests.request(method, API_BASE_URL + path, timeout=kwargs.pop("timeout", 20), **kwargs)
        response.raise_for_status()
        return response.text if kwargs.get("params", {}).get("format") == "markdown" else response.json()
    except (requests.RequestException, ValueError) as exc:
        detail = str(exc)
        if isinstance(exc, requests.HTTPError):
            try:
                detail = exc.response.json().get("detail", detail)
            except ValueError:
                pass
        st.error(f"Không thể hoàn tất yêu cầu. {detail}")
        return None


def parsed(value):
    return datetime.fromisoformat(str(value).replace("Z", "+00:00")).astimezone(timezone.utc)


def stamp(value, short=False):
    if not value:
        return "—"
    try:
        return parsed(value).strftime("%d/%m · %H:%M" if short else "%d/%m/%Y · %H:%M:%S UTC")
    except (ValueError, TypeError):
        return str(value)


def ms(value):
    if value is None:
        return "—"
    return f"{value / 1000:,.2f} s" if value >= 1000 else f"{value:,.1f} ms"


def badge(value, labels=LEVELS):
    css = value if value in SEVERITIES else "neutral"
    return f'<span class="badge {css}">{esc(labels.get(value, value))}</span>'


def section(title, subtitle=None):
    st.markdown(f'<h3 class="section-title">{esc(title)}</h3>' +
                (f'<div class="section-note">{esc(subtitle)}</div>' if subtitle else ""), unsafe_allow_html=True)


def empty(title, description, icon="◎"):
    st.markdown(f'<div class="empty-state"><div class="empty-symbol">{esc(icon)}</div><strong>{esc(title)}</strong><p>{esc(description)}</p></div>', unsafe_allow_html=True)


def kpis(items):
    for col, (label, value, note, tone) in zip(st.columns(len(items)), items):
        with col:
            st.markdown(f'<div class="kpi"><div class="kpi-label">{esc(label)}</div><div class="kpi-value {esc(tone)}">{esc(value)}</div><div class="kpi-note">{esc(note)}</div></div>', unsafe_allow_html=True)


def navigate(page):
    st.session_state.nav = page
    if page == "Cảnh báo":
        st.session_state.pop("selected_alert", None)
    if page == "Phân tích":
        open_job(None)
        st.session_state.analysis_view = "list"


def new_investigation():
    navigate("Phân tích")
    st.session_state.analysis_view = "create"
    for key in list(st.session_state):
        if key.startswith(("scope_", "analysis_bounds_")) or key == "pending_selection":
            del st.session_state[key]


def open_job(identifier, navigate_to=None):
    st.session_state.active_job = identifier
    st.session_state.job_status = None
    st.session_state.last_result = None
    st.session_state.terminal_job = None
    st.session_state.result_rendered = None
    if identifier:
        st.session_state.analysis_view = "detail"
    if navigate_to:
        st.session_state.nav = navigate_to


def refresh_result(identifier):
    st.session_state.pop(f"markdown_{identifier}", None)
    job = api("GET", f"/api/v1/investigations/{identifier}")
    if job:
        st.session_state.last_result = job.get("result")
        st.session_state.terminal_job = job
    else:
        # Let job_panel retry the saved result on the next run.
        st.session_state.terminal_job = None
        st.session_state.last_result = None


def chart_style(chart):
    return chart.configure(background="transparent").configure_view(strokeWidth=0).configure_axis(
        labelColor="#52647C", titleColor="#172B4D", gridColor="#E3EAF3", domain=False,
        labelFont="Segoe UI", titleFont="Segoe UI", labelFontSize=13, titleFontSize=13,
    ).configure_legend(labelColor="#344967", titleColor="#344967", orient="bottom", title=None)


def pagination(key, has_more, *, total=None, page_size=5):
    page_number = st.session_state.get(key, 0)
    if not page_number and not has_more:
        return
    if total is not None:
        pages = max(1, (total + page_size - 1) // page_size)
        with st.container(key=f"pager_{key}", horizontal=True, vertical_alignment="center"):
            st.markdown(f'<span class="pagination-summary">{page_number * page_size + 1}–'
                        f'{min((page_number + 1) * page_size, total)} / {total:,} kết quả · Trang {page_number + 1}/{pages}</span>',
                        unsafe_allow_html=True)
            with st.container(horizontal=True, horizontal_alignment="right", vertical_alignment="center"):
                if st.button("Trước", icon=":material/chevron_left:", key=f"{key}_prev", disabled=page_number == 0):
                    st.session_state[key] = page_number - 1
                    st.rerun()
                start = max(0, min(page_number - 1, pages - 3))
                for number in range(start, min(start + 3, pages)):
                    if st.button(str(number + 1), key=f"{key}_goto_{number}",
                                 type="primary" if number == page_number else "secondary",
                                 help=f"Trang {number + 1} / {pages}"):
                        st.session_state[key] = number
                        st.rerun()
                if st.button("Sau", icon=":material/chevron_right:", key=f"{key}_next", disabled=not has_more):
                    st.session_state[key] = page_number + 1
                    st.rerun()
        return
    left, middle, right = st.columns([1, 4, 1])
    if left.button("← Trước", key=f"{key}_prev", disabled=page_number == 0, width="stretch"):
        st.session_state[key] = page_number - 1
        st.rerun()
    middle.caption(f"Trang {page_number + 1}")
    if right.button("Sau →", key=f"{key}_next", disabled=not has_more, width="stretch"):
        st.session_state[key] = page_number + 1
        st.rerun()


def input_logs_view(scope, result=None):
    identifiers = list(dict.fromkeys(scope.get("dataset_ids") or
                                    ([scope["dataset_id"]] if scope.get("dataset_id") else [])))
    if not identifiers:
        return []
    datasets = api("GET", "/api/v1/datasets", params={"ids": identifiers})
    by_id = {item["dataset_id"]: item for item in datasets or []}
    counts = Counter(event.get("dataset_id") for event in (result or {}).get("evidence", []))
    with st.container(border=True, key="investigation_input_logs"):
        section("Log đầu vào", f"{len(identifiers)} tệp được chọn cho lượt phân tích này")
        st.caption(f"Phạm vi: {stamp(scope.get('start_time'))} → {stamp(scope.get('end_time'))}")
        targets = []
        if scope.get("host"):
            targets.append(f"Host: {scope['host']}")
        if scope.get("ip"):
            targets.append(f"IP: {scope['ip']}")
        st.caption(" · ".join(targets) if targets else "Áp dụng cho tất cả host và IP trong các tệp đã chọn.")
        rows = []
        for identifier in identifiers:
            item = by_id.get(identifier, {})
            sources = (item.get("metadata") or {}).get("source_counts") or {item.get("source"): 0}
            sources = [SOURCE_NAMES.get(source, source) for source in sources if source]
            rows.append({"Tệp log": item.get("filename") or identifier,
                         "Nguồn log": ", ".join(sources) or "Chưa có thông tin",
                         "Tổng bản ghi trong tệp": item.get("total_records"),
                         "Bản ghi đã dùng": counts[identifier] if result is not None else None,
                         "Dataset ID": identifier})
        st.dataframe(rows, hide_index=True, width="stretch", row_height=42,
                     height=38 + 42 * min(len(rows), 5),
                     column_config={"Tệp log": st.column_config.TextColumn(width="large"),
                                    "Bản ghi đã dùng": st.column_config.NumberColumn(format="%d"),
                                    "Tổng bản ghi trong tệp": st.column_config.NumberColumn(format="%d")})
        if result is None:
            st.caption("Số bản ghi đã dùng sẽ hiển thị khi có kết quả phân tích.")
        else:
            st.caption("Bản ghi đã dùng là dữ liệu trong kết quả sau khi lọc thời gian, host/IP và giới hạn xử lý. "
                       "Tệp có 0 bản ghi không đóng góp dữ liệu vào kết quả này.")
    return datasets or []


@st.fragment(run_every=None if st.session_state.get("terminal_job") else "2s")
def job_panel():
    identifier = st.session_state.get("active_job")
    if not identifier:
        return
    cached = st.session_state.get("terminal_job")
    job = cached if cached and cached["investigation_id"] == identifier else api("GET", f"/api/v1/investigations/{identifier}")
    if not job:
        return
    st.subheader(job["name"])
    st.caption(f'{job["case_code"]} · Tạo lúc {stamp(job.get("created_at"))} · {STATUS.get(job["status"], job["status"])}')
    with st.popover("Quản lý cuộc điều tra", icon=":material/edit:"):
        with st.form(f"rename_{identifier}"):
            name = st.text_input("Tên cuộc điều tra", value=job["name"], max_chars=160)
            if st.form_submit_button("Lưu tên"):
                if not name.strip():
                    st.warning("Nhập tên để lưu thay đổi.")
                elif api("PATCH", f"/api/v1/investigations/{identifier}", json={"name": name.strip()}):
                    open_job(identifier)
                    st.session_state.pop(f"markdown_{identifier}", None)
                    st.rerun()
        if st.button("Phân tích lại với phạm vi này", key=f"repeat_{identifier}"):
            repeat_job(job)
            st.rerun()
    previous = st.session_state.get("job_status")
    state = job["status"]
    st.session_state.job_status = state
    if job.get("result"):
        st.session_state.last_result = job["result"]
        revision = (identifier, state, job.get("progress"),
                    len(job["result"].get("assessments", [])),
                    (job["result"].get("timings") or {}).get("llm_calls", 0))
        if st.session_state.get("publication_revision") != revision:
            st.session_state.publication_revision = revision
            st.rerun()
    if not job.get("result"):
        input_logs_view(job.get("scope", {}))
    if state in {"queued", "running", "cancel_requested"}:
        with st.container(border=True):
            st.markdown(f"**◌ {STATUS.get(state, state)}** · {job.get('progress', '')}")
            st.caption(f"Bắt đầu lúc {stamp(job.get('created_at'))}")
            if job.get("attempt_count", 0) > 1:
                st.caption(f"Lần thực thi {job['attempt_count']} · tiếp tục sau gián đoạn của worker.")
            if st.button("Hủy điều tra", key="cancel_active", disabled=state == "cancel_requested"):
                api("POST", f"/api/v1/investigations/{identifier}/cancel")
                st.rerun()
    else:
        st.session_state.terminal_job = job
        if job.get("result"):
            st.session_state.last_result = job["result"]
            if previous != state or not st.session_state.get("result_rendered") == identifier:
                st.session_state.result_rendered = identifier
                st.rerun()
        elif state == "cancelled":
            st.info("Cuộc điều tra đã được hủy.")
        else:
            st.error(job.get("error") or f"Cuộc điều tra: {STATUS.get(state, state)}")


def event_table(events, key, height=310, selectable=False):
    if not events:
        empty("Chưa có bằng chứng phù hợp", "Thử thay đổi từ khóa hoặc nguồn dữ liệu.", "▤")
        return
    rows = [{"Thời gian (UTC)": stamp(e.get("timestamp")), "Nguồn": SOURCE_NAMES.get(e.get("source"), e.get("source")),
             "Host": e.get("host") or "—", "Sự kiện": str(e.get("event_id") or "—"),
             "Mô tả": e.get("description", ""), "Evidence ID": e.get("evidence_id", "")} for e in events]
    columns = ["Mô tả", "Thời gian (UTC)", "Nguồn", "Host"]
    if selectable:
        return record_table(events, rows, key=key, id_field="evidence_id", columns=columns, max_rows=7,
                            column_config={"Mô tả": st.column_config.TextColumn(width="large")})
    st.dataframe(rows, column_order=columns, hide_index=True, width="stretch",
                 height=min(height, 38 + 42 * len(rows)), row_height=42, key=key)


def findings_view(result):
    findings = result.get("findings", [])
    if not findings:
        st.caption("Chưa thấy dấu vết đạt ngưỡng trong các bản ghi đã phân tích.")
        return
    selected = 0
    if len(findings) > 1:
        priorities = {level: rank for rank, level in enumerate(SEVERITIES)}
        ordered = sorted(range(len(findings)), key=lambda i: priorities.get(findings[i]["severity"], len(priorities)))
        key = f"finding_{result['investigation_id']}"
        if (reviewed := st.session_state.pop(key + "_reviewed", None)) is not None:
            st.session_state[key] = reviewed
        selected = st.selectbox(f"Dấu vết ghi nhận ({len(findings)})", ordered,
                                format_func=lambda i: f"#{i + 1} · {FINDING_TITLES.get(findings[i]['rule_id'], findings[i]['title'])} · {LEVELS[findings[i]['severity']]}",
                                key=key)
    item = findings[selected]
    title = FINDING_TITLES.get(item["rule_id"], item["title"])
    note = FINDING_NOTES.get(item["rule_id"], item["severity_reason"])
    st.markdown(f'<div class="finding-card">{badge(item["severity"])}<span class="meta-inline">Độ tin cậy {esc(CONFIDENCE.get(item["confidence"], item["confidence"]))}</span><h3>{esc(title)}</h3><p>{esc(note)}</p></div>', unsafe_allow_html=True)
    with st.expander("Lý do đánh giá & thông tin kỹ thuật"):
        st.write(item["severity_reason"])
        st.caption(f"Phân loại: {FINDING_CLASSIFICATIONS.get(item['classification'], item['classification'])}")
        st.caption(f"Tác tử: {FINDING_AGENTS.get(item['agent'], item['agent'])} · Mã quy tắc: `{item['rule_id']}`")
        for mapping in item.get("knowledge_mapping", []):
            st.caption(f"Mã tham chiếu: `{mapping['native_id']}` · Phiên bản nguồn: `{mapping['provenance']['source_revision']}`"
                       f" · Vị trí trong nguồn: `{mapping['provenance']['locator']}`")
        for reference in item.get("attack", []):
            st.markdown(f"Kỹ thuật MITRE ATT&CK có thể liên quan: [{reference['technique_id']} · {reference['name']}]({reference['source']})")
    related = [e for e in result.get("evidence", []) if e["evidence_id"] in item.get("evidence_ids", [])]
    with st.expander(f"Bằng chứng hỗ trợ · {len(related)}"):
        event_table(related, "finding_evidence", 245)
    if item.get("limitations"):
        with st.expander(f"Giới hạn kết luận · {len(item['limitations'])}"):
            for line in item["limitations"]:
                st.write(f"• {line}")
    with st.expander("Đánh giá lại dấu vết đã chọn"):
        with st.form(f"review_{item['id']}"):
            severity = st.selectbox("Mức nguy hiểm sau đánh giá", SEVERITIES, index=SEVERITIES.index(item["severity"]), format_func=LEVELS.get)
            note = st.text_area("Lý do điều chỉnh", placeholder="Ghi rõ ngữ cảnh và bằng chứng hỗ trợ…", max_chars=1000)
            if st.form_submit_button("Lưu đánh giá", type="primary", disabled=result.get("status") in {"queued", "running"}):
                if not note.strip():
                    st.warning("Nhập lý do để lưu đánh giá và nhật ký thay đổi.")
                elif api("PATCH", f"/api/v1/investigations/{result['investigation_id']}/findings/{item['id']}", json={"severity": severity, "note": note.strip()}):
                    if len(findings) > 1:
                        st.session_state[key + "_reviewed"] = selected
                    refresh_result(result["investigation_id"])
                    st.session_state.notice = f"Đã lưu mức {LEVELS[severity]} cho dấu vết #{selected + 1}."
                    st.rerun()


def hypotheses_view(result):
    proposals = result.get("hypotheses", [])
    if not proposals:
        return
    st.subheader("Giả thuyết AI cần đánh giá")
    st.caption("Các đề xuất này được theo dõi riêng và chưa tự làm tăng mức rủi ro hay phát cảnh báo.")
    for index, proposal in enumerate(proposals, 1):
        supported = proposal.get("status") == "supported_observation"
        label = "Khớp quan sát trong log" if supported else "Chưa đủ bằng chứng kiểm chứng"
        with st.expander(f"{index}. {proposal['statement']}"):
            st.write(label)
            st.write("Giải thích lành tính:", proposal["benign_explanation"])
            st.write("Cần thu thập thêm:", proposal["next_evidence"])
            st.caption("Bằng chứng: " + ", ".join(proposal["evidence_ids"]))
            st.caption("Khớp quan sát không đồng nghĩa xác nhận hành vi độc hại.")


def recommendations_view(result):
    section("Biện pháp đề xuất")
    plan = result.get("response_plan")
    if not plan:
        # Old investigations remain readable; never call a provider while rendering.
        groups = {}
        for finding in result.get("findings", []):
            for action in finding.get("recommendations", []):
                groups.setdefault(action["phase"], []).append(action)
        steps = []
        for phase, actions in groups.items():
            unique = lambda field: " ".join(dict.fromkeys(a.get(field, "") for a in actions if a.get(field)))
            steps.append({"title": PHASES.get(phase, phase), "action": unique("action"),
                          "condition": unique("condition"), "verification": unique("verification"),
                          "evidence_ids": list(dict.fromkeys(ref for a in actions for ref in a.get("evidence_ids", [])))})
        plan = {"source": "local_playbook", "status": "legacy", "steps": steps,
                "summary": "Kết quả cũ chưa có bản tổng hợp AI. Dưới đây là các biện pháp đã lưu, được gộp để đọc một lần."}
    if plan.get("source") == "ai":
        st.caption(f"AI đề xuất · {str(plan.get('provider', '')).title()}")
    elif plan.get("status") == "offline":
        st.caption("Hướng dẫn cục bộ · Chế độ Offline")
    elif plan.get("status") != "legacy":
        detail = plan.get("error_message") or plan.get("error") or "Chưa có nhận định AI đầy đủ."
        st.warning(f"{detail} Đang hiển thị playbook thay thế.")
    st.write(plan.get("summary", ""))
    steps = plan.get("steps", [])
    for index, step in enumerate(steps, 1):
        st.markdown(f'<div class="plan-step"><span>{index}</span><div><strong>{esc(step["title"])}</strong><p>{esc(step["action"])}</p><small>{esc(step.get("condition", ""))}</small></div></div>', unsafe_allow_html=True)
    evidence = {e["evidence_id"]: e for e in result.get("evidence", [])}
    if steps or plan.get("limitations"):
        with st.expander("Kiểm tra kết quả và đối chiếu bằng chứng"):
            for step in steps:
                st.markdown(f"**{step['title']}**")
                if step.get("knowledge_ref_ids"):
                    st.caption("Mã nguồn tri thức · " + ", ".join(step["knowledge_ref_ids"]))
                st.write(step.get("verification", ""))
                for ref in dict.fromkeys(step.get("evidence_ids", [])):
                    event = evidence.get(ref, {})
                    st.caption(f"{SOURCE_NAMES.get(event.get('source'), 'Bằng chứng')} · {stamp(event.get('timestamp'), True)} · {ref}")
            for line in plan.get("limitations", []):
                st.caption(line)


def timeline_view(result, show_table=True):
    timeline = result.get("timeline", [])
    section("Diễn biến theo nguồn log")
    if not timeline:
        empty("Chưa có sự kiện trong timeline", "Chọn thêm nguồn log hoặc mở rộng khoảng thời gian.")
        return
    frame = pd.DataFrame(timeline)
    # Sysmon and Zeek may mix whole seconds and fractional seconds in one result.
    frame["timestamp"] = pd.to_datetime(frame["timestamp"], format="ISO8601", utc=True)
    span = (frame.timestamp.max() - frame.timestamp.min()).total_seconds()
    frequency = "1min" if span < 7200 else "1h" if span < 172800 else "1D"
    counts = frame.groupby([pd.Grouper(key="timestamp", freq=frequency), "source"]).size().reset_index(name="Sự kiện")
    counts["UTC"] = counts["timestamp"].dt.strftime("%d/%m/%Y %H:%M")
    present = [source for source in SOURCES if source in set(counts["source"])]
    counts["Nguồn"] = counts["source"].map(SOURCE_NAMES)
    chart = alt.Chart(counts).mark_bar(size=14 if len(counts) <= 40 else 5, cornerRadiusTopLeft=2, cornerRadiusTopRight=2).encode(
        x=alt.X("timestamp:T", title="Thời gian (UTC)", scale=alt.Scale(type="utc"),
                axis=alt.Axis(tickCount=5, format="%H:%M" if span < 86400 else "%d/%m", labelOverlap=True)), y=alt.Y("Sự kiện:Q", title="Số sự kiện", axis=alt.Axis(tickMinStep=1)),
        color=alt.Color("Nguồn:N", title=None, scale=alt.Scale(domain=[SOURCE_NAMES[key] for key in present], range=[SOURCE_COLORS[key] for key in present])),
        tooltip=["UTC:N", "Nguồn:N", "Sự kiện:Q"],
    ).properties(height=225)
    st.altair_chart(chart_style(chart), width="stretch", theme=None)
    st.caption(f"Độ chia: {dict(zip(['1min', '1h', '1D'], ['1 phút', '1 giờ', '1 ngày']))[frequency]} · {len(timeline)} sự kiện trong kết quả trả về")
    if show_table:
        event_table(sorted(timeline, key=lambda e: parsed(e["timestamp"])), "timeline_events", 340)


def relationships_view(result):
    relations = result.get("relationships", [])
    section("Chuỗi liên kết bằng chứng", "Liên kết có khóa đối chiếu được phân biệt với giả thuyết cần xác minh.")
    if not relations:
        empty("Chưa có liên kết đủ điều kiện", "Cần bằng chứng endpoint và mạng trong cùng phạm vi để đối chiếu.", "⇄")
        return
    index = st.selectbox("Liên kết", range(len(relations)), format_func=lambda i: f"{i + 1:02d} · {'Đối chiếu được hỗ trợ' if relations[i]['type'] == 'supported_correlation' else 'Giả thuyết'} · Độ tin cậy {CONFIDENCE.get(relations[i]['confidence'], relations[i]['confidence'])}")
    item = relations[index]
    st.info(item.get("reason", ""))
    st.caption("Khóa đối chiếu: " + json.dumps(item.get("join_keys", {}), ensure_ascii=False))
    evidence = {e["evidence_id"]: e for e in result.get("evidence", [])}
    for identifier in item.get("evidence_ids", [])[:12]:
        event = evidence.get(identifier)
        if event:
            st.markdown(f'<div class="chain-event"><div class="chain-marker">●</div><div><div class="chain-meta">{esc(stamp(event["timestamp"]))} · {esc(SOURCE_NAMES.get(event["source"], event["source"]))}</div><strong>{esc(event.get("description"))}</strong><div class="chain-meta">{esc(event.get("host"))} · {esc(identifier)}</div></div></div>', unsafe_allow_html=True)
        else:
            st.caption(f"Evidence {identifier} · không nằm trong tập bản ghi trả về")
    if len(item.get("evidence_ids", [])) > 12:
        st.caption("Hiển thị 12 mốc đầu; toàn bộ bằng chứng nằm trong báo cáo JSON.")
    for line in item.get("limitations", []):
        st.caption(f"Giới hạn: {line}")


def evidence_view(result, datasets=None):
    left, right = st.columns([2, 1])
    search = left.text_input("Tìm bằng chứng", placeholder="Tên tiến trình, IP, registry, evidence ID…", key="evidence_search")
    sources = right.multiselect("Nguồn log", sorted({e["source"] for e in result.get("evidence", [])}),
                                format_func=SOURCE_NAMES.get, key="evidence_sources", placeholder="Tất cả nguồn")
    filenames = {d["dataset_id"]: d["filename"] for d in datasets or []}
    dataset_ids = list(dict.fromkeys(result.get("dataset_ids") or [e.get("dataset_id") for e in result.get("evidence", [])]))
    files = st.multiselect("Tệp log", [identifier for identifier in dataset_ids if identifier],
                           format_func=lambda identifier: f"{filenames.get(identifier, identifier)} · {identifier[:8]}",
                           key=f'evidence_files_{result["investigation_id"]}', placeholder="Tất cả tệp trong phân tích")
    events = [e for e in result.get("evidence", []) if (not sources or e["source"] in sources)
              and (not files or e.get("dataset_id") in files)
              and search.casefold() in json.dumps(e, ensure_ascii=False).casefold()]
    with st.popover("Lọc thời gian bảng bằng chứng", icon=":material/tune:"):
        if st.checkbox("Giới hạn thời gian sự kiện", key=f'evidence_range_{result["investigation_id"]}'):
            window = bounds_inputs(f'evidence_{result["investigation_id"]}', parsed(result["scope"]["start_time"]),
                                   parsed(result["scope"]["end_time"]))
            events = [e for e in events if window[0] <= parsed(e["timestamp"]) <= window[1]] if window else []
    coverage = result.get("coverage", {})
    st.caption(f"Hiển thị {len(events)} / {len(result.get('evidence', []))} bằng chứng trả về · {coverage.get('matching_records', 0):,} bản ghi khớp phạm vi")
    st.caption("Chọn dòng để đọc trường chuẩn hóa và log gốc.")
    event = event_table(events, "all_evidence", selectable=True)
    if event:
        with st.container(border=True):
            section("Bản ghi đã chọn")
            st.write("Tệp log:", filenames.get(event.get("dataset_id"), event.get("dataset_id") or "Chưa có thông tin"))
            st.caption(f'{event["evidence_id"]} · Dataset {event.get("dataset_id")} · Dòng {event.get("record_index")}')
            version = st.segmented_control("Dạng bản ghi", ["Chuẩn hóa", "Log gốc"], default="Chuẩn hóa", required=True)
            st.json(event.get("normalized" if version == "Chuẩn hóa" else "raw", {}), expanded=1)
    windows = result.get("coverage", {}).get("network_windows", {})
    if windows:
        with st.expander("Khoảng thu kết nối theo nguồn (UTC)"):
            st.table([{"Nguồn": SOURCE_NAMES[src], "Bắt đầu": w["first"], "Kết thúc": w["last"]} for src, w in windows.items()])
    if result.get("flow_matches"):
        matches = result["flow_matches"]
        with st.expander(f"Đối chiếu Sysmon và Zeek · {len(matches)} sự kiện mạng khớp"):
            st.caption("Cùng IP/cổng hai đầu, giao thức và lệch tối đa 2 giây trong tập bằng chứng trả về. Nếu có nhiều ứng viên, bảng hiển thị bản ghi gần nhất.")
            by_id = {e["evidence_id"]: e for e in result["evidence"]}
            rows = []
            for pair in matches:
                endpoint = by_id[pair["endpoint_id"]]
                flow = by_id[pair["flow_id"]]["normalized"]
                rows.append({"Máy": endpoint["host"], "Thời gian UTC": endpoint["timestamp"],
                             "IP đích": flow["dest_ip"], "Cổng đích": flow["dest_port"], "Zeek UID": flow.get("zeek_uid"),
                             "Lệch (ms)": pair["skew_ms"], "Ứng viên": pair["candidates"],
                             "ID Sysmon": pair["endpoint_id"], "ID Zeek": pair["flow_id"]})
            st.dataframe(rows, hide_index=True, width="stretch")
    if result.get("process_tree"):
        with st.expander(f"Quan hệ tiến trình · {len(result['process_tree'])} bản ghi"):
            st.dataframe([{k: n.get(k) for k in ("host", "image", "process_guid", "parent_process_guid", "parent_evidence_ids", "evidence_id")} for n in result["process_tree"]], hide_index=True, width="stretch")
    statistics = [f["statistics"] for f in result.get("findings", []) if f.get("statistics")]
    if statistics:
        with st.expander("Thống kê kết nối định kỳ · beaconing"):
            st.dataframe([{k: v for k, v in item.items() if k != "evidence_ids"} for item in statistics], hide_index=True, width="stretch")


def activity_view(result):
    timings = result.get("timings", {})
    tokens = timings.get("tokens", {})
    if timings.get("unreported_token_reservation", 0):
        st.caption(f"Đang dự phòng {timings['unreported_token_reservation']:,} token cho request chưa có usage xác nhận. Phần này không cộng vào số token đã đo.")
    kpis([("Thời gian điều tra", ms(timings.get("total_ms")), "Tổng thời gian xử lý", ""),
          ("Lượt gọi mô hình", timings.get("llm_calls", 0), f"Chế độ {result.get('mode')}", ""),
          ("Tokens", f"{sum(v for v in tokens.values() if isinstance(v, (int, float))):,}", "Prompt + completion", "")])
    section("Các agent chuyên trách")
    for item in result.get("assessments", []):
        state = item.get("status", "unknown")
        with st.expander(f"{item.get('agent', 'Agent')} · {'Luật offline' if state == 'offline' else STATUS.get(state, state)}"):
            assessment = item.get("assessment") or {}
            if assessment.get("knowledge_ref_ids"):
                st.caption("Mã nguồn tri thức · " + ", ".join(assessment["knowledge_ref_ids"]))
            st.write(assessment.get("text") or item.get("error_message") or item.get("error") or "Không có nhận định bổ sung từ mô hình.")
            st.caption("Nhận định của mô hình là giả thuyết; cần đối chiếu với bằng chứng.")
            for limitation in assessment.get("limitations", []):
                st.caption(limitation)
    traces = timings.get("tool_trace", [])
    if traces:
        section("Thời gian thực thi công cụ")
        chart = alt.Chart(pd.DataFrame(traces)).mark_bar(color="#78B8E8", cornerRadiusEnd=3).encode(
            x=alt.X("runtime_ms:Q", title="Thời gian (ms)"), y=alt.Y("tool:N", title=None, sort="-x"),
            tooltip=["agent:N", "tool:N", alt.Tooltip("runtime_ms:Q", format=".2f"), "result_count:Q"],
        ).properties(height=min(320, max(120, len(traces) * 25)))
        st.altair_chart(chart_style(chart), width="stretch", theme=None)
        with st.expander("Chi tiết các lượt gọi công cụ"):
            st.dataframe(traces, hide_index=True, width="stretch")
    with st.expander("Phạm vi, độ bao phủ và kiểm chứng"):
        st.json({"coverage": result.get("coverage"), "verification": result.get("verification"), "plan": result.get("plan"), "tokens": tokens})


def reports_view(result):
    import knowledge_ui
    identifier = result["investigation_id"]
    key = f"markdown_{identifier}"
    if key not in st.session_state:
        report = api("GET", f"/api/v1/investigations/{identifier}/report", params={"format": "markdown"})
        if report is not None:
            st.session_state[key] = report
    with st.container(horizontal=True):
        if key in st.session_state:
            st.download_button("Tải báo cáo Markdown", st.session_state[key], f"{result.get('case_code') or identifier}.md",
                               mime="text/markdown", icon=":material/download:", type="primary")
        st.download_button("Tải dữ liệu JSON", json.dumps(result, ensure_ascii=False, indent=2),
                           f"{result.get('case_code') or identifier}.json", mime="application/json", icon=":material/download:")
    knowledge_ui.report_view(result)
    with st.expander("Nhật ký đánh giá và xử lý"):
        if st.checkbox("Tải nhật ký thay đổi", key=f"audit_{identifier}"):
            entries = api("GET", f"/api/v1/investigations/{identifier}/audit") or []
            if entries:
                st.dataframe(entries, hide_index=True, width="stretch")
            else:
                st.caption("Chưa có đánh giá hoặc cập nhật biện pháp.")


def results_view(result):
    if not result:
        return
    scope = result.get("scope", {})
    datasets = input_logs_view(scope, result)
    severity = result.get("risk", {}).get("severity", "unknown")
    evidence = result.get("evidence", [])
    publication = result.get("publication", {})
    if publication.get("enrichment") == "pending":
        st.info("Đã lưu kết quả phát hiện sơ bộ. AI đang bổ sung nhận định và biện pháp; cảnh báo đủ điều kiện đã được phát.")
    elif publication.get("enrichment") in {"incomplete", "interrupted"}:
        st.warning("Phần AI chưa hoàn tất. Findings và bằng chứng đã lưu vẫn có thể xem; hãy đọc các giới hạn bên dưới.")
    coverage = result.get("coverage") or {}
    if "scanned_records" in coverage:
        st.caption(f"Đã quét {coverage['scanned_records']:,}/{coverage.get('matching_records', 0):,} bản ghi trong phạm vi.")
    verification = result.get("verification") or {}
    if verification.get("status") == "checks_passed":
        st.caption("Đã kiểm tra tham chiếu và điều kiện luật. Ý nghĩa tấn công và mức tác động vẫn cần chuyên viên xác nhận.")
    ai_coverage = coverage.get("ai", {})
    for role, viewed in ai_coverage.items():
        st.caption(f"AI {role}: đã nhận tham chiếu tới {viewed['seen_records']:,}/{viewed['scanned_records']:,} bản ghi; không đồng nghĩa đã đọc toàn bộ log.")
    sources = {e["source"] for e in evidence}
    host = scope.get("host") or scope.get("ip") or f"{len(result.get('dataset_ids') or [result.get('dataset_id')])} tệp log"
    risk = result.get("risk", {})
    review = risk.get("case_review")
    basis = "Theo đánh giá của chuyên viên" if review else "Theo dấu vết có mức nguy hiểm cao nhất"
    if not review and not result.get("findings"):
        basis = "Chưa ghi nhận dấu vết đủ để xếp mức nguy hiểm"
    st.markdown(f'<div class="case-risk {esc(severity)}"><div><span>Mức nguy hiểm của cuộc điều tra</span>'
                f'<strong>{esc(LEVELS.get(severity, severity))}</strong><small>{esc(basis)}</small></div>'
                f'<div class="risk-scope">{esc(host)}<br>{len(result.get("findings", [])):,} dấu vết</div></div>', unsafe_allow_html=True)
    if review:
        st.write("Lý do đánh giá:", review["note"])
    if (result.get("timings") or {}).get("alert_created_at"):
        alert_level = risk.get("alert_severity")
        st.caption("Đã tạo cảnh báo" + (f" · Mức {LEVELS[alert_level]}" if alert_level else "")
                   + f" · {stamp(result['timings']['alert_created_at'])}")
        if risk.get("meets_alert_threshold") is False:
            st.caption("Mức hiện tại thấp hơn ngưỡng phát cảnh báo hoặc độ tin cậy chưa đạt ngưỡng. Cảnh báo đã phát vẫn được lưu để theo dõi lịch sử.")
    elif not result.get("findings") and not review:
        st.caption("Chưa tạo cảnh báo vì lượt phân tích chưa ghi nhận dấu vết.")
    else:
        policy = risk.get("alert_policy")
        detail = (f"Ngưỡng tạo cảnh báo: mức {LEVELS[policy['severity']]}, độ tin cậy {CONFIDENCE[policy['confidence']]} trở lên."
                  if policy else "Kết quả đã lưu chưa ghi nhận cảnh báo đạt ngưỡng.")
        st.caption(f"Chưa tạo cảnh báo. {detail}")
    with st.expander("Đánh giá lại mức nguy hiểm của cuộc điều tra"):
        with st.form(f"case_risk_{result['investigation_id']}"):
            options = ["auto", *SEVERITIES] if review else SEVERITIES
            selection = st.selectbox("Mức chung sau đánh giá", options, index=options.index(severity),
                                     format_func=lambda s: LEVELS.get(s, "Tính lại từ các dấu vết"))
            confidence = st.selectbox("Độ tin cậy của đánh giá", list(CONFIDENCE), format_func=CONFIDENCE.get,
                                      index=list(CONFIDENCE).index((review or {}).get("confidence", "medium")))
            reason = st.text_area("Căn cứ đánh giá mức chung", max_chars=1000)
            if st.form_submit_button("Lưu mức của cuộc điều tra", type="primary", disabled=result.get("status") in {"queued", "running"}):
                if not reason.strip():
                    st.warning("Nhập căn cứ đánh giá để lưu vào nhật ký.")
                elif api("PATCH", f"/api/v1/investigations/{result['investigation_id']}/risk",
                         json={"severity": None if selection == "auto" else selection, "confidence": confidence, "note": reason.strip()}):
                    refresh_result(result["investigation_id"])
                    st.session_state.notice = "Đã cập nhật mức chung và đối chiếu ngưỡng cảnh báo."
                    st.rerun()
    st.caption(f"{len(evidence):,} bản ghi · {stamp(scope.get('start_time'), True)} – {stamp(scope.get('end_time'), True)} UTC")
    coverage = result.get("coverage") or {}
    for warning in result.get("warnings", []):
        if warning == "Evidence coverage is partial: record limit reached. Narrow the time window or datasets." and isinstance(coverage.get("matching_records"), int):
            used = coverage.get("returned_records", len(evidence))
            st.info(f"Đã phân tích {used:,} trong {coverage['matching_records']:,} bản ghi thuộc phạm vi. Chọn khoảng thời gian ngắn hơn để xem kỹ từng sự kiện.")
        elif warning == "AI response: insufficient_evidence":
            st.info("Lượt phân tích này chưa có đủ bằng chứng cho bước đề xuất biện pháp.")
        elif warning != "OFFLINE: deterministic investigation; no LLM was called.":
            st.warning(WARNINGS.get(warning, warning))
    tabs = st.tabs(["Nhận định", "Bằng chứng", "Biện pháp", "Báo cáo"])
    with tabs[0]:
        missing = []
        if "sysmon" not in sources:
            missing.append("Sysmon cho dấu vết duy trì truy cập")
        if not any(s.startswith("zeek_") for s in sources):
            missing.append("Zeek cho dấu hiệu C2")
        if missing:
            st.caption("Thiếu dữ liệu · " + " · ".join(missing))
        findings_view(result)
        hypotheses_view(result)
    with tabs[1]:
        evidence_view(result, datasets)
        with st.expander("Diễn biến theo thời gian"):
            timeline_view(result)
        with st.expander("Liên kết Sysmon và Zeek"):
            relationships_view(result)
        with st.expander("Thông tin kỹ thuật & hoạt động AI"):
            st.write(result.get("summary", ""))
            st.caption(result.get("risk", {}).get("reason", ""))
            activity_view(result)
    with tabs[2]:
        recommendations_view(result)
    with tabs[3]:
        reports_view(result)


def job_rows(jobs):
    return [{"Mã điều tra": job["case_code"], "Tên cuộc điều tra": job["name"],
             "Tệp chính": job.get("filename") or "—", "Trạng thái": STATUS.get(job["status"], job["status"]),
             "Mức ưu tiên": LEVELS.get(job.get("severity"), "—"), "Tạo lúc (UTC)": stamp(job["created_at"])}
            for job in jobs]


def dashboard_cards(cards):
    for col, (label, count, note, tone, icon) in zip(st.columns(len(cards)), cards):
        col.markdown(f'<div class="monitor-card metrics-card {tone}"><span class="card-icon" aria-hidden="true">{icon}</span>'
                     f'<span>{esc(label)}</span><strong>{esc(count)}</strong><small>{esc(note)}</small></div>',
                     unsafe_allow_html=True)


def distribution_chart(counts, labels, colors, unit):
    rows = [{"Nhãn": labels.get(key, key), "Số lượng": count}
            for key, count in counts.items() if count]
    total = sum(row["Số lượng"] for row in rows)
    if not total:
        st.info(f"Chưa có {unit} trong kỳ đã chọn.")
        return
    names = [row["Nhãn"] for row in rows]
    chart = alt.Chart(pd.DataFrame(rows)).mark_arc(
        innerRadius=62, outerRadius=92, stroke="white", strokeWidth=3
    ).encode(
        theta=alt.Theta("Số lượng:Q", stack=True),
        color=alt.Color("Nhãn:N", scale=alt.Scale(
            domain=names, range=[colors.get(key, "#8e8e93") for key, count in counts.items() if count]),
            legend=alt.Legend(title=None, orient="bottom", direction="horizontal", columns=2, labelLimit=160)),
        tooltip=["Nhãn:N", "Số lượng:Q"]
    )
    center = alt.Chart(pd.DataFrame([{"Tổng": f"{total:,}", "Đơn vị": unit}]))
    chart = (chart +
             center.mark_text(dy=-8, fontSize=28, fontWeight=700, color="#1d1d1f").encode(text="Tổng:N") +
             center.mark_text(dy=15, fontSize=11, color="#687080").encode(text="Đơn vị:N")
             ).properties(height=250).configure_view(stroke=None)
    st.altair_chart(chart, width="stretch", theme=None)


def open_metric_records(page, window, levels=()):
    key = "cases" if page == "Phân tích" else "alerts"
    st.session_state[f"{key}_period"] = "Tùy chọn" if window else "Toàn bộ"
    for side, field in (("from", "start_time"), ("to", "end_time")):
        if field in window:
            value = parsed(window[field])
            st.session_state[f"{key}_{side}_day"] = value.date()
            st.session_state[f"{key}_{side}_time"] = value.time().isoformat()
    if key == "alerts":
        st.session_state.alert_scope = "monitor"
        st.session_state.alert_levels = list(levels)
        st.session_state.alert_query = ""
        st.session_state.alert_confidence = []
    else:
        st.session_state.history_page = 0
    navigate(page)


def metrics_view():
    st.caption("Theo dõi xu hướng điều tra và mức độ cảnh báo trong kỳ.")
    window = range_filter("metrics", "Kỳ thống kê theo thời điểm tạo")
    if window is None:
        return
    metrics = api("GET", "/api/v1/metrics", params=window)
    if metrics is None:
        return
    jobs, alerts = metrics["investigations"], metrics["alerts"]
    total = sum(jobs.values())
    done = jobs.get("completed", 0) + jobs.get("completed_with_warnings", 0)
    priority = sum(metrics["severity"].get(level, 0) for level in ("critical", "high"))
    dashboard_cards([
        ("Lượt phân tích", total, f'{sum(jobs.get(s, 0) for s in ("queued", "running"))} đang chờ hoặc chạy', "violet", "◎"),
        ("Hoàn thành", f"{done / total:.0%}" if total else "—", f"{done} trên {total} lượt", "teal", "✓"),
        ("Cảnh báo ưu tiên cao", priority, f'Cao hoặc Nghiêm trọng · trên {sum(alerts.values())} cảnh báo trong kỳ', "rose", "!"),
        ("Bản ghi đã nhập", f'{metrics["events"]:,}', f'{metrics["datasets"]:,} tệp trong kỳ', "blue", "▤")])
    with st.container(border=True, key="metrics_trend"):
        section("Xu hướng theo ngày", "Lượt phân tích và cảnh báo được tạo theo UTC")
        series = {"Lượt phân tích": metrics["daily_investigations"], "Cảnh báo": metrics["daily_alerts"]}
        days = sorted(set().union(*(data.keys() for data in series.values())))
        if days:
            rows = [{"Ngày": day, "Loại": label, "Số lượng": data.get(day, 0)}
                    for day in days for label, data in series.items()]
            frame = pd.DataFrame(rows)
            frame["Ngày"] = pd.to_datetime(frame["Ngày"])
            base = alt.Chart(frame).encode(
                x=alt.X("Ngày:T", title=None, axis=alt.Axis(format="%d/%m", tickCount=7, labelOverlap=True)),
                y=alt.Y("Số lượng:Q", title="Số lượng", stack=None, axis=alt.Axis(tickMinStep=1)),
                color=alt.Color("Loại:N", scale=alt.Scale(
                    domain=list(series), range=["#007aff", "#ff9f0a"]),
                    legend=alt.Legend(title=None, orient="bottom", direction="horizontal")),
                tooltip=[alt.Tooltip("Ngày:T", format="%d/%m/%Y"), "Loại:N", "Số lượng:Q"]
            )
            chart = (base.mark_area(opacity=.1, interpolate="monotone") +
                     base.mark_line(point=alt.OverlayMarkDef(filled=True, size=48), strokeWidth=2.5,
                                    interpolate="monotone")).properties(height=280)
            st.altair_chart(chart_style(chart), width="stretch")
        else:
            st.info("Chưa có lượt phân tích hoặc cảnh báo trong kỳ.")
    left, right = st.columns(2)
    with left, st.container(border=True, key="metrics_status"):
        section("Trạng thái các lượt phân tích")
        distribution_chart(jobs, STATUS, {
            "completed": "#34c759", "failed": "#ff3b30", "running": "#007aff",
            "queued": "#8e8e93", "cancelled": "#aeaeb2", "cancel_requested": "#ff9f0a",
        }, "lượt")
        if jobs:
            st.button("Xem các lượt phân tích trong kỳ", icon=":material/arrow_forward:",
                      on_click=open_metric_records, args=("Phân tích", window))
        else:
            st.caption("Chưa có lượt phân tích trong kỳ.")
    with right, st.container(border=True, key="metrics_severity"):
        section("Cảnh báo theo mức nguy hiểm")
        known_severity = {level: metrics["severity"][level] for level in SEVERITIES if level in metrics["severity"]}
        distribution_chart(known_severity, LEVELS, overview_ui.RISK_COLORS, "cảnh báo")
        if alerts:
            st.button("Xem các cảnh báo trong kỳ", icon=":material/arrow_forward:",
                      on_click=open_metric_records, args=("Cảnh báo", window))
            if priority:
                st.button("Mở nhóm Cao và Nghiêm trọng", on_click=open_metric_records,
                          args=("Cảnh báo", window, ("critical", "high")))
        else:
            st.caption("Chưa có cảnh báo trong kỳ.")
def repeat_job(job):
    new_investigation()
    scope = job["scope"]
    ids = scope.get("dataset_ids") or [scope["dataset_id"]]
    st.session_state.pending_selection = ids
    st.session_state.scope_signature = tuple(ids)
    st.session_state.scope_name = f"{job['name'][:145]} · Lần mới"
    for key, field in (("scope_host", "host"), ("scope_ip", "ip"), ("scope_mode", "mode"),
                       ("scope_strategy", "strategy"), ("scope_criticality", "asset_criticality")):
        if scope.get(field):
            st.session_state[key] = scope[field]
    st.session_state.scope_extra_mappings = json.dumps(scope.get("host_mappings", []), ensure_ascii=False)
    st.session_state.scope_benign = ", ".join(scope.get("benign_destinations", []))
    for side, field in (("from", "start_time"), ("to", "end_time")):
        value = parsed(scope[field])
        st.session_state[f"analysis_bounds_{side}_day"] = value.date()
        st.session_state[f"analysis_bounds_{side}_time"] = value.time().isoformat()


def analyze_import(ids):
    new_investigation()
    st.session_state.pending_selection = ids


def datasets_page():
    left, middle, right = st.columns([1.5, 1, 1])
    query = left.text_input("Tìm tệp", placeholder="Tên tệp, máy hoặc IP", max_chars=255)
    source = middle.selectbox("Nguồn log", ["all"] + SOURCES, format_func=lambda s: SOURCE_NAMES.get(s, "Tất cả nguồn"))
    window = range_filter("files", "Thời gian nhập tệp", control=right)
    if window is None:
        return
    reset_paging("datasets_page", (query, source, filter_signature("files", window)))
    params = {**window, "q": query, "limit": 101, "offset": st.session_state.get("datasets_page", 0) * 100}
    if source != "all":
        params["source"] = source
    items = api("GET", "/api/v1/datasets", params=params)
    if items is None:
        return
    datasets = items[:100]
    if datasets:
        rows = [{"Tên tệp": d["filename"], "Nguồn": SOURCE_NAMES.get(d["source"], d["source"]),
                 "Bản ghi": d["total_records"], "Nhập lúc (UTC)": stamp(d.get("created_at"), True)} for d in datasets]
        st.caption("Chọn một tệp để xem nguồn gốc hoặc bắt đầu phân tích.")
        d = record_table(datasets, rows, key="dataset_browser", id_field="dataset_id")
        if d:
            with st.container(border=True):
                st.subheader(d["filename"])
                meta = d.get("metadata", {})
                st.caption(f'{stamp(meta.get("start_time"))} – {stamp(meta.get("end_time"))}')
                st.button("Phân tích tệp này", icon=":material/troubleshoot:", type="primary",
                          on_click=analyze_import, args=([d["dataset_id"]],))
                with st.expander("Máy, IP và nguồn gốc"):
                    st.json({"dataset_id": d["dataset_id"], "sha256": d.get("sha256"), **meta}, expanded=1)
    else:
        st.caption("Không có tệp phù hợp.")
    pagination("datasets_page", len(items) > 100)


def scope_defaults(datasets):
    now = datetime.now(timezone.utc)
    starts = [parsed(d["metadata"]["start_time"]) for d in datasets if d.get("metadata", {}).get("start_time")]
    ends = [parsed(d["metadata"]["end_time"]) for d in datasets if d.get("metadata", {}).get("end_time")]
    start = min(starts, default=now - timedelta(hours=1))
    end = max(ends, default=now)
    return start, end


SOURCE_COLORS = overview_ui.SOURCE_COLORS


def investigation_page():
    view = st.session_state.get("analysis_view", "list")
    if view == "list":
        history_page()
        return
    st.button("Danh sách điều tra", icon=":material/arrow_back:", on_click=navigate, args=("Phân tích",))
    if view == "detail":
        job_panel()
        results_view(st.session_state.get("last_result"))
        return
    datasets = api("GET", "/api/v1/datasets?limit=1000")
    if datasets is None:
        return
    chosen_ids = st.session_state.get("pending_selection") or st.session_state.get("scope_datasets", [])
    missing = set(chosen_ids).difference(d["dataset_id"] for d in datasets)
    if missing:
        older = api("GET", "/api/v1/datasets", params={"ids": sorted(missing)})
        if older is None:
            return
        datasets.extend(older)
    if not datasets:
        with st.container(border=True):
            section("Chưa có tệp để phân tích")
            st.button("Nhập log", on_click=navigate, args=("Nhập log",), type="primary")
        return
    with st.container(border=True, key="analysis_editor"):
        scope_form(datasets)


def scope_form(datasets):
    lookup = {d["dataset_id"]: d for d in datasets}
    pending = st.session_state.pop("pending_selection", None)
    if pending:
        st.session_state.scope_datasets = [i for i in pending if i in lookup]
        if len(st.session_state.scope_datasets) < len(pending):
            st.warning("Một số tệp đã chọn không còn trong kho log.")
    selected = st.multiselect("Tệp log cần phân tích", list(lookup),
                              format_func=lambda i: f"{lookup[i]['filename']} · {stamp(lookup[i].get('created_at'))}",
                              max_selections=20, key="scope_datasets", placeholder="Chọn tệp từ kho log")
    chosen = [lookup[i] for i in selected]
    if chosen:
        st.caption(f"{len(chosen)} tệp · {sum(d['total_records'] for d in chosen):,} bản ghi trước khi lọc phạm vi")
    signature = tuple(selected)
    start, end = scope_defaults(chosen or datasets)
    if st.session_state.get("scope_signature") != signature:
        for key in list(st.session_state):
            if key.startswith("analysis_bounds_"):
                del st.session_state[key]
        st.session_state.scope_signature = signature
    subject = chosen[0]["filename"] if chosen else "Phân tích log"
    suggestion = f"{subject[:140]} · {start:%Y-%m-%d}"
    with st.form("investigation", border=False):
        name = st.text_input("Tên cuộc điều tra", key="scope_name", max_chars=160, placeholder=suggestion,
                             help="Để trống để dùng tên gợi ý theo host, IP hoặc tệp chính và ngày bắt đầu.")
        with st.expander("Khoảng thời gian sự kiện (UTC)", expanded=True):
            window = bounds_inputs("analysis_bounds", start, end)
        mode = st.radio("Chế độ phân tích", ["offline", "gemini", "deepseek"],
                        format_func=lambda m: {"offline": "Offline", "gemini": "Gemini", "deepseek": "DeepSeek"}[m],
                        key="scope_mode", horizontal=True, help="Offline dùng luật và thống kê. Gemini và DeepSeek gửi dữ liệu liên quan đến nhà cung cấp AI đã chọn.")
        with st.expander("Phạm vi và tùy chọn"):
            a, b = st.columns(2)
            host = a.text_input("Host", placeholder="WIN-LAB-01", key="scope_host", max_chars=128)
            ip = b.text_input("IP của host", placeholder="192.0.2.10", key="scope_ip")
            mapping = st.checkbox("Xác nhận host và IP này thuộc cùng thiết bị trong thời gian đã chọn", value=False, key="scope_mapping", help="Ánh xạ đã xác minh giúp đối chiếu Sysmon với log mạng Zeek. Chỉ chọn khi bạn biết quan hệ host–IP này.")
            strategy = st.selectbox("Chiến lược", ["multi_agent", "single_agent", "heuristic"], format_func=lambda m: {"multi_agent": "Multi-agent · Chuyên trách phối hợp", "single_agent": "Single-agent · Một agent", "heuristic": "Heuristic · Chỉ luật & thống kê"}[m], key="scope_strategy")
            criticality = st.selectbox("Mức quan trọng của tài sản", ["medium", "low", "high"], format_func=CONFIDENCE.get, key="scope_criticality")
            benign = st.text_input("IP đích đã biết hợp lệ", placeholder="Phân cách bằng dấu phẩy, ví dụ 192.0.2.20, 192.0.2.21", key="scope_benign")
            st.session_state.setdefault("scope_extra_mappings", "[]")
            mappings = st.text_area("Ánh xạ host–IP bổ sung · JSON", key="scope_extra_mappings", help="Danh sách đối tượng có host, ip, start_time, end_time (ISO 8601 có timezone). Dùng khi có nhiều thiết bị hoặc IP thay đổi theo thời gian.")
        submitted = st.form_submit_button("Phân tích log", type="primary", disabled=not selected)
    if submitted:
        try:
            if window is None or not selected:
                return
            start, end = window
            if ip.strip():
                ipaddress.ip_address(ip.strip())
            extra = json.loads(mappings)
            if not isinstance(extra, list):
                raise ValueError("Ánh xạ bổ sung cần là một danh sách JSON.")
            if mapping:
                if not host.strip() or not ip.strip():
                    raise ValueError("Cần cả host và IP để xác nhận ánh xạ thiết bị.")
                extra.append({"host": host.strip(), "ip": ip.strip(), "start_time": start.isoformat(), "end_time": end.isoformat()})
            benign_ips = [str(ipaddress.ip_address(s.strip())) for s in benign.split(",") if s.strip()]
            payload = {"name": name.strip() or None, "dataset_ids": selected, "host": host.strip() or None, "ip": ip.strip() or None, "start_time": start.isoformat(), "end_time": end.isoformat(), "mode": mode, "strategy": strategy, "asset_criticality": criticality, "host_mappings": extra, "benign_destinations": benign_ips}
            job = api("POST", "/api/v1/investigations", json=payload)
            if job:
                open_job(job["investigation_id"])
                st.rerun()
        except ValueError as exc:
            st.error(f"Kiểm tra lại phạm vi: {exc}")


def alert_detail(item):
    st.markdown(f'<div class="alert-heading {esc(item["severity"])}"><small>{esc(item["case_code"])}</small>'
                f'<h2>{esc(item["name"])}</h2>{badge(item["severity"])}</div>', unsafe_allow_html=True)
    st.write(f"Độ tin cậy: {CONFIDENCE[item['confidence']]}")
    st.caption(f"Phát hiện: {stamp(item['detected_at'])} · Tạo cảnh báo: {stamp(item['alert_created_at'])}")
    if st.button("Mở kết quả điều tra", type="primary"):
        open_job(item["investigation_id"], "Phân tích")
        st.rerun()
    history = item.get("history") or []
    revision = f"{item['alert_id']}_{len(history)}"
    with st.container(border=True):
        section("Theo dõi xử lý")
        state = st.radio("Trạng thái xử lý", list(HANDLING), index=int(item["status"] == "closed"),
                         format_func=HANDLING.get, horizontal=True, key=f"handling_{revision}")
        last = history[-1] if history and item["status"] == "closed" else {}
        options = []
        if state == "closed":
            options = api("GET", f"/api/v1/alerts/{item['alert_id']}/recommendations")
        with st.form(f"alert_review_{revision}_{state}", border=False):
            selected, note = [], ""
            if state == "closed":
                st.markdown("**Biện pháp đề xuất đã áp dụng**")
                if options == []:
                    st.caption("Hồ sơ này chưa có biện pháp đề xuất.")
                applied = {a["id"] for a in last.get("actions", [])}
                for option in options or []:
                    if st.checkbox(option["title"], value=option["id"] in applied,
                                   key=f"applied_{revision}_{option['id']}"):
                        selected.append(option["id"])
                    st.caption(option["action"])
                note = st.text_area("Ghi chú biện pháp khác (nếu có)", value=last.get("note", ""), max_chars=1000)
            if st.form_submit_button("Lưu trạng thái", disabled=options is None):
                payload = {"status": state, "note": note.strip(), "action_ids": selected, "history_version": len(history)}
                if api("PATCH", f"/api/v1/alerts/{item['alert_id']}", json=payload):
                    st.session_state.notice = "Đã cập nhật trạng thái xử lý."
                    st.rerun()


@st.fragment(run_every="15s")
def alerts_page():
    with st.container(border=True):
        search, period = st.columns([1.4, 1])
        query = search.text_input("Tìm cảnh báo", placeholder="Tên cuộc điều tra, mã DT, host hoặc IP", max_chars=255, key="alert_query")
        window = range_filter("alerts", "Thời gian phát cảnh báo hoặc hoàn tất điều tra (UTC)", control=period)
        kind, left, right = st.columns(3)
        scopes = {"monitor": "Tất cả", "issued": "Cảnh báo đã phát", "unalerted": "Hồ sơ chưa phát cảnh báo"}
        scope = kind.selectbox("Hiển thị", list(scopes), format_func=scopes.get, key="alert_scope")
        levels = left.multiselect("Mức nguy hiểm", SEVERITIES, format_func=LEVELS.get, key="alert_levels",
                                  placeholder="Tất cả mức")
        confidence_labels = {**CONFIDENCE, "unrated": "Chưa có đánh giá"}
        confidence = right.multiselect("Độ tin cậy của cảnh báo", list(confidence_labels), format_func=confidence_labels.get,
                                       key="alert_confidence", placeholder="Tất cả độ tin cậy")
    if window is None:
        return
    params = {**window, "level": levels, "q": query, "confidence": confidence, "scope": scope}
    counts = api("GET", "/api/v1/alerts/summary", params={**params, "group_by": "severity"})
    if counts is None:
        return
    visible = [s for s in SEVERITIES if not levels or s in levels]
    st.caption(f"{sum(counts.values()):,} kết quả khớp bộ lọc · Cập nhật mỗi 15 giây")
    for col, level in zip(st.columns(len(visible)), visible):
        col.markdown(f'<div class="severity-count {level}"><span>{LEVELS[level]}</span><b>{counts.get(level, 0):,}</b></div>',
                     unsafe_allow_html=True)
    if not counts:
        st.info("Không có kết quả phù hợp. Bạn có thể đổi khoảng thời gian hoặc bộ lọc.")
        return
    for level in visible:
        total = counts.get(level, 0)
        if not total:
            continue
        key = f"alerts_page_{level}"
        reset_paging(key, (scope, query, tuple(levels), tuple(confidence), filter_signature("alerts", window)))
        page = min(st.session_state.get(key, 0), (total - 1) // 5)
        st.session_state[key] = page
        with st.container(border=True):
            st.markdown(f'<div class="severity-group {level}"><strong>{LEVELS[level]}</strong><span>{total:,} kết quả</span></div>',
                        unsafe_allow_html=True)
            rows = api("GET", "/api/v1/alerts", params={**params, "level": [level], "limit": 5, "offset": page * 5})
            for row in rows or []:
                label, action = st.columns([3, 2], vertical_alignment="center")
                if row["alert_id"]:
                    detail = f'Cảnh báo đã phát · {stamp(row["alert_created_at"])} · Độ tin cậy {CONFIDENCE[row["confidence"]]}'
                else:
                    date_label = "Hoàn tất" if row["finished_at"] else "Tạo hồ sơ"
                    detail = f'Chưa phát cảnh báo · {date_label} {stamp(row["recorded_at"])}'
                label.markdown(f'<div class="case-entry"><strong>{esc(row["name"])}</strong>'
                               f'<span>{esc(row["case_code"])} · {esc(detail)}</span></div>',
                               unsafe_allow_html=True)
                if not row["alert_id"]:
                    if action.button("Mở hồ sơ", key=f"monitor_{row['investigation_id']}"):
                        open_job(row["investigation_id"], "Phân tích")
                        st.rerun()
                else:
                    with action.container(horizontal=True, horizontal_alignment="right", vertical_alignment="center"):
                        state = "closed" if row["status"] == "closed" else "new"
                        st.markdown(f'<span class="handling-badge {state}">{HANDLING[state]}</span>',
                                    width="content", unsafe_allow_html=True)
                        if st.button("Xem chi tiết", key=f"inspect_{row['alert_id']}"):
                            st.session_state.selected_alert = row["alert_id"]
                            st.rerun()
            pagination(key, (page + 1) * 5 < total, total=total)


def filter_signature(key, window):
    period = st.session_state[f"{key}_period"]
    return period, tuple(window.values()) if period == "Tùy chọn" else ()


def reset_paging(key, signature):
    if st.session_state.get(f"{key}_filters") != signature:
        st.session_state[key] = 0
        st.session_state[f"{key}_filters"] = signature


def history_page():
    with st.container(border=True, key="case_filters"):
        a, b, c = st.columns([1.6, 1, 1])
        query = a.text_input("Tìm cuộc điều tra", placeholder="Tên, mã DT, tệp chính, host hoặc IP", max_chars=255)
        state = b.selectbox("Trạng thái điều tra", ["all", "queued", "running", "completed", "completed_with_warnings", "failed", "timed_out", "cancelled"],
                            format_func=lambda s: STATUS.get(s, "Tất cả trạng thái"))
        window = range_filter("cases", "Thời gian tạo điều tra", control=c)
    if window is None:
        return
    reset_paging("history_page", (query, state, filter_signature("cases", window)))
    params = {**window, "limit": 11, "offset": st.session_state.get("history_page", 0) * 10, "q": query}
    if state != "all":
        params["status"] = state
    items = api("GET", "/api/v1/investigations", params=params)
    if items is None:
        return
    with st.container(border=True, key="case_list"):
        section("Danh sách điều tra", "Sắp xếp theo thời điểm tạo, mới nhất ở trên.")
        if not items:
            empty("Chưa có cuộc điều tra phù hợp", "Thử đổi bộ lọc hoặc chọn Phân tích mới.")
        for job, row in zip(items[:10], job_rows(items[:10])):
            with st.container(horizontal=True, horizontal_alignment="distribute", vertical_alignment="center",
                              key=f'case_row_{job["investigation_id"]}'):
                st.markdown(f'<div class="case-entry"><span class="case-code">{esc(row["Mã điều tra"])}</span>'
                            f'<strong>{esc(row["Tên cuộc điều tra"])}</strong>'
                            f'<span>{esc(row["Tệp chính"])} · {esc(row["Tạo lúc (UTC)"])}</span></div>', unsafe_allow_html=True)
                with st.container(horizontal=True, width="content", vertical_alignment="center"):
                    st.markdown(f'{badge(job.get("severity")) if job.get("severity") else ""} {esc(row["Trạng thái"])}',
                                unsafe_allow_html=True)
                    st.button("Mở", key=f'case_{job["investigation_id"]}', on_click=open_job,
                              args=(job["investigation_id"], "Phân tích"))
    pagination("history_page", len(items) > 10)


def knowledge_page():
    query = st.text_input("Tìm kỹ thuật ATT&CK", value="persistence c2", placeholder="Tên kỹ thuật, ID hoặc hành vi…")
    knowledge = api("GET", "/api/v1/knowledge", params={"query": query})
    if knowledge:
        st.caption(f"{len(knowledge['results'])} kết quả · Corpus {knowledge['version']} · Ánh xạ kỹ thuật là ứng viên cần kiểm chứng")
        for record in knowledge["results"]:
            with st.expander(f"{record['technique_id']} · {record['name']}"):
                st.write(record["summary"])
                st.link_button("Tham chiếu MITRE ↗", record["source"])
        if not knowledge["results"]:
            empty("Chưa có kỹ thuật phù hợp", "Thử tìm bằng mã kỹ thuật hoặc tên hành vi.", "◇")


@st.fragment(run_every="30s")
def overview_page():
    if st.session_state.get("nav", "Tổng quan") != "Tổng quan":
        st.rerun()
    overview_ui.render(api, navigate, open_metric_records, LEVELS)


page = st.session_state.get("nav", "Tổng quan")
if page not in {name for group in NAV_GROUPS.values() for name, _ in group}:
    page = "Tổng quan"
with st.sidebar:
    st.markdown('<div class="wordmark"><span class="brand-mark" aria-hidden="true"><i></i><i></i><i></i><i></i></span>'
                '<strong>Multi Agent System Security</strong></div>', unsafe_allow_html=True)
    for group, links in NAV_GROUPS.items():
        st.caption(group)
        for name, icon in links:
            st.button(name, icon=f":material/{icon}:", key=f"nav_{icon}", width="stretch",
                      type="primary" if name == page else "secondary", on_click=navigate, args=(name,))

if st.session_state.get("notice"):
    st.toast(st.session_state.pop("notice"), icon=":material/check_circle:")
if page == "Tổng quan":
    overview_page()
elif page == "Nhập log":
    import_ui.render(api, analyze_import, navigate)
elif page == "Phân tích":
    view = st.session_state.get("analysis_view", "list")
    with st.container(horizontal=True, horizontal_alignment="distribute", vertical_alignment="center"):
        st.title({"create": "Phân tích mới", "detail": "Hồ sơ điều tra"}.get(view, "Phân tích"), width="content")
        if view != "create":
            st.button("Phân tích mới", type="primary", icon=":material/add:", on_click=new_investigation)
    investigation_page()
elif page == "Cảnh báo":
    st.title("Cảnh báo")
    if selected_alert := st.session_state.get("selected_alert"):
        st.button("Danh sách cảnh báo", icon=":material/arrow_back:", on_click=navigate, args=("Cảnh báo",))
        items = api("GET", "/api/v1/alerts", params={"alert_id": selected_alert, "limit": 1})
        if items:
            alert_detail(items[0])
        elif items == []:
            st.info("Cảnh báo này không còn trong danh sách.")
    else:
        alerts_page()
elif page == "Kho log":
    st.title("Kho log")
    datasets_page()
elif page == "Thống kê":
    st.title("Thống kê vận hành")
    metrics_view()
elif page == "MITRE ATT&CK":
    st.title("Thư viện MITRE ATT&CK")
    knowledge_page()
elif page == "Kho tri thức":
    import knowledge_ui
    st.title("Kho tri thức")
    knowledge_ui.search_page(api)
