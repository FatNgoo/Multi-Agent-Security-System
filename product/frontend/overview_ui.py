"""Overview of imported telemetry and independently generated investigation alerts."""
from datetime import datetime, timezone
from html import escape
from math import floor

import altair as alt
import pandas as pd
import streamlit as st

from records_ui import record_table
from time_ui import range_filter


SOURCE_NAMES = {"sysmon": "Sysmon · Endpoint", "zeek_conn": "Zeek · Kết nối",
                "zeek_dns": "Zeek · DNS", "zeek_http": "Zeek · HTTP", "windows_event": "Windows Event Log", "web_access": "Web access",
                "zeek_other": "Zeek · Bổ trợ", "zeek_combined": "Zeek · Tệp tổng hợp"}
SOURCE_COLORS = {"sysmon": "#0ea5e9", "zeek_conn": "#6366f1", "zeek_dns": "#8b5cf6", "zeek_http": "#f59e0b",
                 "windows_event": "#14b8a6", "web_access": "#ec4899", "zeek_other": "#84cc16", "zeek_combined": "#64748b"}
EVENT_NAMES = {1: "Tạo tiến trình", 3: "Kết nối mạng", 11: "Tạo tệp", 12: "Tạo hoặc xóa khóa",
               13: "Ghi giá trị registry", 14: "Đổi tên registry", 22: "Truy vấn DNS"}
RISK_COLORS = {"critical": "#e11d48", "high": "#f97316", "medium": "#eab308", "low": "#10b981",
               "informational": "#3b82f6", "unknown": "#94a3b8"}


def kind(source, event_id):
    if source == "sysmon":
        return f'ID {event_id} · {EVENT_NAMES.get(event_id, "Sysmon")}'
    if source == "windows_event":
        return f"Windows · ID {event_id}"
    return SOURCE_NAMES[source]


def severity_chart(counts, labels, unit):
    total = sum(counts.values())
    if not total:
        st.info(f"Chưa có {unit} trong kỳ đã chọn.")
        return
    rows = [{"Mức": labels[level], "Số lượng": counts.get(level, 0)}
            for level in RISK_COLORS]
    order = [labels[level] for level in RISK_COLORS]
    base = alt.Chart(pd.DataFrame(rows)).encode(
        x=alt.X("Mức:N", sort=order, title=None, axis=alt.Axis(labelAngle=0, labelLimit=110)),
        y=alt.Y("Số lượng:Q", title="Số lượng", axis=alt.Axis(tickMinStep=1)),
        color=alt.Color("Mức:N", scale=alt.Scale(domain=order, range=list(RISK_COLORS.values())),
                        legend=None),
        tooltip=["Mức:N", "Số lượng:Q"]
    )
    bars = base.mark_bar(cornerRadiusTopLeft=7, cornerRadiusTopRight=7, size=34)
    values = base.mark_text(dy=-9, fontSize=12, fontWeight=700, color="#344054").encode(
        text=alt.Text("Số lượng:Q", format=","))
    chart = (bars + values).properties(height=260).configure_view(stroke=None).configure_axis(
        domain=False, ticks=False, gridColor="#e7edf5", labelColor="#526176",
        titleColor="#526176", labelFontSize=12, titleFontSize=12, labelPadding=8)
    st.altair_chart(chart, width="stretch", theme=None)
    st.caption(f"{total:,} {unit} · rê lên cột để xem số lượng")


def source_mix_chart(sources):
    entries = sorted(((source, count) for source, count in sources.items() if count),
                     key=lambda item: -item[1])
    if not entries:
        st.info("Chưa có bản ghi để phân bố theo nguồn.")
        return
    rows = [{"Nguồn": SOURCE_NAMES[source], "Số lượng": count} for source, count in entries]
    names = [row["Nguồn"] for row in rows]
    total = sum(row["Số lượng"] for row in rows)
    chart = alt.Chart(pd.DataFrame(rows)).mark_arc(
        innerRadius=48, outerRadius=76, stroke="white", strokeWidth=2
    ).encode(
        theta=alt.Theta("Số lượng:Q", stack=True),
        color=alt.Color("Nguồn:N", scale=alt.Scale(
            domain=names, range=[SOURCE_COLORS[source] for source, _ in entries]),
            legend=alt.Legend(title=None, orient="bottom", direction="horizontal", columns=2, labelLimit=130)),
        tooltip=["Nguồn:N", "Số lượng:Q"]
    )
    center = alt.Chart(pd.DataFrame([{"total": f"{total:,}", "caption": "bản ghi"}]))
    chart = (chart +
             center.mark_text(dy=-6, fontSize=22, fontWeight=700, color="#1d1d1f").encode(text="total:N") +
             center.mark_text(dy=13, fontSize=10, color="#687080").encode(text="caption:N")
             ).properties(height=220).configure_view(stroke=None)
    st.altair_chart(chart, width="stretch", theme=None)


def timeline(data):
    if not data["bins"]:
        st.markdown('<div class="plot-empty">Nhập log để xem phân bố theo thời gian.</div>', unsafe_allow_html=True)
        return
    step = data["step"]
    counts = {(entry["ts"], entry["source"]): entry["count"] for entry in data["bins"]}
    first = floor(datetime.fromisoformat(data["start"]).timestamp() / step) * step
    last = floor(datetime.fromisoformat(data["end"]).timestamp() / step) * step
    rows = [{"UTC": datetime.fromtimestamp(ts, timezone.utc), "Nguồn": SOURCE_NAMES[src],
             "Bản ghi": counts.get((ts, src), 0)}
            for ts in range(first, last + 1, step) for src in data["sources"]]
    frame = pd.DataFrame(rows)
    frame["Cuối khoảng"] = frame["UTC"] + pd.to_timedelta(step, unit="s")
    frame["Đầu khoảng UTC"] = frame["UTC"].dt.strftime("%d/%m/%Y %H:%M:%S")
    colors = alt.Scale(domain=list(SOURCE_NAMES.values()), range=list(SOURCE_COLORS.values()))
    span = last - first
    ticks = ("%Y" if span >= 3 * 365 * 86400 else "%m/%Y" if span >= 120 * 86400 else
             "%d/%m" if span >= 2 * 86400 else "%H:%M:%S" if step < 60 else "%H:%M")
    chart = alt.Chart(frame).mark_bar(cornerRadiusTopLeft=2, cornerRadiusTopRight=2).encode(
        x=alt.X("UTC:T", title="Thời gian UTC", scale=alt.Scale(type="utc"),
                axis=alt.Axis(format=ticks, tickCount=6, labelOverlap=True)),
        x2=alt.X2("Cuối khoảng:T"),
        y=alt.Y("Bản ghi:Q", title="Bản ghi", axis=alt.Axis(tickMinStep=1), stack="zero"),
        color=alt.Color("Nguồn:N", scale=colors, legend=None),
        tooltip=["Đầu khoảng UTC:N", "Nguồn:N", "Bản ghi:Q"]
    ).properties(height=195).configure(background="white").configure_view(stroke=None).configure_axis(
        domain=False, ticks=False, gridColor="#e0e9ec", labelColor="#44586a", titleColor="#44586a",
        labelFontSize=13, titleFontSize=13, labelPadding=6)
    chart = chart.configure_axisX(grid=False)
    st.altair_chart(chart, width="stretch", theme=None)
    legend = [f'<span><i style="background:{SOURCE_COLORS[src]}"></i>{escape(SOURCE_NAMES[src])} <b>{n:,}</b></span>'
              for src, n in sorted(data["sources"].items(), key=lambda pair: -pair[1])]
    st.markdown(f'<div class="source-key">{"".join(legend)}</div>', unsafe_allow_html=True)


def ranking(types):
    if not types:
        st.markdown('<div class="plot-empty">Các loại sự kiện sẽ xuất hiện sau khi nhập log.</div>', unsafe_allow_html=True)
        return
    largest = max(row["count"] for row in types)
    bars = []
    for row in types:
        source, count = row["source"], row["count"]
        label = escape(kind(source, row["event_id"]))
        bars.append(f'<div class="rank-label"><span>{label}</span><b>{count:,}</b></div>'
                    f'<div class="rank-track"><i style="width:{100 * count / largest:.2f}%;background:{SOURCE_COLORS[source]}"></i></div>')
    st.markdown('<div class="rank-list">' + "".join(bars) + '</div>', unsafe_allow_html=True)


def recent_events(data, api):
    recent = data["recent"]
    rows = [{"Sự kiện": kind(r["source"], r["event_id"]), "Máy": r["host"] or "—",
             "Thời gian UTC": r["timestamp"].replace("T", " ").removesuffix("+00:00")} for r in recent]
    st.caption("Chọn dòng để đối chiếu bản ghi gốc.")
    row = record_table(recent, rows, key="recent_events", id_field="evidence_id", max_rows=5)
    if row:
        st.caption(f'{row["filename"]} · Dòng {row["record_index"]} · {SOURCE_NAMES[row["source"]]}')
        event = api("GET", f'/api/v1/evidence/{row["evidence_id"]}')
        if event:
            st.json(event.get("raw", {}), expanded=1)


def open_alert(alert_id):
    st.session_state.selected_alert = alert_id
    st.session_state.nav = "Cảnh báo"


def recent_alerts(api, window, navigate, labels):
    items = api("GET", "/api/v1/alerts", params={"limit": 4, "offset": 0, "scope": "issued", **window})
    if items is None:
        return
    if not items:
        st.info("Chưa có cảnh báo được phát trong kỳ đã chọn.")
        return
    confidence_labels = {"high": "Cao", "medium": "Trung bình", "low": "Thấp"}
    for item in items:
        severity = item.get("severity") or "unknown"
        confidence = confidence_labels.get(item.get("confidence"), "Chưa đánh giá")
        status = "closed" if item.get("status") == "closed" else "new"
        timestamp = datetime.fromisoformat(item["recorded_at"]).strftime("%d/%m · %H:%M UTC")
        content, action = st.columns([5, 1], vertical_alignment="center")
        content.markdown(
            f'<div class="recent-alert {escape(severity)}"><div class="recent-alert-meta">'
            f'<span class="badge {escape(severity)}">{escape(labels.get(severity, severity))}</span>'
            f'<span class="handling-badge {status}">{"Đã xử lý" if status == "closed" else "Cần xử lý"}</span>'
            f'<span class="recent-alert-time">{escape(timestamp)}</span></div>'
            f'<strong>{escape(item["name"])}</strong>'
            f'<small>{escape(item["case_code"])} · Độ tin cậy {escape(confidence)}</small></div>',
            unsafe_allow_html=True)
        action.button("Mở", key=f'dashboard_alert_{item["alert_id"]}',
                      on_click=open_alert, args=(item["alert_id"],), width="stretch")
    st.button("Xem tất cả cảnh báo", icon=":material/arrow_forward:",
              on_click=navigate, args=("Cảnh báo",), width="stretch")


def summary_cards(metrics):
    jobs = metrics["investigations"]
    alerts = metrics["alerts"]
    priority = sum(metrics["severity"].get(level, 0) for level in ("critical", "high"))
    active = sum(jobs.get(state, 0) for state in ("queued", "running"))
    items = [
        ("Bản ghi log", f'{metrics["events"]:,}', f'{metrics["datasets"]:,} tệp đã nhập', "blue", "▤"),
        ("Hồ sơ điều tra", f'{sum(jobs.values()):,}', f'{jobs.get("completed", 0):,} hoàn tất · {active:,} đang xử lý', "violet", "◎"),
        ("Cảnh báo", f'{sum(alerts.values()):,}', "Được tạo trong kỳ đã chọn", "amber", "!"),
        ("Ưu tiên cao", f"{priority:,}", "Nghiêm trọng + Cao", "rose", "↑"),
    ]
    for col, (label, value, note, tone, icon) in zip(st.columns(4), items):
        with col:
            st.markdown(
                f'<div class="overview-summary-card {tone}"><div class="overview-summary-heading">'
                f'<span class="overview-summary-icon" aria-hidden="true">{icon}</span><span>{escape(label)}</span></div>'
                f'<strong>{escape(value)}</strong><small>{escape(note)}</small></div>',
                unsafe_allow_html=True)


def render(api, navigate, open_records, labels):
    st.title("Tổng quan")
    with st.container(horizontal=True, horizontal_alignment="right", vertical_alignment="center"):
        with st.popover("Kỳ giám sát", icon=":material/date_range:"):
            window = range_filter("dashboard", "Thời điểm tạo hồ sơ và cảnh báo (UTC)")
        st.button("Nhập log", icon=":material/upload_file:", on_click=navigate, args=("Nhập log",))
    if window is not None:
        period = st.session_state.dashboard_period
        if window:
            start, end = (datetime.fromisoformat(window[k]) for k in ("start_time", "end_time"))
            period += f" · {start:%d/%m/%Y %H:%M:%S} – {end:%d/%m/%Y %H:%M:%S} UTC"
        st.caption(f"Kỳ tạo hồ sơ và cảnh báo · {period}")
        metrics = api("GET", "/api/v1/metrics", params=window)
        if metrics is not None:
            summary_cards(metrics)
        mix, queue = st.columns([1.16, 1], gap="medium")
        with mix, st.container(border=True, key="dashboard_mix"):
            st.subheader("Phân bố mức nguy hiểm")
            group = st.radio("Đối tượng theo dõi", ["Hồ sơ hoàn tất", "Cảnh báo đã phát"], horizontal=True,
                             key="dashboard_population", label_visibility="collapsed")
            if metrics is not None:
                issued = group == "Cảnh báo đã phát"
                severity_chart(metrics["severity" if issued else "completed_severity"], labels, "cảnh báo" if issued else "hồ sơ")
                if issued and sum(metrics["severity"].values()):
                    if st.button("Mở các cảnh báo đã phát", icon=":material/arrow_forward:"):
                        open_records("Cảnh báo", window)
                        st.session_state.alert_scope = "issued"
                        st.rerun()
        with queue, st.container(border=True, key="dashboard_recent_alerts"):
            st.subheader("Cảnh báo gần đây")
            recent_alerts(api, window, navigate, labels)

    with st.container(border=True, key="dashboard_signals"):
        with st.container(horizontal=True, horizontal_alignment="distribute", vertical_alignment="center"):
            st.subheader("Hoạt động trong log", width="content")
            with st.popover("Lọc sự kiện", icon=":material/tune:"):
                source = st.selectbox("Nguồn sự kiện", ["all", *SOURCE_NAMES],
                                      format_func=lambda s: SOURCE_NAMES.get(s, "Tất cả nguồn"))
                event_window = range_filter("overview", "Thời gian ghi trong log", event_time=True)
        data = api("GET", "/api/v1/overview", params={"source": source, **event_window}) if event_window is not None else None
        if data and data["recent"]:
            start, end = (datetime.fromisoformat(data[k]) for k in ("start", "end"))
            scope = SOURCE_NAMES.get(source, "Tất cả nguồn")
            st.caption(f'{sum(data["sources"].values()):,} bản ghi · {scope} · {start:%d/%m/%Y %H:%M:%S} – {end:%d/%m/%Y %H:%M:%S} UTC')
            volume, sources = st.columns([1.35, 1], gap="large")
            with volume:
                st.markdown("**Số bản ghi theo thời gian**")
                timeline(data)
            with sources:
                st.markdown("**Phân bố nguồn log**")
                source_mix_chart(data["sources"])
            with st.container(border=True, key="dashboard_event_types"):
                st.markdown("**Loại sự kiện xuất hiện nhiều nhất**")
                ranking(data["types"])
            with st.expander("Đối chiếu bản ghi gần nhất"):
                recent_events(data, api)
        elif data:
            st.info("Chưa có bản ghi trong khoảng thời gian và nguồn đã chọn.")
