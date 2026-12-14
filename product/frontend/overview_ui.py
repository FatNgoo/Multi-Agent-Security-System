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
SOURCE_COLORS = {"sysmon": "#207c86", "zeek_conn": "#4165b3", "zeek_dns": "#8055ae", "zeek_http": "#b57516",
                 "windows_event": "#4a708d", "web_access": "#a74876", "zeek_other": "#787338", "zeek_combined": "#505060"}
EVENT_NAMES = {1: "Tạo tiến trình", 3: "Kết nối mạng", 11: "Tạo tệp", 12: "Tạo hoặc xóa khóa",
               13: "Ghi giá trị registry", 14: "Đổi tên registry", 22: "Truy vấn DNS"}
RISK_COLORS = {"critical": "#ad3658", "high": "#cc632a", "medium": "#d6a23c", "low": "#2a8784",
               "informational": "#577ca6", "unknown": "#adb5c4"}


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
    rows = [{"Mức": labels[level], "Số lượng": counts.get(level, 0), "Tỷ lệ": counts.get(level, 0) / total, "order": i}
            for i, level in enumerate(RISK_COLORS)]
    sectors = alt.Chart(pd.DataFrame([row for row in rows if row["Số lượng"]])).mark_arc(
        innerRadius=56, outerRadius=83, stroke="white", strokeWidth=2).encode(
        theta=alt.Theta("Số lượng:Q", stack=True), order="order:Q",
        color=alt.Color("Mức:N", legend=None, scale=alt.Scale(
            domain=[labels[level] for level in RISK_COLORS], range=list(RISK_COLORS.values()))),
        tooltip=["Mức:N", "Số lượng:Q", alt.Tooltip("Tỷ lệ:Q", format=".1%")])
    center = alt.Chart(pd.DataFrame([{"total": f"{total:,}", "unit": unit}]))
    number = center.mark_text(dy=-7, fontSize=34, fontWeight=700, color="#222945").encode(text="total:N")
    caption = center.mark_text(dy=18, fontSize=12, color="#505f75").encode(text="unit:N")
    plot, legend = st.columns([1, 1.1], vertical_alignment="center", gap="small")
    with plot:
        chart = (sectors + number + caption).properties(height=188).configure_view(stroke=None)
        st.altair_chart(chart, width="stretch", theme=None)
    items = [f'<li><i style="background:{RISK_COLORS[level]}"></i><span>{labels[level]}</span>'
             f'<b>{counts.get(level, 0):,}</b></li>' for level in RISK_COLORS]
    legend.markdown(f'<ul class="risk-legend">{"".join(items)}</ul>', unsafe_allow_html=True)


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


def priority_cases(api, window, open_job, open_records, labels):
    jobs = api("GET", "/api/v1/investigations", params={"limit": 5, "status": "completed", "sort": "severity", **window})
    if jobs is None:
        return
    if not jobs:
        st.caption("Chưa có hồ sơ hoàn tất trong kỳ này.")
        return
    first, *rest = jobs
    severity = first.get("severity") or "unknown"
    st.markdown(f'<div class="focus-case"><div><span>{escape(first["case_code"])}</span>'
                f'<b class="badge {escape(severity)}">{escape(labels.get(severity, severity))}</b></div>'
                f'<strong>{escape(first["name"])}</strong>'
                f'<small>Tạo lúc {datetime.fromisoformat(first["created_at"]):%d/%m/%Y · %H:%M} UTC</small></div>',
                unsafe_allow_html=True)
    with st.container(horizontal=True):
        st.button("Mở hồ sơ", type="primary", on_click=open_job, args=(first["investigation_id"], "Phân tích"))
        st.button("Danh sách trong kỳ", on_click=open_records, args=("Phân tích", window))
    if rest:
        with st.expander(f"Xem {len(rest)} hồ sơ tiếp theo"):
            for job in rest:
                st.button(f'{job["case_code"]} · {labels.get(job.get("severity"), "Chưa xác định")} · {job["name"]}',
                          key=f'open_recent_{job["investigation_id"]}', on_click=open_job,
                          args=(job["investigation_id"], "Phân tích"), width="stretch")


def render(api, navigate, open_job, open_records, labels):
    with st.container(horizontal=True, horizontal_alignment="distribute", vertical_alignment="center"):
        st.title("Dashboard giám sát", width="content")
        with st.container(horizontal=True, width="content"):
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
        with queue, st.container(border=True, key="dashboard_priority"):
            st.subheader("Hồ sơ có mức nguy hiểm cao nhất")
            priority_cases(api, window, open_job, open_records, labels)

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
            volume, frequent = st.columns([1.45, 1], gap="large")
            with volume:
                st.markdown("**Số bản ghi theo thời gian**")
                timeline(data)
            with frequent:
                st.markdown("**Loại sự kiện xuất hiện nhiều nhất**")
                ranking(data["types"])
            with st.expander("Đối chiếu bản ghi gần nhất"):
                recent_events(data, api)
        elif data:
            st.info("Chưa có bản ghi trong khoảng thời gian và nguồn đã chọn.")
