from urllib.parse import quote

import streamlit as st


def source_link(row):
    url = row["source_url"]
    if url.startswith("https://"):
        safe_url = quote(url, safe=":/#?&=%+$")
        st.markdown(f"[Mở tài liệu nguồn]({safe_url})")
    else:
        st.code(url)


def search_page(api):
    state = api("GET", "/api/v1/knowledge/status")
    if not state:
        return
    counts = state["counts"]
    if not state["enabled"]:
        st.info("Kho mở rộng đang tắt. Tra cứu hiện dùng corpus ATT&CK cục bộ.")
    sources = api("GET", "/api/v1/knowledge/sources") or {}
    with st.form("rag-search"):
        query = st.text_input("Câu hỏi hoặc mã tài liệu", value="Sysmon Event ID 13", max_chars=1000)
        with st.expander("Bộ lọc và phương pháp tìm"):
            columns = st.columns(2)
            source = columns[0].multiselect("Nguồn", [s["source_id"] for s in sources.get("items", [])])
            kind = columns[1].multiselect("Loại tài liệu", [
                "attack_technique", "attack_mitigation", "forensic_artifact", "log_reference",
                "investigation_playbook", "detection_rule", "custom_reference",
            ])
            domain = columns[0].multiselect("Chiến thuật ATT&CK", ["persistence", "command-and-control"])
            mode = columns[1].selectbox(
                "Phương pháp", list(dict.fromkeys([state["mode"], "bm25", "dense", "hybrid", "legacy"]))
            )
        submitted = st.form_submit_button("Tìm tài liệu", type="primary")
    if submitted and query.strip():
        result = api(
            "POST",
            "/api/v1/knowledge/search",
            timeout=65,  # The API allows up to 60 seconds, including a cold model load.
            json={
                "query": query,
                "mode": mode,
                "filters": {"source_ids": source, "knowledge_types": kind, "tactics": domain},
            },
        )
        if not result:
            return
        st.caption(f"{result['effective_mode']} · {result['duration_ms']} ms")
        if result["fallback_reason"]:
            st.warning(result["fallback_reason"])
        if not result["hits"]:
            st.info("Chưa có tài liệu phù hợp.")
        for row in result["hits"]:
            with st.expander(f"{row['title']} · {row['source_id']}", expanded=row["rank"] == 1):
                st.text(row["excerpt"])
                st.caption(
                    f"{row['source_id']} · {row['locator']} · {row['retrieval_reason']} · {row['source_revision']}"
                )
                if row["knowledge_type"] == "forensic_artifact":
                    st.caption("Tài liệu tham khảo pháp chứng · knowledge only")
                elif row["knowledge_type"] == "detection_rule":
                    st.caption("Luật tham khảo · chưa thực thi trong detector")
                source_link(row)
    with st.expander("Thông tin chỉ mục"):
        st.caption(f"{counts.get('documents', 0):,} tài liệu · {counts.get('chunks', 0):,} đoạn")
        st.caption(f"BM25 {state['lexical']} · vector {state['dense']}")
        if state["active_snapshot"]:
            st.code(state["active_snapshot"])


def report_view(result):
    kb = result.get("knowledge")
    if not kb:
        return
    with st.expander("Nguồn tri thức của cuộc điều tra"):
        st.caption(f"{kb['status']} · yêu cầu {kb['requested_mode']} · đã dùng {kb['effective_mode'] or '—'}")
        if kb.get("snapshot_id"):
            st.code(kb["snapshot_id"])
        for row in kb.get("references", []):
            st.write(row["title"])
            st.caption(
                f"{row['knowledge_ref_id']} · {row['locator']} · "
                + ("Được trích dẫn" if row["cited"] else "Đã gửi cho AI")
            )
            st.text(row["excerpt"])
            source_link(row)
        for item in kb.get("retrieval_trace", []):
            st.caption(
                f"{item['agent']} · {item['trigger']} · {item['status']} · "
                f"{len(item['injected_refs'])} đoạn đã gửi · {item.get('fallback_reason') or ''}"
            )
