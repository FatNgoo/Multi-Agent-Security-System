"""Vietnamese presentation of the finding templates used in saved investigations."""

ASSET_REASON = "Analyst-supplied high asset criticality increases the urgency of reviewing this persistence indicator."
ASSET_SUFFIX = " The analyst identified this asset as high criticality."
REASONS = {
    "Registry change without a recognized persistence location.":
        "Log ghi nhận thay đổi trong Registry. Vị trí bị thay đổi nằm ngoài các vị trí mà quy tắc theo dõi để phát hiện Persistence.",
    "DNS shape anomaly with unknown payload purpose.":
        "Truy vấn DNS có nhãn dài bất thường. Chưa đủ bằng chứng để xác định mục đích của dữ liệu trong truy vấn.",
    "User supplied benign destination context lowers triage priority.":
        "Theo thông tin người dùng cung cấp, đích kết nối phục vụ hoạt động hợp lệ. Vì vậy, dấu hiệu này có mức ưu tiên điều tra thấp hơn.",
    "Cross-source process/network association strengthens investigation priority.":
        "Log từ nhiều nguồn cho thấy mối liên hệ giữa tiến trình và kết nối mạng đáng chú ý, nên dấu hiệu này được ưu tiên điều tra.",
    ASSET_REASON:
        "Chuyên viên xếp tài sản này vào nhóm có mức độ trọng yếu cao, nên dấu hiệu Persistence cần được ưu tiên xác minh.",
}
DEFAULT_REASON = "Persistence or network indicator requires analyst validation."
LIMITATIONS = {
    "Administrative software can produce this activity. Validate ownership and change records.":
        "Phần mềm quản trị cũng có thể tạo ra hoạt động này. Cần xác minh ai chịu trách nhiệm và đối chiếu với hồ sơ thay đổi.",
    "Periodicity also occurs in software updates and monitoring.":
        "Phần mềm cập nhật và công cụ giám sát cũng có thể kết nối theo chu kỳ. Riêng tính chu kỳ chưa đủ để kết luận đây là lưu lượng C2.",
    "Destination reputation and payload purpose are unknown.":
        "Chưa xác định được độ tin cậy của đích kết nối và mục đích của payload.",
    "Long DNS labels are also used by legitimate services. Payload content is unverified.":
        "Dịch vụ hợp lệ cũng có thể dùng nhãn DNS dài. Nội dung payload trong truy vấn chưa được xác minh.",
}


def reason_text(reason, agent):
    if reason.startswith("Analyst review: "):
        return "Chuyên viên đánh giá lại: " + reason.removeprefix("Analyst review: ")
    base = reason.removesuffix(ASSET_SUFFIX)
    if base == DEFAULT_REASON:
        if agent == "c2":
            return "Cần xác minh liệu dấu hiệu trong lưu lượng mạng có liên quan đến C2 hay xuất phát từ hoạt động hợp lệ."
        return "Cần xác minh liệu thay đổi cấu hình có phục vụ mục đích duy trì hiện diện (Persistence) hay là hoạt động quản trị hợp lệ."
    if base not in REASONS:
        return reason
    translated = REASONS[base]
    if reason != base and base != ASSET_REASON:
        translated += " Chuyên viên đã xếp tài sản này vào nhóm có mức độ trọng yếu cao."
    return translated


def finding_for_display(finding):
    result = finding.copy()
    if reason := finding.get("severity_reason"):
        result["severity_reason"] = reason_text(reason, finding.get("agent"))
    if finding.get("limitations"):
        result["limitations"] = [LIMITATIONS.get(line, line) for line in finding["limitations"]]
    return result
