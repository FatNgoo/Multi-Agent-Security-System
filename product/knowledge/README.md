# Nguồn tri thức

`starter-bm25.json.gz` chứa 209 tài liệu đã chuẩn hóa, 362 liên kết và thông tin xuất xứ của snapshot BM25. Docker đóng gói tệp này vào image API. Ở lần chạy đầu với RAG bật và cơ sở dữ liệu chưa có snapshot hoạt động, API dựng lại 215 đoạn tra cứu, kiểm mã snapshot và lưu trong PostgreSQL. Các lần khởi động sau dùng snapshot đang hoạt động, kể cả snapshot do quản trị viên cập nhật.

`sources.yaml` khai báo phạm vi trích xuất. `sources.lock.json` ghi revision, SHA-256, thời gian thu và phiên bản parser. Thư mục [notices](notices/) đi kèm các thông báo bản quyền và giấy phép của nguồn. Gói phân phối dùng các đoạn văn bản và trường đã chọn từ bản gốc, chuẩn hóa thành bản ghi JSON cho việc tìm kiếm.

| Nguồn | Phần được dùng | Ghi nguồn |
|---|---|---|
| MITRE Enterprise ATT&CK | Windows Persistence/C2, năm candidate của detector, parent và mitigation có quan hệ STIX | MITRE Corporation, lưu cùng LICENSE.txt. [Điều khoản tại revision đã nhập](https://github.com/mitre-attack/attack-stix-data/blob/a8db2f52eb933c9c99060c123e088b3326d3a607/LICENSE.txt) |
| ForensicArtifacts | Định nghĩa Windows trong windows.yaml và wmi.yaml, đường dẫn và phụ thuộc có trong nguồn | ForensicArtifacts contributors, Apache-2.0. [License tại revision đã nhập](https://github.com/ForensicArtifacts/artifacts/blob/9d4ac03f3918829e20ea29fbdd4a33cac4b7a8e7/LICENSE) |
| Sysmon | Sáu mục Event ID của tài liệu Microsoft Learn | Mark Russinovich, Thomas Garnier và Microsoft. Bản phân phối trích văn bản từ sáu mục tài liệu. [Bản nguồn](https://github.com/MicrosoftDocs/sysinternals/blob/2fd3249657118505564fd220e672e8ea45d35916/sysinternals/downloads/sysmon.md) · [CC BY 4.0 tại revision này](https://github.com/MicrosoftDocs/sysinternals/blob/2fd3249657118505564fd220e672e8ea45d35916/LICENSE) |
| Zeek | Trang conn/dns/http/ssl và bảng trường của bốn kiểu Info, edition lấy từ tiêu đề HTML | The Zeek Project, CC BY 4.0. [Tài liệu](https://docs.zeek.org/en/lts/reference/logs/) · [License](https://github.com/zeek/zeek-docs/blob/master/LICENSE) |
| Playbook nội bộ | verify/preserve/monitor và các bước có điều kiện theo từng rule | Quyền sử dụng trong đồ án. File triển khai và SHA nằm trong registry. |
| Sigma tùy chọn | Metadata của từng rule được quản trị viên duyệt | Tắt mặc định, cần chọn file và xem điều khoản trước khi nạp. [SigmaHQ](https://github.com/SigmaHQ/sigma/blob/master/LICENSE) |

BGE-M3 và multilingual-e5-small được lấy riêng theo commit, CPU inference cục bộ. Xem model card và license khi phân phối weights. [BGE-M3](https://huggingface.co/BAAI/bge-m3/tree/5617a9f61b028005a4858fdac845db406aefb181) · [multilingual-e5-small](https://huggingface.co/intfloat/multilingual-e5-small/tree/614241f622f53c4eeff9890bdc4f31cfecc418b3)

Quy trình cập nhật, nhập một nguồn nội bộ và rollback ở [runbook](../../docs/RAG_RUNBOOK.md). Chi tiết membership và cách kiểm trích dẫn ở [kiến trúc](../../docs/RAG_ARCHITECTURE.md).

## Chạy Hybrid với gói tri thức đi kèm

Trong `product/.env`, đặt `COMPOSE_PROFILES=rag`, `RAG_MODE=hybrid` và `RAG_INSTALL_DENSE=1`. Giữ `RAG_ENABLED=true`. Từ thư mục gốc, chạy các lệnh sau cho lần cài đầu trên máy mới.

```powershell
docker compose -f product/compose.yaml up -d --build
docker compose -f product/compose.yaml exec -T api python -m app.rag.cli model prepare --allow-network
docker compose -f product/compose.yaml exec -T api python -m app.rag.cli ingest --mode hybrid --from-starter
```

Lệnh cuối kích hoạt snapshot Hybrid từ tài liệu trong gói. Với kho tự cập nhật, dùng nguồn đã đồng bộ của kho đó và bỏ `--from-starter`. Kiểm tra `/api/v1/knowledge/status` để thấy `lexical` và `dense` cùng báo `ready`. Các lần khởi động sau chỉ cần `docker compose -f product/compose.yaml up -d`. Nếu mất volume Qdrant, dùng `rebuild` thay cho `ingest` với cùng nguồn và model để tái tạo chỉ mục.

## Đóng gói lại sau khi cập nhật tri thức

Trên máy quản trị đã sync nguồn và ingest bộ BM25 mới, chạy từ thư mục gốc repo:

```powershell
docker compose -f product/compose.yaml exec -T api python -m app.rag.cli package-bm25 --output /tmp/starter-bm25.json.gz
docker compose -f product/compose.yaml cp api:/tmp/starter-bm25.json.gz product/knowledge/starter-bm25.json.gz
```

CLI đọc các nguồn đã khóa phiên bản và so mã snapshot tính lại với snapshot đang hoạt động trước khi ghi tệp. Khi thay đổi nguồn hoặc điều khoản phân phối, cập nhật registry, lock và giấy phép tương ứng cùng gói trong Git. Người cài mới chỉ cần bản clone và Docker. Kho BM25 này dùng CPU và PostgreSQL; cấu hình hybrid có quy trình chuẩn bị model và Qdrant riêng trong runbook.
