# Vận hành điều tra sau cải tiến

## Luồng xử lý

`queued → quét toàn phạm vi → luật/tương quan → kiểm chứng → lưu findings và cảnh báo → AI bổ sung → hoàn tất`

- `GET /api/v1/investigations/{id}` trả kết quả sơ bộ ngay sau khi hoàn tất phát hiện, dù job còn `running`.
- Kết quả có `publication.detection` và `publication.enrichment`. Giao diện tự cập nhật khi có phần bổ sung.
- Báo cáo JSON/Markdown được xuất ngay khi đã có kết quả sơ bộ. Xem trạng thái publication trước khi sử dụng.
- Cảnh báo đã phát giữ nguyên ID, thời điểm phát và lịch sử khi AI bổ sung. Các đánh giá lại findings/mức rủi ro chỉ mở khi job đã kết thúc thành công.
- Nếu AI không hoàn tất, job kết thúc với `completed_with_warnings`; findings, bằng chứng, cảnh báo và playbook đã lưu vẫn còn. Đây không phải khẳng định đã có phân tích AI đầy đủ.

## Dữ liệu và kiểm chứng

`RECORD_BATCH_SIZE` (mặc định 1000) điều khiển kích thước truy vấn, không cắt tổng dữ liệu điều tra. Phân trang dùng `(timestamp, id)` nên các sự kiện trùng thời gian không bị bỏ qua. Beacon và tương quan sử dụng dữ liệu xuyên các batch.

`coverage` cung cấp `matching_records`, `scanned_records`, `scan_status`, `batch_size`, `batches` và `source_counts`. Deadline/ngân sách vẫn có hiệu lực: điều tra bị dừng trước khi xong bước phát hiện không được coi là đã quét đầy đủ.

`MAX_RECORDS` được giữ để tương thích cấu hình cũ, không còn là giới hạn số sự kiện đưa qua luật. Prompt AI vẫn bị giới hạn để kiểm soát chi phí. `coverage.ai` báo số evidence ID đã đưa vào ngữ cảnh từng vai trò; số này không đồng nghĩa AI đã đọc toàn bộ nội dung log. Tool `query_events` hỗ trợ `offset` và `limit` (tối đa 25) trong đúng scope đã khóa.

Phiên bản này vẫn giữ toàn bộ scope trong bộ nhớ của job và lưu bằng chứng vào JSON kết quả để tương thích giao diện/export hiện tại. Đọc theo batch giảm kích thước mỗi lần truy vấn, **chưa bảo đảm bộ nhớ cố định** cho scope rất lớn. Chọn khoảng thời gian hợp lý, theo dõi RAM và dung lượng PostgreSQL; chưa có benchmark tải sản xuất.

`verification` phân biệt:

- `reference_integrity`: evidence ID có thuộc scope không.
- `rule_support`: bằng chứng có tái lập điều kiện của luật không.
- `semantic_correctness: not_established`: chưa khẳng định ý nghĩa độc hại hay độ chính xác AI.
- `analyst_review: pending`: chưa có xác nhận kết luận cuối của chuyên viên.

`checks_passed` không phải độ chính xác 100%. Không còn gán `evidence_validity = 1.0` cho kết quả điều tra.

## Giả thuyết AI

`AI_HYPOTHESES_ENABLED=true` cho phép specialist đề xuất giả thuyết có cấu trúc. Backend kiểm tra evidence ID đã thực sự đưa vào ngữ cảnh và kiểm tra lại lệnh gốc cho ba nhóm ban đầu:

- PowerShell có `-enc` hoặc `-EncodedCommand`.
- `mshta.exe` sử dụng URL HTTP(S).
- `certutil.exe -urlcache` sử dụng URL HTTP(S).

Kết quả nằm riêng trong `hypotheses`, với giải thích lành tính và bằng chứng cần thu thêm. `supported_observation` chỉ xác nhận hình dạng thao tác trong log, không kết luận mã độc. Các đề xuất chạy ở chế độ đánh giá riêng (`affects_alert=false`), chưa tự nâng severity hay phát cảnh báo. Các dạng hành vi ngoài ba bộ kiểm tra chưa được tự động xác nhận. Đặt biến cấu hình về `false` để tắt đề xuất.

## Hàng đợi và phục hồi

Compose sản phẩm có service `worker` riêng. API đặt `WORKER_ENABLED=false`, worker dùng `python -m app.worker`. Tất cả consumer phải sử dụng cùng cơ sở dữ liệu và cùng `MAX_CONCURRENT_JOBS`; khóa trong DB giới hạn số job chạy chung, kể cả request tương thích đồng bộ.

`POST /api/v1/investigate` cũng đưa job vào hàng đợi. Nó chờ trong thời hạn cấu hình rồi trả kết quả hoặc HTTP 202 với `investigation_id` để client tiếp tục poll. Consumer của request còn hoạt động sau HTTP 202. Khuyến nghị client mới dùng `POST /api/v1/investigations` và poll.

Các thông số:

| Biến | Mặc định | Ý nghĩa |
|---|---:|---|
| `MAX_CONCURRENT_JOBS` | 2 | Số slot chạy chung trong DB |
| `MAX_PENDING_JOBS` | 100 | Tổng job queued/running được tiếp nhận |
| `LEASE_SECONDS` | 60 | Thời hạn quyền thực thi; runner tự gia hạn |
| `MAX_JOB_ATTEMPTS` | 3 | Tổng số lần nhận chạy trước khi hết quyền tự thử lại |
| `JOB_RETRY_DELAY_SECONDS` | 2 | Thời gian chờ sau khi mất lease |

Mỗi lần nhận job có token sở hữu mới. Worker cũ không được gia hạn/lưu kết quả sau khi hết lease hoặc job đã được giao lại. Khi mất lease, job tự xếp hàng lại đến giới hạn số lần thử.

Checkpoint lưu sau bước phát hiện và sau từng vai trò AI. Nếu gián đoạn trước lần công bố đầu, job phải quét lại; sau khi công bố, nó tiếp tục phần bổ sung còn thiếu và giữ ID findings/cảnh báo. Ngân sách lượt gọi, token đã biết, thời gian đã ghi nhận và biên nhận tri thức được giữ qua lần phục hồi. Một request AI đang bay khi tiến trình chết có thể đã bị provider tính phí; không có bảo đảm gọi provider đúng một lần.

Nếu provider không trả usage (hoặc mất kết nối trước khi nhận usage), ngân sách giữ lại phần ước tính của request đó để tránh cấp lại qua retry/restart. `timings.unreported_token_reservation` là phần dự phòng, không phải token đã được provider xác nhận. Cơ chế này có thể dừng AI sớm hơn khi provider không cung cấp usage.

Job bị hủy chủ động không tự chạy lại. Lỗi cấu hình hoặc hết deadline không retry vô hạn. Nếu đã có kết quả phát hiện, lỗi ở phần bổ sung giữ nguyên kết quả và báo giới hạn rõ ràng.

## Cấu hình và nâng cấp

Job mới lưu cấu hình thực thi, model, URL provider, ngưỡng cảnh báo, phiên bản workflow/luật/prompt và knowledge snapshot. Thực thi sử dụng bản cấu hình riêng theo job; thay đổi cấu hình mặc định không thay đổi job đã xếp hàng. API key không lưu trong snapshot/checkpoint.

Snapshot cũ chưa có đầy đủ trường sử dụng giá trị hiện tại cho các trường thiếu. Phiên bản workflow không được hỗ trợ bị từ chối rõ ràng. Khi đổi logic workflow/luật/prompt cần cập nhật phiên bản tương ứng và có kế hoạch cho job cũ.

Migration bổ sung `attempt_count`, `next_retry_at`, `checkpoint` và index hàng đợi, không xóa dữ liệu hiện có. Chạy kiểm thử migration trước khi áp dụng vào bản dữ liệu vận hành.

Tại thư mục `product`, khởi động bản mới bằng:

```powershell
docker compose up -d --build
```

Lệnh này build lại API/frontend/worker và áp dụng migration lúc khởi động. Không dùng `down -v` vì sẽ xóa volume dữ liệu. Phần xác thực người dùng và danh tính audit giữ nguyên theo phạm vi yêu cầu.

## Kiểm thử

Tại thư mục gốc dự án:

```powershell
verification/.venv/Scripts/python.exe -m pytest -c verification/pytest.ini verification/tests -q
docker compose -f product/compose.yaml config --quiet
```

Test sử dụng DB tạm và provider giả lập; không gọi provider thật. Kiểm thử dense/RAG tích hợp cần chuẩn bị weights/index riêng. Cần thêm kiểm thử trên PostgreSQL và Docker thực tế trước khi kết luận về tải/khả năng sẵn sàng sản xuất.
