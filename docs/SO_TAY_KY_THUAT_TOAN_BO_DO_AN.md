# Sổ tay kỹ thuật đồ án điều tra Persistence và Command and Control từ Sysmon và Zeek

**Bản cập nhật RAG ngày 01/12/2026, tiếp nối lần đối chiếu 28/11/2026.** Tài liệu mô tả mã đang có trong workspace, gồm các thay đổi nhập log và giao diện sau hồ sơ đề cương cũ. Có thể đưa riêng file này cho người hướng dẫn hoặc GPT. Các đường dẫn tương đối giúp mở mã khi đọc trong repository. Địa chỉ `localhost` trỏ tới máy đang chạy Docker của người đọc. Các giá trị cấu hình trong tài liệu là mặc định của mã, trừ nơi ghi rõ là số đo của một lần chạy.

## Mục lục

1. [Bài toán và một cuộc điều tra từ đầu đến cuối](#bai-toan)
2. [Kiến trúc, giao diện và ranh giới dữ liệu](#kien-truc)
3. [Nhập log, chuẩn hóa và đối chứng bản gốc](#nhap-log)
4. [Cơ sở dữ liệu, hàng đợi và phạm vi điều tra](#du-lieu)
5. [Từng tác tử, từng công cụ và vai trò của AI](#tac-tu)
   - [5.5. RAG và MITRE ATT&CK trong đồ án](#rag-mitre)
6. [Danh mục luật, công thức và cơ sở suy luận](#luat)
7. [Tương quan, mức ưu tiên, cảnh báo và biện pháp](#tuong-quan)
8. [Đọc kết quả, API và vận hành](#van-hanh)
9. [Kiểm thử, đánh giá và các bộ log cụ thể](#kiem-thu)
10. [Bản đồ thư mục và file](#ban-do)
11. [Muốn thay đổi một chức năng thì sửa ở đâu](#thay-doi)
12. [Giới hạn, câu hỏi bảo vệ và nguồn đối chứng](#gioi-han)

<a id="bai-toan"></a>

## 1. Bài toán và một cuộc điều tra từ đầu đến cuối

Đồ án xây dựng một ứng dụng **phân tích log đã thu**. Đầu vào là sự kiện trên máy Windows, bản ghi mạng hoặc access log. Đầu ra là những quan sát có thể lần lại đến bản ghi gốc, liên hệ giữa quan sát, mức ưu tiên cho người trực và kế hoạch xử lý đề xuất. Người dùng chủ động chọn tệp và khoảng thời gian. Backend xử lý phạm vi đó theo luật và thống kê. Khi người dùng chọn Gemini hoặc DeepSeek, mô hình đọc phần bằng chứng được cấp để diễn giải và đề xuất. Quyết định thay đổi hệ thống thật thuộc về chuyên viên vận hành.

**Persistence** là bài toán tìm dấu vết cấu hình có thể giúp chương trình được chạy lại, chẳng hạn khi người dùng đăng nhập. **Command and Control (C2)** là bài toán tìm dấu vết máy liên lạc với bên điều khiển. Máy có một mục tự chạy và mạng có một kết nối HTTP cùng buổi sáng là hai quan sát. Muốn lập luận mạnh hơn, cần biết tiến trình nào thay đổi cấu hình, tiến trình nào tạo kết nối, luồng nào ở cảm biến tương ứng với kết nối trên máy. Đó là lý do kết hợp hai nguồn.

| Khái niệm | Một ví dụ | Dùng ở đâu |
|---|---|---|
| Dataset | Một lần nhập `sysmon.jsonl`, có UUID, SHA-256 và số bản ghi | Chọn phạm vi và truy nguồn |
| Event / evidence | Một sự kiện Sysmon ID 3 có thời điểm, máy, tiến trình và IP | `evidence_id` trỏ tới đúng hàng trong kho |
| Event ID Windows | Số `3` biểu thị loại sự kiện kết nối Sysmon | Điều kiện luật. Nhiều bản ghi có cùng số này |
| EventRecordID | Số thứ tự mà Windows ghi cho sự kiện trong kênh | Đối chiếu EVTX/XML với máy nguồn |
| Finding | Luật `run_key` gắn một thay đổi registry với bằng chứng | Có mã luật, phân loại, confidence và mức ưu tiên |
| Relationship | Bản ghi sửa Run Key, Sysmon ID 3 và Zeek conn chia sẻ các khóa phù hợp | Đánh giá sức mạnh liên hệ |
| Assessment | Đoạn diễn giải tiếng Việt cùng mã bằng chứng do agent trả về | Đọc thêm giả thuyết và giới hạn |
| Alert | Đối tượng theo dõi có vòng đời xử lý của một cuộc điều tra | Nhận việc, ghi chú, đóng cảnh báo |
| Ground truth | Nhãn của người dựng kịch bản ghi hành vi mong đợi | Chấm kết quả sau điều tra, để riêng khỏi dữ liệu cung cấp cho AI |

### 1.1. Ví dụ đi xuyên hệ thống

1. Người dùng chọn Sysmon và Zeek trong **Nhập log**. API xem trước nhận diện từng tệp, thử đọc các bản ghi, đếm nguồn và tính khoảng UTC. Đến đây người dùng đã thấy dữ liệu nào đọc được nhưng chưa tạo cuộc điều tra.
2. Bấm **Lưu**. Mỗi tệp hợp lệ được ghi trong một giao dịch gồm metadata dataset và các sự kiện con. Khi dùng lại đúng dữ liệu và ánh xạ, giao diện lấy lại dataset đã lưu.
3. Bấm **Phân tích các tệp đã lưu**, chọn mode, kiểm tra khoảng UTC. Ví dụ chỉ định máy LAB và khoảng IP thuộc máy nếu cần phân tích cả endpoint và sensor theo host. Frontend gửi các ID dataset, không tải lại toàn bộ log.
4. API tạo job. Worker nhận job và đưa `InvestigationRequest` vào đồ thị. Supervisor lấy các nguồn thực sự hiện diện trong phạm vi. Có Sysmon và Zeek thì kế hoạch gồm persistence, c2, correlation, verification, response, report.
5. Agent persistence tìm thấy một thay đổi Run Key. Agent C2 thống kê kết nối đến từng đích và tìm một nhóm đủ số lượng, lặp khá đều. Hai phát hiện ban đầu có bằng chứng riêng.
6. Agent tương quan tra ProcessGuid của tiến trình sửa registry, tìm Sysmon ID 3 cùng máy và GUID, rồi so hai đầu IP/cổng, giao thức và thời gian với Zeek conn. Nếu đủ điều kiện, hệ thống lưu bộ ba evidence ID. Nếu luồng vừa khớp cũng là bằng chứng của giả thuyết C2, rubric có thể nâng ưu tiên.
7. Verification kiểm tra tham chiếu, response lập kế hoạch chung, report bổ sung tri thức ATT&CK. Backend ghi kết quả và tạo cảnh báo khi đạt ngưỡng. Người dùng mở bằng chứng, xem nhận định, lưu đánh giá hoặc tải báo cáo. Mỗi lần chạy có ID để mở lại.
8. Khi cần kiểm chứng, lấy `dataset_id` và `record_index` từ evidence, so với bản ghi trong tệp có cùng SHA-256. Khi hai bản xuất có nội dung sự kiện tương đương nhưng bytes khác nhau, hai digest khác nhau. Phải chọn một biểu diễn cho một lượt điều tra để tránh đếm trùng.

<a id="kien-truc"></a>

## 2. Kiến trúc và trải nghiệm người dùng

```mermaid
flowchart LR
  U[Người phân tích] --> UI[Streamlit]
  UI -->|HTTP| API[FastAPI]
  API -->|preview hoặc lưu| P[Bộ đọc và chuẩn hóa]
  P -->|khi lưu| DB[(PostgreSQL / SQLite)]
  API -->|tạo job| DB
  DB --> W[Worker của backend]
  W --> G[Đồ thị LangGraph]
  G --> T[Công cụ truy vấn và luật Python]
  T --> DB
  K[(Knowledge SQL và Qdrant theo snapshot)] -->|prefetch trước specialist và advisor| G
  G -->|mode online| AI[Gemini / DeepSeek]
  G --> R[Kết quả, đề xuất, cảnh báo]
  R --> DB
  DB --> API
```

**Các service của Compose.** `frontend` chạy Streamlit, nhận thao tác và gọi API qua `http://api:8000` trong mạng Docker. `api` chạy Uvicorn/FastAPI, chứa parser, nghiệp vụ và worker. `db` chạy PostgreSQL 16, giữ dữ liệu trên volume. Khóa provider được đọc ở backend. UI có trạng thái tạm theo phiên trình duyệt như tệp đang chọn, bộ lọc, cache preview và ID job đang mở. Dataset và điều tra đã ghi tồn tại trong DB sau khi làm mới trang. Build image sao chép mã ứng dụng và cài thư viện. Tệp trong `testcase/` đi vào ứng dụng khi người dùng nhập hoặc script verification nạp chúng.

| Môi trường | UI / API trên máy chủ | Kho và mục đích |
|---|---|---|
| Sản phẩm qua Docker | `8501` / `8000`, bind loopback | Project Compose và volume của product. Người dùng tự nhập log |
| Verification qua Docker | `18501` / `18000` | Project, network và volume riêng. Script kiểm tra `/health` trước khi ghi ca thử |
| Python local | Theo lệnh chạy Streamlit/Uvicorn | Backend dùng SQLite local nếu không cấu hình `DATABASE_URL` |
| Pytest / evaluation | Thường gọi FastAPI bằng TestClient | DB thử có vòng đời riêng. Evaluation tạo thư mục tạm và tắt worker cho phép đo đồng bộ |

### 2.1. Bốn màn hình và nguồn của từng con số

Giao diện lấy cảm hứng từ cách quan sát sự kiện của Wazuh. Dashboard ở đây được dựng bằng Streamlit và Altair trên dữ liệu FastAPI truy vấn từ SQL. Khi trình bày đồ án, có thể gọi Wazuh là tham chiếu bố cục. Frontend, api và db là ba service cơ sở. Profile RAG thêm Qdrant trong mạng nội bộ của từng project Compose. Các luật và tác tử mô tả trong sổ tay do backend Python của dự án thực hiện.

| Màn hình | Người dùng làm gì | Điều thực sự xảy ra |
|---|---|---|
| **Tổng quan** | Chọn nguồn và khung thời gian, xem phân bố nguồn, biểu đồ thời gian, loại sự kiện, bản ghi gần nhất | `overview()` lấy min/max từ event time. Khung “giờ cuối” tính lùi từ sự kiện mới nhất của nguồn, phù hợp log lịch sử. SQL chia khoảng thành các ô thời gian, nhóm theo nguồn. Danh sách loại lấy tối đa 8 nhóm, sự kiện gần nhất tối đa 12 hàng. Thống kê alert lấy từ bảng alerts và có vòng đời độc lập với bộ lọc event |
| **Nhập log** | Thả nhiều tệp, kiểm tra số bản ghi, nguồn, trạng thái sẽ thêm/dùng lại, xem thời gian và hash, bấm lưu | Giới hạn giao diện 50 tệp một lượt. Preview cache theo digest, tên, lựa chọn nguồn và ánh xạ. Một tệp lỗi có thể được xử lý riêng trong khi các tệp hợp lệ vẫn lưu được. Cột “Mới nhập” đọc 5 dataset gần nhất |
| **Phân tích** | Chọn tối đa 20 dataset, mode, chiến lược, host, IP, thời gian, tài sản và ngữ cảnh hợp lệ | Mẫu biểu lấy khoảng mặc định từ metadata, làm tròn để giao diện giờ/phút bao phủ dữ liệu. Gửi job nền và hỏi trạng thái định kỳ. Các tab **Nhận định**, **Bằng chứng**, **Báo cáo** cùng đọc kết quả của một job |
| **Theo dõi** | Tìm cuộc điều tra theo tên tệp hoặc mã, mở kết quả, lọc và xử lý cảnh báo, xem kho tệp, thống kê, tra ATT&CK | Các mục dùng API khác nhau. Nhật ký hiển thị tên dataset đầu và số tệp còn lại, mode, thời điểm và priority. Một số bộ lọc áp dụng trên trang đang tải. Đổi trang khi tìm điều tra cũ |

**Hai biểu đồ dễ nhầm.** Timeline tổng quan được tổng hợp bằng SQL trên các event trong bộ lọc. Timeline của một *cuộc điều tra* lấy từ tập bằng chứng mà job trả về, dùng Pandas chuyển ISO 8601 về UTC, gom theo thời gian rồi vẽ bằng Altair. Với kho lớn, hình dạng và số lượng của hai biểu đồ có thể khác nhau hoàn toàn hợp lý. Khi trích số liệu đồ án, ghi rõ màn hình, UTC, dataset và coverage.

**Luồng xem lại.** Chọn dòng ở nhật ký → mở cuộc điều tra → tìm evidence theo mã hoặc nguồn → xem normalized và raw. Tab báo cáo cho tải Markdown và JSON. Markdown phù hợp để đọc và trình bày. JSON thuận tiện kiểm lại danh sách evidence, thời gian, ngân sách, quan hệ và kế hoạch. Render kết quả cũ đọc dữ liệu đã lưu. Thao tác mở báo cáo không cần gọi lại provider.

[Mã điều khiển màn hình](../product/frontend/app.py) · [Màn hình nhập](../product/frontend/import_ui.py) · [Truy vấn tổng quan](../product/app/services/overview.py)

<a id="nhap-log"></a>

## 3. Pipeline nhập log

### 3.1. Từ tệp đến một hàng Event

`LogImport` nhận luồng bytes, tên và loại nguồn do người dùng chọn. `identify` xem phần đầu và dấu hiệu cấu trúc như chữ ký/đuôi, header TSV, header IIS, hình dạng dòng Apache hoặc các khóa trong JSON. Trong một số nhánh, đuôi tệp quyết định parser thử trước, sau đó parser xác thực nội dung. `summarize` duyệt các hàng, tính số lượng, min/max UTC, tập host/IP, số bản ghi thiếu giờ xác định. Upload gọi cùng logic với preview. Sau khi kiểm tra, backend duyệt lại để insert theo lô 250, giữ nguyên tính nguyên tử của **một tệp**. Các tệp khác nhau trong cùng lượt UI có giao dịch riêng.

Mỗi parser đưa về cùng giao diện nội bộ gồm **vị trí bản ghi, thời gian UTC, host, loại event, mô tả, trường chuẩn hóa, nội dung gốc và nguồn thực tế**. Nhờ vậy detector dùng `source_ip` thống nhất dù bên Windows tên trường là `SourceIp` và bên Zeek là `id.orig_h`. `record_index` có thể là số dòng vật lý, vị trí trong mảng JSON hoặc thứ tự event trong EVTX/XML. Dùng đúng loại vị trí khi so với tệp. `raw` giữ biểu diễn mà parser cung cấp, có thể là dòng nguyên bản, dict gốc, hoặc dữ liệu XML đã tách trường. Muốn đối chứng đến từng byte hãy giữ riêng file gốc khớp SHA-256.

### 3.2. Những nguồn thực sự được hỗ trợ

| Dữ liệu đầu vào | Bộ đọc và căn cứ nhận diện | Trường quan trọng, kết quả và giới hạn |
|---|---|---|
| Sysmon JSONL theo schema nội bộ | `sysmon_parser.parse_jsonl`, đối tượng theo dòng có timestamp, host, event_id, description | Pydantic kiểm host và mô tả, Event ID, timestamp có timezone. Đổi sang UTC rồi chuẩn hóa các trường tiến trình/mạng |
| Windows XML | `sysmon_xml_rows` đọc từng Event bằng iterparse, hỗ trợ root Event hoặc Events | Đọc System/Provider, EventID, Computer, TimeCreated.SystemTime và EventData/Data theo Name. Nhánh XML này dành cho Sysmon. Parser cấm DTD, giải phóng phần tử đã đọc, không cần dựng toàn bộ cây trong RAM |
| EVTX nhị phân | `evtx_rows` kiểm chữ ký, kích thước chunk, đọc bằng thư viện evtx, tách XML an toàn | Phân nguồn theo provider từng bản ghi. Sysmon đi vào detector Sysmon. Security, BITS và các kênh Windows khác giữ ở `windows_event` làm bằng chứng. Có XML và ID bản ghi để đối chứng |
| Windows JSON Lines kiểu OTRF | `EventID`, `Hostname`, `SourceName`. Hàm `otrf_rows` xử lý từng dòng | Thử `UtcTime`, `TimeCreated` rồi `@timestamp` theo logic parser. Giờ địa phương thiếu timezone được đếm và bỏ qua khi không lấy được UTC. Một tệp có thể chứa nhiều provider |
| Sysmon dạng phẳng, mảng JSON hoặc JSON Windows có `EventData` | `document_row` nhận dạng cấu trúc theo trường. Bản bao có `Provider`, `EventID`, `Computer`, `EventData` | Mảng và JSONL có cách tách bản ghi khác nhau. Nhánh Windows lấy thời gian payload UTC nếu có, nếu không lấy thời gian tạo có múi giờ. Giữ object gốc, đưa trường trong EventData vào bộ chuẩn hóa |
| Zeek conn/dns/http JSON Lines, JSON trong document, TSV ASCII | `identify_zeek_source`, `parse_zeek`. Header `#path`, `#fields`, `#types`, dấu phân cách hoặc dấu hiệu như `conn_state`, `query`, `method` | Đọc `ts` Unix, UID, IP/cổng, protocol theo loại. Kiểm IP, miền cổng, và các trường số như duration/bytes. TSV cần đủ header tương ứng số cột |
| Zeek OTRF | `@proc=zeek` và `@stream` trên bản ghi. Đọc cả `combined_zeek.log` | Chuyển các alias `id_orig_h`, `id_resp_p` v.v. sang tên mà parser hiểu. Từng dòng giữ loại nguồn riêng. `loaded_scripts` thiếu ts được đếm riêng. Tệp chỉ chứa inventory không đưa được lên timeline |
| TLS/SSL, luồng Zeek bổ trợ có dấu hiệu nhận diện | `zeek_other`, dùng tên stream khi có hoặc các trường đặc trưng của Zeek | Trong nhánh Zeek thông thường có thể giữ UID, IP/cổng, server_name, version, validation_status, JA3. Luồng OTRF bổ trợ có raw để tra cứu. Các trường này hữu ích khi kiểm chứng tên miền hoặc chứng chỉ. Luật chu kỳ hiện đọc `zeek_conn` |
| IIS W3C, Apache access log | `web_access.web_rows` đọc `#Fields:` hoặc mẫu dòng request, hỗ trợ UTF-8 và fallback Latin-1 | Chuẩn hóa IP khách, IP máy chủ khi có, phương thức và trạng thái HTTP. IIS dùng date + time UTC, Apache dùng offset trong dòng. Có thể thấy yêu cầu tới web server dù không có quan sát từ Sysmon |
| PCAP, ZIP, CSV nhãn, Markdown | Nằm ở khâu chuẩn bị hoặc đối chứng | Với PCAP, công cụ verification có thể đọc capture bằng Zeek để sinh conn/dns/http rồi nhập log dẫn xuất. Với ZIP Windows lớn, tách dữ liệu cần thiết. Manifest, README, ground truth không phải sự kiện để cấp cho agent |

**Ánh xạ trường khi gặp JSON lạ.** Trong cấu hình nguồn từng tệp, bên trái là tên chuẩn hệ thống cần, bên phải là tên hoặc đường dẫn trong bản ghi. Ví dụ dưới đây áp dụng nếu `time_utc` thực sự biểu thị UTC. Chọn nguồn Sysmon để thể hiện kiến thức của người nhập về nguồn gốc. Trường cùng tên nguyên văn được xét trước đường dẫn có dấu chấm. Khi thiếu đường dẫn hoặc dữ liệu gốc xung đột với giá trị ánh xạ, parser trả lỗi. Ánh xạ thay tên/trích trường, không suy ra dữ liệu bị thiếu.

```json
{"Computer":"host.name","EventID":"event.code","UtcTime":"time_utc"}
```

**Nhận diện trùng.** Preview tính SHA-256 trên bytes của tệp. Lúc lưu, chế độ dùng lại so **hash + nguồn + ánh xạ trường**. Cùng bytes nhưng chọn hai đường dẫn khác nhau có thể đại diện hai cách diễn giải và tạo dataset khác. PostgreSQL dùng advisory lock khi lưu có yêu cầu dùng lại, SQLite dùng giao dịch ghi tương ứng. UI giữ receipt gồm các tệp thực sự đã lưu/dùng lại. Phép so này không phát hiện hai biểu diễn tương đương về mặt nội dung, ví dụ XML và JSONL của cùng một lượt thu.

**Giới hạn dung lượng có hai tầng.** Streamlit cấu hình `maxUploadSize=100` ở frontend. Backend dùng `MAX_UPLOAD_BYTES` mặc định 5.000.000 byte, `MAX_WINDOWS_UPLOAD_BYTES` mặc định 100 MiB cho những nhánh Windows đủ điều kiện, gồm EVTX, OTRF Windows, Windows JSONL có cấu trúc được nhận diện và XML. Một document JSON lớn chứa mảng vẫn có thể đi qua giới hạn chung. `.json` không tự động đồng nghĩa 100 MiB. Dung lượng upload, số tệp một lượt và số bản ghi được phân tích là ba giới hạn khác nhau.

[Mã nhận diện, map và kiểm tra](../product/app/ingestion/upload.py) · [Nguồn Windows](../product/app/ingestion/windows_logs.py) · [Nguồn Zeek](../product/app/ingestion/zeek_parser.py) · [Cấu hình UI](../product/frontend/.streamlit/config.toml)

### 3.3. Từ điển trường để đọc song song Windows, Zeek và dashboard

| Ý nghĩa | Windows / Sysmon | Zeek | Hệ thống dùng để làm gì? |
|---|---|---|---|
| Thời gian quan sát | `System/TimeCreated/@SystemTime`, `UtcTime` hoặc timestamp do định dạng quy định | `ts` theo Unix epoch, có thể có phần giây thập phân | Đưa về UTC tại trường `timestamp`. Lấy biên scope, tạo timeline, tính khoảng giữa các flow |
| Định danh nguồn | `Computer`, provider, channel và có thể có `EventRecordID` | `uid` và tên stream như conn/dns/http/ssl | `host` nhận diện máy ở endpoint. `normalized.zeek_uid` giúp lần sang log Zeek khác. `evidence_id` định danh hàng trong DB của dự án |
| Loại sự kiện | ID 1 tạo process, 3 kết nối mạng, 11 tạo file, 12/13/14 thay đổi registry | Có thể có cùng UID ở nhiều loại log mô tả các khía cạnh khác nhau | Cặp `source` + `event_id` hoặc loại stream quyết định luật có thể xét. Trên hàng Zeek, `event_id=0` là quy ước của ứng dụng |
| Định danh tiến trình | `ProcessGuid`, `ParentProcessGuid`, `Image`, `ParentImage`, `CommandLine` | Thường không có GUID tiến trình Windows | Chuẩn hóa thành `process_guid`, `parent_process_guid`, `image`, `parent_image`, `command_line`. Cây tiến trình dùng host và GUID |
| Đích thay đổi | `TargetObject`, `TargetFilename`, `Details` | Không áp dụng với bộ luật persistence hiện tại | `target_object` nhận đường dẫn registry hoặc đường dẫn tệp tùy loại event. Phải đọc kèm Event ID |
| Hai đầu kết nối | `SourceIp`, `SourcePort`, `DestinationIp`, `DestinationPort`, `Protocol` | `id.orig_h`, `id.orig_p`, `id.resp_h`, `id.resp_p`, `proto` | Cùng về `source_ip/source_port/dest_ip/dest_port/protocol`. Phía originator/responder của Zeek cần cùng chiều quan sát endpoint để ghép |
| Chi tiết giao thức | Các trường Sysmon tùy theo event | `service`, `duration`, `orig_bytes`, `resp_bytes`, `conn_state`, `query`, `qtype_name`, `method`, `host`, `uri`, `status_code`… | Giữ các trường thích hợp cho tra cứu/đánh giá. Host HTTP được đưa vào `http_host` để tránh nhầm với tên máy Windows |
| Giá trị thiếu hoặc chưa biết | Vắng trường tùy cấu hình và provider | Unset/empty trong TSV, hoặc khóa không có trong JSON | Trường tùy chọn có thể rỗng. Thiếu trường bắt buộc của nguồn có thể dẫn tới 422. Thiếu một phần của năm trường làm mất khả năng nối chính xác |

**Ví dụ đọc một nguồn qua ba lớp.** Một kết nối gửi từ Windows có `SourcePort="51432"` và `Protocol="TCP"`. Sau chuẩn hóa, cổng là số nguyên `51432` và giao thức là `tcp`. Ở một dòng Zeek conn JSON, `id.orig_p` phải là số nguyên hợp lệ. Với Zeek TSV, header kiểu `port` khiến parser chuyển cột sang số. Cả hai cuối cùng có thể so sánh bằng nhau. Nếu mở tab bằng chứng thấy hai số giống nhau nhưng không có flow match, kiểm ba trường còn lại, chiều, UTC và coverage. Ví dụ này cũng giải thích vì sao hai file có cùng chữ “Sysmon” hoặc “Zeek” vẫn cần parser khác nhau.

**Dấu hiệu phân biệt lỗi dữ liệu với khoảng trống thu thập.** Preview thất bại do cổng ngoài khoảng 0–65535 là lỗi kiểu/giá trị đầu vào. Preview thành công nhưng không có Sysmon 3 có thể do cấu hình thu hoặc do thật sự không có event loại này trong khoảng đã xuất. Khi đã có Sysmon 3 và Zeek conn mà chưa có match, kiểm năm trường và UTC trước khi thay parser.

[Chuẩn hóa trường Sysmon](../product/app/ingestion/normalize.py) · [Đọc và kiểm kiểu trường Zeek](../product/app/ingestion/zeek_parser.py)


<a id="du-lieu"></a>

## 4. Cơ sở dữ liệu, job và phạm vi bằng chứng

### 4.1. Tại sao cần cả bảng quan hệ lẫn cột JSON?

| Bảng | Nội dung và khóa | Chức năng dựa vào bảng này |
|---|---|---|
| `datasets` | UUID, tên tệp, loại nguồn, số bản ghi, thời điểm nhập, SHA-256, metadata JSON | Danh mục tệp, nhận diện dùng lại, mặc định khoảng thời gian, danh sách host/IP |
| `events` | UUID evidence, khóa ngoại dataset, vị trí bản ghi, UTC, host, event_id, mô tả, raw, normalized, log_source, cột IP/GUID | Lọc theo dataset/giờ/host/IP bằng SQL, đối chứng raw, phục dựng flow. Cặp dataset và record_index là duy nhất |
| `investigations` | UUID job, request, snapshot một số cấu hình, status, progress, worker_id, lease_until, các mốc giờ, result/error | Hàng đợi, mở lại lịch sử và tái hiện điều kiện chạy. Một cuộc điều tra có thể đọc nhiều dataset thông qua danh sách ID trong request |
| `findings` | UUID finding, ID điều tra, payload JSON | Lưu bản phát hiện để review. Kết quả tổng hợp trong job cũng chứa finding nên thao tác chỉnh sửa cập nhật cả hai |
| `alerts` | UUID alert, khóa ngoại duy nhất theo investigation, mức ưu tiên, confidence, trạng thái, giờ phát hiện/tạo/tiếp nhận, lịch sử | Tối đa một alert mỗi job. Chi tiết từng dấu vết xem ở findings |
| `audit_entries` | ID, investigation_id, loại hành động, chi tiết và thời điểm | Lưu lịch sử review finding. Thay đổi vòng đời cảnh báo nằm trong `alerts.history` |
| `schema_migrations` | Phiên bản migration và giờ áp dụng | Đánh dấu chuyển đổi một lần, phục vụ mở DB đã tồn tại |

Trường thường dùng để lọc được tách thành cột có kiểu và chỉ mục. Dữ liệu từng nguồn khác nhau nên một phần nằm trong JSON. Ví dụ hai log cùng có IP đích nhưng Zeek TLS có `server_name` còn Sysmon có `ProcessGuid`. Nhờ có cả raw và normalized, có thể truy vấn thống nhất và vẫn kiểm tra được cách diễn giải. `event_source` dùng `coalesce` giữa nguồn ở hàng event và nguồn dataset để đọc được dữ liệu cũ chưa có nguồn riêng từng hàng.

**Khởi động và nâng schema.** FastAPI lifespan gọi khởi tạo DB và worker. `migrate` tạo bảng chưa có, kiểm tra cột trước khi thêm, tạo index và thực hiện backfill Sysmon cũ theo lô 500. Nếu bản ghi cũ chứa trường tùy chọn sai kiểu, backfill có thể để normalized rỗng và giữ raw. PostgreSQL dùng khóa theo giao dịch để tránh hai tiến trình cùng migrate. `create_all` tự nó không bổ sung cột vào bảng đã tồn tại, vì vậy khi thêm trường cần xem cả model lẫn migration.

### 4.2. Từ yêu cầu của UI tới kết quả bền vững

- `create_job` kiểm tra mode hiệu lực, dataset có tồn tại và giới hạn số job đang chờ/chạy. Request lưu cả bộ lọc. Snapshot ghi mode, chiến lược, model, hạn mức bản ghi/công cụ, thời gian và tham số beacon. Đây là thông tin giải thích kết quả lịch sử. Mã luật, toàn bộ phiên bản thư viện và mọi biến môi trường không được đóng gói vào từng job. Thí nghiệm cần lưu thêm phiên bản mã.
- Gọi endpoint nền tạo trạng thái `queued`. Vòng worker quét khoảng 0,5 giây mỗi nhịp, chọn job cũ trước theo số chỗ trống. `claim_job` chỉ chuyển sang `running` nếu trạng thái trước đó còn là queued. Một cập nhật thành công nghĩa là worker đã nhận quyền xử lý.
- `worker_id` xác định chủ sở hữu. `lease_until` là thời điểm hết hạn quyền đó. Worker gia hạn các job đang xử lý. Nếu mất worker và lease hết hạn thì job được đánh dấu failed/interrupted để người dùng chạy lại. Hệ thống có thể phân biệt lỗi này với việc model chưa trả lời.
- `run_claimed_job` dựng lại request, tạo SharedTools và gọi graph. Trước/sau những đoạn tốn thời gian có checkpoint kiểm chủ sở hữu, hủy và deadline. Khi người dùng hủy, một HTTP request provider đang chờ có thể mất đến khi timeout/trả lời mới tới checkpoint tiếp theo.
- Khi ghi kết quả, backend kiểm tra lại status và owner trong giao dịch. Job, các finding và alert đủ điều kiện được cập nhật nhất quán. Ngoại lệ nghiệp vụ đi tới `failed`, `timed_out` hoặc `cancelled` tùy trường hợp. Một specialist lỗi provider vẫn có thể trả trạng thái chưa hoàn tất để cả job tiếp tục bằng luật và playbook.
- Endpoint đồng bộ `/investigate` nhận job rồi chạy ngay với owner của yêu cầu. Nó thuận tiện cho script và TestClient. UI dùng endpoint nền để người dùng theo dõi tiến độ mà không phải giữ một request HTTP dài.

### 4.3. Scope, phép lọc và lấy mẫu

`InvestigationRequest` hợp nhất `dataset_id` cũ và `dataset_ids`, bỏ trùng, xác thực UUID và giới hạn 1–20 dataset. Hai biên thời gian phải có timezone. Start ≤ end, hai đầu được tính vào truy vấn. Host và IP là tiêu chí thu hẹp. Danh sách mapping nhận host, IP, start, end, cho phép IP đổi chủ theo thời gian. `benign_destinations` là ngữ cảnh người vận hành cung cấp. `asset_criticality` là mức quan trọng của tài sản.

| Lựa chọn | Tác động của `SharedTools.conditions` |
|---|---|
| Chỉ dataset + UTC | Đọc các nguồn trong những tệp đã chọn, trong hai biên giờ |
| Có host | Lấy sự kiện endpoint đúng tên máy. Để đưa mạng của máy này vào, cần ánh xạ host–IP còn hiệu lực tại thời điểm event |
| Chỉ có IP | Lọc bản ghi có IP nguồn hoặc IP đích bằng IP đó. Nhiều event registry không có IP sẽ bị loại |
| Có cả host và IP | Giữ endpoint đúng host, dùng giao điều kiện cho phần mạng theo IP và mapping. Điều này duy trì ngữ cảnh tiến trình vốn thường thiếu IP |
| Có mapping host–IP | Là một khẳng định do người dùng đưa vào. Thời hạn mapping chỉ định khi nào được dùng. Cảm biến Zeek và máy có IP nguồn có thể là hai thiết bị khác nhau |

`events()` đếm theo nguồn trước. Để nguồn nhiều dữ liệu không lấn hết nguồn ít dữ liệu, nó xử lý các nguồn từ ít tới nhiều, chia ngân sách còn lại cho số nguồn còn lại. Mỗi nguồn lấy tối đa phần chia hoặc hết số thực có. Phần dư quay lại ngân sách. Trong mỗi nguồn lấy các hàng sớm nhất theo timestamp và ID, rồi sắp lại tập kết quả. Cách này giữ đại diện của nhiều nguồn nhưng **thiên về đầu khoảng thu**. Ví dụ một lượt Day 1 có 1.185 bản ghi và hạn mức 1.000 đã lấy 32 DNS + 62 HTTP + 134 conn + 772 bổ trợ. Hành vi chỉ xuất hiện ở phần cuối có thể bị bỏ sót. Khi điều tra kho lớn, chia khoảng UTC hoặc chọn tệp nguồn liên quan và so lại coverage.

Khi viết báo cáo, hãy ghi riêng ba con số sau.

1. `total_records` của dataset cho biết đã lưu bao nhiêu sự kiện từ tệp.
2. `matching_records` là số hàng của tất cả nguồn sau khi áp scope. `returned_records` là số hàng được cấp cho công cụ điều tra sau giới hạn. `truncated` cho biết hai số có chênh lệch.
3. Số bản ghi chi tiết gửi mô hình còn nhỏ hơn do agent chọn các ví dụ và giới hạn kích thước prompt. Không diễn đạt rằng “LLM đã đọc 18.997 bản ghi” chỉ vì coverage khớp 18.997.

Khi scope có cả Sysmon và Zeek conn, backend còn đo min/max của **Sysmon ID 3** và **Zeek conn** trên phạm vi trước lấy mẫu. Nếu hai khoảng tách nhau quá 2 giây thì không tồn tại cặp phù hợp cửa sổ 2 giây trong phạm vi đó. Nếu hai khoảng giao nhau, vẫn phải so từng cặp. Tập mẫu có thể bỏ lỡ cặp thật.

[Schema lưu trữ](../product/app/db/models.py) · [Migration](../product/app/db/migrations.py) · [Vòng đời job](../product/app/services/investigations.py) · [Lọc và cấp ngân sách mẫu](../product/app/tools/shared.py)

<a id="tac-tu"></a>

## 5. Tác tử, đồ thị và cơ chế dùng mô hình

### 5.1. Ai ra quyết định gì?

| Bước | Đầu vào | Phép xử lý và đầu ra |
|---|---|---|
| Supervisor | Request và nguồn có mặt trong mẫu | Gọi query_events, lập `plan`, đặt một lượt gọi dành cho response khi online. Có Sysmon thì thêm persistence, có Zeek thì thêm c2, đủ cả hai mới thêm correlation. Cuối kế hoạch luôn có verification, response, report |
| Persistence | Event Sysmon và cây tiến trình | Chạy `persistence_findings`. Lấy các tiến trình ID 1, nối parent theo host và GUID. Khi chiến lược yêu cầu, gọi mô hình diễn giải kết quả. Cây thiếu cha nếu sự kiện cha nằm ngoài file, thời gian hoặc mẫu |
| C2 | Event đã chọn, thống kê nhóm kết nối, findings trước đó | Tính `beacon_statistics` rồi gọi `c2_findings`. Phát hiện theo chu kỳ và nhãn DNS đi vào `findings`. Mô hình có thể diễn giải các quan sát khác ở `assessments` |
| Correlation | Finding persistence, Sysmon mạng, flow Zeek, ánh xạ host | Dùng khóa ở mục 7 để sinh `relationships`. Chỉ cần thêm nhận định chuyên gia correlation trong multi-agent khi có quan hệ |
| Verification | Tập evidence và các findings/relationships | Kiểm mọi danh sách tham chiếu có phần tử và mọi ID nằm trong tập evidence. Tính `risk` bằng rubric. Nếu có finding thì ghi mốc detected_at |
| Response | Findings đã có severity, quan hệ, risk và bằng chứng | Gắn khuyến nghị theo luật, hợp nhất playbook. Ở mode online, một advisor tạo kế hoạch chung tiếng Việt. Khi có log mà chưa có finding, dùng quan sát đại diện để đề xuất xác minh |
| Report | Findings, ATT&CK corpus và kết quả các bước | Bổ sung bản ghi kỹ thuật phù hợp. Service lưu job xây dựng timeline, coverage, thời gian, warnings, các cặp flow, rồi lưu snapshot. Xuất Markdown là bước riêng khi được yêu cầu |

`route` là nhãn tổng quát. Hiện supervisor có thể ghi `persistence+c2+correlation` khi chỉ có Zeek. Danh sách `plan` và `tool_trace` mới cho biết bước nào có chạy. Chỉ Windows Event Log ngoài Sysmon hoặc web access có thể cho `evidence_only`. Tập rỗng có thể cho `insufficient_evidence`. Dấu vết TLS được tra ở nhóm bổ trợ. Riêng việc có mặt TLS đã được xem là có nguồn Zeek để lập kế hoạch, nhưng điều kiện của từng luật vẫn xét đúng loại event.

### 5.2. Mode và strategy là hai trục khác nhau

| Thiết lập | Hành vi thực trong code |
|---|---|
| `mode=offline` | Dùng công cụ, luật, tương quan, rubric và playbook cục bộ. Có thể có findings, liên kết và alert mà không dùng token |
| `mode=gemini/deepseek` | Backend dùng API tương thích OpenAI ở base URL và model cấu hình. Client thư viện mang tên OpenAI. Nhà cung cấp thực tế do URL và mode chọn |
| `strategy=heuristic` | `create_job` cưỡng chế mode hiệu lực về offline. Đây là đường cơ sở quy tắc |
| `strategy=single_agent` | Các phép tính Python vẫn chạy theo nguồn. Một specialist tổng hợp thực hiện diễn giải khi đến bước thích hợp. Advisor cuối vẫn có vai trò riêng nếu đang online. “Single” không có nghĩa đúng một lần HTTP |
| `strategy=multi_agent` | Có diễn giải theo chuyên môn persistence, c2, có thể thêm correlation, rồi advisor. Số agent/lượt gọi thực phụ thuộc dữ liệu, tool call và ngân sách |

### 5.3. Các công cụ mà backend cấp cho agent

- **query_events** trả evidence trong scope và có thể lọc theo nguồn đã cho phép. Công cụ giữ cache của cuộc điều tra để các agent có thể làm việc trên cùng tập mẫu. Mô hình không được cung cấp một hàm SQL tự do để chọn dataset khác.
- **process_tree** lấy các event tạo tiến trình, dùng `ProcessGuid` và `ParentProcessGuid` trong cùng host để nối đến evidence cha. PID có thể được dùng lại qua thời gian nên việc có PID giống nhau tự nó chưa đủ.
- **beacon_statistics** chỉ nhóm `zeek_conn` đã vào scope/mẫu. Trả count, mean/median interval, độ dao động, span, cờ periodic, benign context và các mã evidence. Cùng thống kê có thể vừa phục vụ luật vừa làm ngữ cảnh cho C2 specialist.
- **attack_lookup** tách token từ truy vấn, đếm giao token với ID, tên và từ khóa của corpus, sắp giảm điểm, hòa thì theo mã, lấy tối đa 5. Corpus `curated-2026-11-12` có 5 kỹ thuật. Kết quả ghi nguồn MITRE, phiên bản, ngày review và trạng thái mapping candidate. Việc thêm kiến thức ở đây không tự sinh detector tương ứng.

**knowledge_search** là tool đọc bổ sung của specialist khi bật RAG. Backend kiểm đối số, budget và snapshot của job. Prefetch có trigger riêng và diễn ra trước lần gọi provider đầu tiên dù model không yêu cầu tool.

### 5.4. Một lượt gọi DeepSeek/Gemini diễn ra như thế nào?

1. `interpret` kiểm mode, khóa và ngân sách. `prioritized_events` ưu tiên bằng chứng gắn với findings và một số liên kết trước khi cắt tập trình bày. `_compact` loại raw/event_data khỏi biểu diễn gửi chuyên gia, giới hạn số phần tử và độ dài chuỗi. Các trường được chọn như tên máy, IP, dòng lệnh, mô tả vẫn có thể đi đến provider.
2. Specialist gửi vai trò, scope, context, một tập evidence và coverage. Prompt yêu cầu coi chuỗi log là dữ liệu không đáng tin, diễn giải bằng tiếng Việt, nêu khả năng lành tính, giới hạn và trích ID. Một số thống kê chỉ gửi các ID đại diện để giảm tải.
3. Theo vòng lặp có giới hạn, provider có thể gọi một công cụ chỉ đọc đã khai báo. Backend lọc arguments theo allowlist, áp scope server, ghi trace, rút gọn kết quả rồi gửi lại. Lượt chốt yêu cầu phản hồi có cấu trúc. Gemini có nhánh schema, DeepSeek dùng JSON object. Pydantic kiểm nội dung nhận về.
4. Các ID trích dẫn phải thuộc dữ liệu được cung cấp và phạm vi sự kiện. Bản hiện tại cũng xét ID hiển thị trong thống kê, tránh loại nhầm tham chiếu hợp lệ không xuất hiện trong vài dòng evidence chi tiết. Với lỗi cấu trúc/tham chiếu thích hợp, còn vòng và budget thì yêu cầu sửa. Hết ngân sách hoặc sửa không thành công sẽ trả trạng thái lỗi rõ cho bước đó.
5. `completion` ghi số cuộc gọi, token prompt/completion. Hàm này kiểm giới hạn trước khi gọi, timeout động và dự trữ thời gian cho advisor. Retry có giới hạn cho lỗi kết nối, 408, 429, 5xx. Lỗi xác thực hoặc model/endpoint không hợp lệ cần sửa cấu hình. Output bị cắt, rỗng, bị provider chặn, sai schema và ID sai là các nhóm chẩn đoán khác nhau.
6. Advisor có schema riêng. Mỗi bước có `title`, `action`, `condition`, `verification`, `evidence_ids`. Các ID của bước phải nằm trong bằng chứng hiển thị cho advisor. Có dữ liệu nhưng không khớp luật, prompt yêu cầu các bước đọc/đối chiếu/bảo toàn/theo dõi. Hỏng provider, thiếu khóa, hết ngân sách hoặc thiếu context thì giữ kế hoạch cục bộ cùng trạng thái. `source=ai` hoặc `source=local_playbook` cho người đọc biết xuất xứ.

**Kiểm chứng đến đâu?** Khi một ID hợp lệ, có thể mở lại bản ghi đã được viện dẫn. Backend không tự xác minh rằng mọi câu do mô hình viết đều suy ra được từ nội dung đó. Nếu AI nhận định đáng nghi nhưng bộ luật có 0 finding, hãy đọc nguyên bằng chứng, ghi nhận nhận định như giả thuyết và đối chiếu tiêu chí tạo cảnh báo. Mức ưu tiên và alert đi theo rubric của backend.

[Điều phối](../product/app/services/workflow.py) · [Specialist](../product/app/agents/specialists.py) · [Ngân sách/provider](../product/app/agents/provider_runtime.py) · [Advisor](../product/app/agents/response_agent.py)

<a id="rag-mitre"></a>

### 5.5. RAG và MITRE ATT&CK trong đồ án

Khi đọc một kết quả, hãy bắt đầu bằng câu hỏi nào cần log và câu hỏi nào cần tài liệu. “Tiến trình nào vừa ghi giá trị registry?” cần event trong dataset và cửa sổ UTC đã chọn. “Sysmon Event ID 13 mô tả thao tác gì?” có thể đối chiếu tài liệu Microsoft. RAG đưa đoạn tài liệu phù hợp vào lượt sinh nhận định hoặc đề xuất. Detector, verifier, rubric và alert vẫn đọc dữ liệu điều tra qua luồng ở mục 4–7.

#### Kho tri thức lưu những gì?

Bản verification ngày 01/12/2026 có 209 tài liệu thuộc năm nguồn. Có 154 object kỹ thuật/mitigation của Enterprise ATT&CK, 34 định nghĩa artifact Windows, 6 mô tả event Sysmon, 8 tài liệu stream/bảng trường Zeek và 7 playbook nội bộ. Trong 362 quan hệ có quan hệ STIX và candidate mapping nội bộ. Tactic là metadata của object, không được tính như một detector. WMI, Amcache và Prefetch có thể hiện ở màn hình tài liệu dù hệ thống chỉ chạy bảy luật ở mục 6.

| Nguồn | Cách lấy và giới hạn diễn giải |
|---|---|
| Enterprise ATT&CK | Parse STIX theo commit thật, chọn Windows Persistence/C2, năm sub-technique đang dùng, parent và mitigation liên quan. Quan hệ có hướng giữ source và target nguyên bản. Technique ID trên finding do luật cũ cấp. |
| ForensicArtifacts | Đọc YAML nhiều document, giữ OS, source type, vị trí registry/file và phụ thuộc có trong nguồn. Một đường dẫn trong danh mục chỉ cho analyst biết nơi có thể đối chiếu. |
| Sysmon | Lấy các heading Event ID 1, 3, 11, 12, 13, 14. Filter event ID đi cùng provider Sysmon. Đọc điều kiện thu và ý nghĩa trường trong excerpt và nguồn gốc. |
| Zeek | conn.log, dns.log, http.log, ssl.log và bốn định nghĩa Info. Kiểm stream, tên field, type, edition, URL và anchor. UID liên hệ các record mạng; quy kết tiến trình còn cần dữ kiện endpoint. |
| Playbook cục bộ | Xuất từ cùng module đang dựng biện pháp theo rule, có hash file và code commit. Giữ điều kiện xác minh/phê duyệt đối với bước thay đổi hệ thống. |

CLI quản trị thu raw vào file theo SHA-256 và ghi lock. Kết hợp source/native ID xác định tài liệu; hash record xác định version. Chunk UUID gắn với nội dung và version. Khi nạp hybrid, tokenizer thuộc đúng encoder tạo 265 chunk cho snapshot E5 đã đo. Snapshot SQL giữ membership của các chunk và quan hệ. Active pointer đổi trong transaction sau khi các vector đã đủ, đúng dimension và truy được. SQLite và PostgreSQL cùng dùng các bảng knowledge riêng. Cập nhật corpus, rollback hoặc mở job cũ đều có thể lần theo phiên bản. [Cấu trúc dữ liệu](RAG_ARCHITECTURE.md) · [Registry và attribution](../product/knowledge/README.md)

#### Bộ truy xuất trả kết quả theo cách nào?

Tra cứu ATT&CK cũ dùng năm bản ghi *curated-2026-11-12*, đếm token khớp và trả tối đa năm mục. Màn hình **Theo dõi → Tra cứu ATT&CK** và tool **attack_lookup** giữ đường này.

Màn hình **Kho tri thức/RAG** dùng dịch vụ mới. Exact khớp ID như T1547.001, rule ID, tên artifact hoặc cặp provider/event. BM25 xếp hạng từ khóa trong các chunk thỏa filter. Dense mã hóa query tại máy bằng cùng model/revision/pooling với snapshot rồi tìm cosine trong Qdrant. Hybrid hợp nhất hai danh sách bằng RRF, cộng 1/(60 + vị trí) cho mỗi danh sách có chứa chunk; hạng đầu tiên là 1. Exact có ưu tiên riêng. Kết quả lấy tối đa hai chunk mỗi document và dẫn revision, locator, excerpt. Điểm retrieval chỉ phục vụ xếp thứ tự tài liệu. Rubric triage ở mục 7 tiếp tục quyết định mức ưu tiên điều tra.

Với câu “khóa tự chạy Windows”, glossary bổ sung từ khóa registry/run keys. Ở smoke E5 đã chạy, kết quả đầu là **mitre_enterprise:T1547.001**. Câu “WMI” trả **windows_artifacts:WMIServices**. Với “Sysmon Event ID 13”, kết quả đầu là **sysmon_docs:event-13**. Từng kết quả có thể mở lại bằng document_id và snapshot_id. Khi Qdrant mất kết nối, truy vấn có thể trả mode thực BM25 kèm lý do. Lần cold load model được tính riêng trong benchmark.

#### Tri thức tới từng vai trò vào thời điểm nào?

1. Enqueue job chốt snapshot/mode/signature và ngân sách RAG. Worker dùng cấu hình đó xuyên suốt cuộc điều tra.
2. Specialist nhận mẫu evidence đã scoped và findings sau detector. Trước provider call đầu, backend tạo câu hỏi từ rule/candidate, nguồn và field đã quan sát rồi nạp **KNOWLEDGE_CONTEXT**. C2/persistence/single-agent và correlation dùng context của vai trò tương ứng. Lưu lượng lặp hay một tham chiếu ATT&CK vẫn cần đối chứng lành tính.
3. Verification kiểm evidence và tính risk. Advisor sau đó nhận findings, risk, evidence, playbook và nguồn xác minh/mitigation. Có event mà không có finding vẫn có thể đề xuất bước xác minh. Scope rỗng trả trạng thái thiếu bằng chứng.
4. Output dùng **evidence_ids** cho quan sát, **knowledge_ref_ids** cho tri thức. Ledger chỉ chấp nhận ref đã có trong messages gửi cho đúng role. Ref tìm được nhưng bị cắt khỏi context không được dùng. Nguồn trả từ tool bổ sung đi qua cùng kiểm tra. Lỗi tham chiếu có thể kích hoạt repair của specialist trong ngân sách có sẵn. Advisor dùng lại playbook khi kế hoạch AI không hợp lệ.
5. Report giữ **findings[].attack** theo shape cũ, thêm **knowledge_mapping** theo candidate chính xác khi có snapshot. JSON knowledge lưu trạng thái retrieval, các nguồn đã gửi, cờ cited và trace. Ở mode offline, các phép tra cục bộ là enrichment. Một job RAG online cần trace có injected_refs ở lượt provider; đánh giá nội dung còn cần đọc trích đoạn và phát biểu.

Trong JSON, hãy chọn một step, mở evidence_ids của step về raw record, rồi lần knowledge_ref_ids về knowledge.references. Đọc source_revision, locator và số ký tự ghi ở trace của role để biết đúng đoạn model đã thấy. Hai kiểm tra có thể cho kết quả khác nhau. Một đoạn văn giải nghĩa đúng Event ID vẫn không xác nhận hành vi độc hại của một máy cụ thể. [Tích hợp theo job](../product/app/rag/context.py) · [Thực nghiệm](RAG_EVALUATION.md)

<a id="luat"></a>

## 6. Danh mục luật và cơ sở của từng kết luận

### 6.1. Persistence

Detector duyệt từng event có nguồn `sysmon`, chuyển đường dẫn/tên image/dòng lệnh sang chữ thường trước khi so sánh. Các nhánh dưới đây loại trừ nhau bằng `if/elif`. Vì vậy một event registry trúng Run Key không bị đếm thêm một `registry_change` trên cùng lượt duyệt. ID 12/13/14 được xem là nhóm registry. Khi trường loại thao tác mà detector đọc được là `DeleteKey` hoặc `DeleteValue`, nó loại khỏi nhánh “ghi cấu hình”. Sự kiện xóa vẫn có thể hiện ở nhánh registry tổng quát.

| Rule ID | Điều kiện thực thi | Căn cứ quan sát và điều còn phải kiểm |
|---|---|---|
| `run_key` | Registry write và đường dẫn có thành phần `CurrentVersion\Run`, `RunOnce` hoặc `RunOnceEx`, kết thúc thành phần đúng ranh giới | Các vị trí này có liên quan đến thực thi khi đăng nhập. Log ghi thao tác cấu hình. Muốn xác nhận lần thực thi phải tìm thêm event tạo tiến trình, tệp đích và bối cảnh cài đặt. Candidate T1547.001 |
| `startup` | Sysmon ID 11 và đích có `\Start Menu\Programs\Startup\` | Có tệp được tạo trong thư mục khởi động. Có thể là shortcut hợp lệ. Cần xem đường dẫn, chương trình đích, chữ ký và tài khoản. Xóa tệp Startup không thỏa ID 11. Candidate T1547.001 |
| `scheduled_task` | Registry write có `\TaskCache\` hoặc ID 1 mà basename là `schtasks.exe` và dòng lệnh có token `/create` | Cấu hình tác vụ có thể làm chương trình chạy theo lịch. Việc chỉ đọc danh sách task khác với tạo task. Đối chiếu tên, lịch, tài khoản và chương trình đích. Candidate T1053.005 |
| `service` | Registry write có `\System\CurrentControlSet\Services\` và kết thúc `\ImagePath`, hoặc ID 1 chạy `sc.exe` với động từ create/config | Service có thể tự khởi động. Hàm `service_change` tách token, bỏ tên chương trình và tên máy từ xa khi có, rồi xét động từ. Tránh nhận nhầm tình huống truy vấn một service có tên “config”. Candidate T1543.003 |
| `registry_change` | ID 12/13/14 còn lại | Giữ quan sát registry ở mức thông tin để người đọc truy vết. Không tự gán mọi thay đổi registry thành persistence cụ thể |

**Một điểm cần nhớ khi bổ sung format mới.** Nhánh đọc loại thao tác registry hiện tra `raw.event_data.EventType`, `raw.EventType` hoặc `raw.event_type`. Parser Windows JSON mới có thể giữ `EventData` viết hoa trong raw. Với bản ghi xóa thuộc đúng dạng này, trường thao tác có thể không được detector nhìn thấy và rơi vào nhánh registry_write. Khi đánh giá độ bao phủ, cần có fixture xóa cho từng dạng export và đối chiếu kết quả. Chỗ sửa hợp lý là chuẩn hóa EventType và để detector đọc một tên chuẩn. Đây là giới hạn nhận diện từ đọc mã, không phải kết luận rằng bộ ca vừa nhập đã gặp lỗi đó.

### 6.2. C2 định kỳ

Nhóm các kết nối theo **IP nguồn, IP đích, cổng đích và giao thức**. Cổng nguồn được bỏ khỏi khóa nhóm vì máy khách thường mở cổng nguồn mới cho từng lần kết nối. Sắp các timestamp trong một nhóm và tính `Δi = t(i+1) − t(i)`. Với n kết nối có n−1 khoảng. Backend tính trung bình, trung vị, độ lệch chuẩn tổng thể của các khoảng, span từ đầu đến cuối và `CV = pstdev(Δ) / mean(Δ)`. Nếu không có khoảng hợp lệ hoặc mean bằng 0, CV không đủ để xét periodic.

**Điều kiện mặc định** của `periodic_connection` là n ≥ 6 và CV ≤ 0,15. Ví dụ sáu kết nối cùng nhóm tại giây 0, 60, 120, 180, 240, 300 có năm khoảng bằng nhau, mean 60 s, CV 0, đủ ngưỡng. Ba kết nối tại 0, 60, 120 cũng có CV 0 nhưng mẫu quá ngắn theo cấu hình này. Nếu chia sáu kết nối thành hai nhóm đích khác nhau, mỗi nhóm chỉ có ba. Số lượng toàn tệp không quyết định luật.

Một Beacon trùng nhịp có thể là phần mềm cập nhật, telemetry hoặc backup. Finding vì thế có confidence low. Đích nằm trong `benign_destinations` làm classification thành `benign_possible`. Nếu khác thì là hypothesis. Khi trường service của mẫu đại diện chứa một trong các token http/ssl/https, mã gắn ứng viên T1071.001. TLS một mình chưa khẳng định ứng dụng là HTTP hoặc luồng có nội dung điều khiển. Ngưỡng số lượng và CV là lựa chọn nghiên cứu của dự án. Sử dụng trên mạng khác cần hiệu chỉnh bằng dữ liệu có nhãn.

### 6.3. C2 qua dấu hiệu DNS

`long_dns_label` chỉ duyệt `zeek_dns` và query kiểu chuỗi. Tách theo dấu chấm. Nếu **bất kỳ một nhãn dài ít nhất 40 ký tự**, ghi một finding cho event, confidence low, candidate T1071.004. Một tên đầy đủ dài 65 ký tự nhưng có ba nhãn đều dưới 40 sẽ không kích hoạt. Luật hiện không tính Shannon entropy, không giải mã payload, không kiểm danh tiếng miền. Record DNS bình thường tới một miền xuất hiện trong kịch bản vẫn có thể có giá trị đối chứng dù luật không khớp.

### 6.4. Tại sao cùng tên kịch bản mà kết quả khác?

Tên file “persistence”, “APT29”, “tunnel” hoặc UID có từ “beacon” không là điều kiện nào trong hai detector. Detector dựa vào nguồn được chuẩn hóa, loại event, khóa, thời gian và giá trị trường. Một mẫu chỉ chứa đăng nhập Windows có thể chứng minh có lần đăng nhập. Để kiểm giả thuyết đường hầm cần dữ liệu mạng bổ sung. Tương tự, nhiều HTTP POST lặp lại có thể đáng xem xét ở bước analyst. Hiện không có luật chuyên biệt đếm POST theo URI. Khi viết kết luận nên dùng mẫu câu “trong N bản ghi thuộc khoảng UTC này, luật X khớp với dữ kiện Y, còn thiếu Z để xác nhận mục đích”.

[Mã điều kiện của cả bảy luật](../product/app/tools/detection.py) · [Cách tính thống kê](../product/app/tools/shared.py) · [Căn cứ ATT&CK cho Run Key](https://attack.mitre.org/techniques/T1547/001/) · [Căn cứ ATT&CK cho DNS](https://attack.mitre.org/techniques/T1071/004/)

<a id="tuong-quan"></a>

## 7. Nối bằng chứng, tính mức ưu tiên, tạo cảnh báo và đề xuất

### 7.1. Hai phép nối trả lời hai câu hỏi khác nhau

| Câu hỏi | Cách mã tìm câu trả lời | Cách đọc kết quả |
|---|---|---|
| “Máy và cảm biến có nhìn thấy cùng một kết nối không?” | `match_observations` lập chỉ mục các bản ghi `zeek_conn` theo bộ năm trường có hướng. Với mỗi Sysmon 3, tìm các ứng viên cùng khóa, có chênh lệch thời gian tuyệt đối ≤ 2 giây. Chọn ứng viên gần nhất, nếu bằng nhau lấy theo thứ tự cặp (độ lệch, ID) | `flow_matches` trả ID endpoint, ID flow, `skew_ms` và `candidates`. Có thể có kết quả dù không có finding persistence. Nếu có nhiều ứng viên, người đọc biết phép chọn có tính nhập nhằng |
| “Tiến trình gắn với phát hiện persistence có kết nối quan sát được từ mạng không?” | `correlate` lấy evidence đầu tiên của từng finding persistence cụ thể, bỏ qua `registry_change`. Tìm Sysmon 3 cùng host và cùng ProcessGuid có giá trị. Ghép với Zeek conn theo năm trường và cửa sổ 2 giây | `supported_correlation` có ba ID và confidence high cho **mối liên hệ**. Phép nối duyệt các flow trong mẫu, kể cả flow chưa khớp luật C2. Nó không yêu cầu chương trình đích của mục tự chạy đã thực thi hoặc kết nối xảy ra sau khi sửa cấu hình |
| “Nếu thiếu sự kiện kết nối của tiến trình thì còn lập được giả thuyết nào?” | Nếu không có liên hệ mạnh cho cặp đang xét, kiểm tra host–IP do analyst khai báo, IP nguồn của flow, thời gian flow nằm trong hiệu lực mapping và khoảng cách tuyệt đối với anchor ≤ 300 giây | `hypothesis` có hai ID, confidence low. Lập luận chỉ dừng ở “cùng máy theo mapping và gần thời gian”. Một ứng dụng khác trên cùng máy cũng có thể tạo flow |

Bộ năm trường gồm `source_ip`, `source_port`, `dest_ip`, `dest_port` và `protocol`. Tất cả phải có giá trị, cùng chiều và bằng nhau sau chuẩn hóa. Cùng IP đích hoặc cùng cổng 443 có rất nhiều ứng viên nên chỉ hai thông tin đó chưa định danh được luồng. NAT có thể đổi IP hoặc cổng, đồng hồ sai có thể làm lệch UTC và mạng đặt cảm biến khác hướng có thể đảo hai đầu. `correlate` giới hạn 500 liên hệ mỗi cuộc điều tra. Khi chạm trần hoặc mẫu bị cắt, cần ghi rõ điều kiện đó trong kết luận.

**Ví dụ đối chiếu thủ công.** Gọi A là event ghi Run Key trên máy W bằng tiến trình GUID G. B là Sysmon 3 trên W của G ở `10:00:03.250Z`, từ `10.0.0.8:51000` đến `192.0.2.20:443` qua TCP. C là Zeek conn cùng chiều, cùng năm trường ở `10:00:04.000Z`. Độ lệch 750 ms thỏa điều kiện. Có thể trả association A–B–C. Nếu đổi cổng nguồn của C thành 51001, phép nối chính xác thất bại dù các thông tin khác giống nhau. Nếu đổi GUID của B nhưng giữ nguyên mạng, B và C vẫn có thể khớp trong `flow_matches`, còn liên hệ mạnh với A mất. Hai ví dụ giải thích vì sao hai bảng có thể có số dòng khác nhau. Đây là ví dụ minh họa, địa chỉ và thời gian không phải số đo thực nghiệm.

### 7.2. Confidence, severity và trạng thái xử lý

**Confidence** mô tả mức tin cậy vào một nhận định cụ thể. **Severity** là độ ưu tiên triage theo rubric của dự án. **Status** cho biết người phụ trách đã xử lý tới đâu. Ví dụ một kết nối định kỳ có số đo rất đều nhưng mục đích chưa biết. Việc nâng ưu tiên điều tra máy quan trọng không làm dữ liệu tự trả lời được câu hỏi “ai điều khiển kết nối?”.

| Điều kiện trong `risk.assess` | Mức và lý do |
|---|---|
| Chưa có finding | `unknown`. Không có finding để lấy mức lớn nhất |
| Thay đổi registry chung | `informational`. Ghi lại thay đổi, thiếu vị trí persistence cụ thể |
| Bất thường nhãn DNS, hoặc phân loại `benign_possible` | `low`. Hình dạng DNS hoặc ngữ cảnh hợp lệ còn có nhiều lời giải thích |
| Các indicator còn lại | Ban đầu `medium` để analyst xác minh |
| Có `supported_correlation` liên quan finding **và** chạm bằng chứng C2 đã mang classification `hypothesis` | Có thể tăng lên `high`. Loại trừ registry chung và `benign_possible`. Một flow match bình thường tự nó chưa đáp ứng điều kiện này |
| Analyst khai tài sản `high` và finding còn ở medium thuộc Run Key, Startup, Scheduled Task hoặc Service | Lên `high` do độ quan trọng tài sản |
| Xác nhận tác động ở mức critical | Rubric tự động hiện không sinh `critical`. Analyst có thể review và ghi lý do |

Mức toàn cuộc là mức lớn nhất trong các finding theo `triage-1.0`. Ví dụ dòng “1 findings from 10 scoped records. Overall triage: medium.” nghĩa là một finding trong mười bản ghi được trả cho lượt này và finding cao nhất là medium. Xem `coverage.matching_records` để biết liệu mười bản ghi đã là toàn bộ phạm vi. Câu “Some provider assessments were unavailable or incomplete” mô tả một hay nhiều bước AI. Mở `assessments`, đọc `agent`, `status` và `error_code` để xác định bước nào. Có thể đồng thời có finding hợp lệ và phản hồi AI chưa hoàn tất.

### 7.3. Khi nào có alert? Ai có thể sửa kết quả?

Sau khi verifier xác thực bằng chứng và tính risk, nó ghi `detected_at` nếu có finding. Lúc lưu job, dịch vụ lọc từng finding phải đạt **đồng thời** `ALERT_MIN_SEVERITY` và `ALERT_MIN_CONFIDENCE`. Mặc định là medium và low. Chỉ khi còn ít nhất một finding đủ điều kiện, backend tạo một alert `new` cho cuộc điều tra. Nó lấy severity cao nhất trong nhóm hợp lệ, rồi confidence cao nhất trong các finding cùng severity đó. Tách bước này khỏi phép lấy risk toàn cuộc vì có thể có finding severity cao nhưng confidence dưới ngưỡng vận hành.

- **Thời gian.** `detected_at` là giờ server chấm dấu vết. `alert_created_at` là giờ backend tạo alert. `detection_to_alert_ms` là khoảng giữa hai mốc. Nó có thể bao gồm thời gian sinh đề xuất AI. Khoảng này không đo được thời gian từ sự kiện trên máy thật, lúc upload hay lúc người trực đọc màn hình. `started_at` → `finished_at` cho thời gian job chạy. Hai số cần đặt tên khác nhau khi vẽ biểu đồ.
- **Trạng thái xử lý** gồm Chưa Xử Lý (`new`) và Đã Xử Lý (`closed`). Khi đánh dấu đã xử lý, người dùng có thể chọn nhiều biện pháp từ đề xuất của hồ sơ và ghi chú biện pháp khác. Lịch sử lưu thời điểm, người cập nhật, trạng thái trước và sau, biện pháp đã chọn và ghi chú. Cảnh báo cũ đang tiếp nhận hoặc đang xử lý được xếp vào Chưa Xử Lý.
- **Review.** Analyst có thể sửa severity một finding hoặc trạng thái một khuyến nghị (`pending`, `in_progress`, `completed`, `skipped`). Backend khóa job khi cập nhật, lưu payload finding, JSON kết quả và audit. Khi sửa severity, hệ thống tính lại mức toàn cuộc và cập nhật severity của alert đã có. Đọc audit để phân biệt đánh giá người dùng với kết quả tự động ban đầu. Sửa severity không tự tạo alert còn thiếu, gọi lại AI hay viết lại kế hoạch đã sinh.

### 7.4. Kế hoạch xử lý đi từ căn cứ nào?

1. **Playbook cho mỗi finding.** Bước verify phụ thuộc `rule_id`. Ví dụ Run Key đối chiếu cấu hình và chữ ký tệp đích, Service đối chiếu ImagePath/tài khoản, kết nối định kỳ đối chiếu lịch cập nhật và Sysmon 3, nhãn DNS dài đối chiếu dịch vụ và tần suất. Mỗi hành động có thứ tự, điều kiện, ảnh hưởng vận hành, cách kiểm lại và evidence IDs.
2. **Phân theo mức ưu tiên.** Dưới high giữ các pha xác minh, bảo toàn bằng chứng và theo dõi. High/critical có thêm cô lập có điều kiện, khắc phục và phục hồi sau xác minh. Dòng chữ trong báo cáo là đề xuất cho con người. Backend không có chức năng cô lập máy hoặc chạy lệnh khắc phục.
3. **Một kế hoạch cho toàn cuộc.** `consolidated_playbook` gom theo pha, loại trùng nội dung, giữ tối đa 30 ID mỗi bước. Offline trả kế hoạch này. Khi không có finding, playbook có thể trả tóm tắt và danh sách bước rỗng.
4. **Nếu chạy online.** Response Agent nhận tối đa 20 finding, 10 liên hệ, 12 việc xác minh khác nhau và 25 evidence được ưu tiên trước khi thu gọn context. Khi chưa có finding nhưng vẫn có event, nó lấy đại diện từng nguồn để lập kế hoạch xác minh. Prompt yêu cầu một kế hoạch tiếng Việt 3–4 bước, có điều kiện và tiêu chí kiểm lại. Schema chấp nhận 1–8 bước hợp lệ. Mỗi bước phải dẫn ID đã gửi cho model. Khi scope rỗng, trả `insufficient_evidence`. Nếu model/lượt gọi gặp sự cố, kết quả có thể có `source=local_playbook` cùng trạng thái giải thích. Không diễn đạt kết quả fallback thành “DeepSeek đã khuyến nghị”.
5. **Tính toàn vẹn.** Kiểm tra schema và ID bảo đảm bản ghi được dẫn có tồn tại trong phần context. Mức độ đúng của lời giải thích, tính phù hợp với lịch bảo trì và hiệu quả biện pháp cần analyst kiểm tra. Để kết luận khắc phục có hiệu quả, thu log sau xử lý trong cửa sổ so sánh và ghi kết quả thực tế.

[Mã kết nối hai nguồn](../product/app/tools/correlation.py) · [Rubric triage](../product/app/services/risk.py) · [Playbook cơ sở](../product/app/services/recommendations.py) · [Response Agent](../product/app/agents/response_agent.py) · [Ghi alert và kết quả](../product/app/services/investigations.py)

<a id="van-hanh"></a>

## 8. Đọc kết quả, API, cấu hình và cách chạy lại

### 8.1. Các trường trong một kết quả JSON

Từ bản nâng cấp RAG, **knowledge.snapshot_id** và cấu hình lưu tại enqueue cho biết phiên bản của cuộc điều tra. **requested_mode/effective_mode** phân biệt yêu cầu với backend đã dùng. **retrieval_trace** ghi agent, trigger, số candidate, final_refs, injected_refs, thời gian, trạng thái và lý do fallback. **references** lưu excerpt đã cấp và trạng thái trích dẫn. Báo cáo mở lại dùng nội dung đã lưu. Job tạo trước migration có thể thiếu toàn bộ nhóm trường này.

| Nhóm trường | Câu hỏi nên trả lời được khi đọc |
|---|---|
| `investigation_id`, `scope`, `dataset_ids`, `host` | Đây là lượt chạy nào, lọc tệp nào, trong cửa sổ UTC nào và dùng thông tin tài sản nào? Lấy ID tệp tra ngược tên và digest |
| `mode`, `strategy`, `route`, `plan` | Đã yêu cầu provider nào? Chiến lược nào được dùng? Những node nào thật sự nằm trong kế hoạch? |
| `coverage`, `warnings`, `warning` | Có nguồn nào bị thiếu? Tổng trong scope và tổng trả về khác nhau bao nhiêu? Có chênh khoảng thời gian nguồn hay provider chưa hoàn tất không? `warnings` là danh sách, `warning` là chuỗi tổng hợp |
| `evidence`, `timeline`, `process_tree` | Xem chi tiết raw/normalized, chuỗi sự kiện có thứ tự và quan hệ tiến trình theo GUID khi có dữ liệu. Tìm một ID cụ thể trong mảng evidence để xem hàng gốc |
| `findings`, `flow_matches`, `relationships`, `risk` | Luật nào khớp, event nào được dùng, association mạnh đến đâu và vì sao ưu tiên xử lý máy này? |
| `assessments`, `response_plan` | Lời giải thích của từng vai trò và một kế hoạch tổng hợp. Đọc cả nguồn đề xuất, trạng thái, điều kiện thực hiện và tiêu chí xác minh |
| `tool_trace`, `verification`, `timings` | Công cụ nào đã chạy, verifier đã kiểm các tham chiếu nào, bao nhiêu lượt/token được ghi nhận, thời gian server từng giai đoạn là bao nhiêu? `evidence_validity` có thể null khi không có finding |

**Cách đọc trong một phút.** Bắt đầu với scope và coverage, sau đó mở finding có severity cao nhất, chọn một evidence ID và kiểm dữ kiện ở raw. Đọc lý do và giới hạn của relationship. Cuối cùng xem action đầu tiên và điều gì phải quan sát được để đánh dấu hoàn tất. Nếu cần bàn giao cho người khác, lưu JSON cùng Markdown và định danh tệp gốc. Markdown tóm tắt scope, độ bao phủ, đề xuất, finding, ATT&CK candidate, quan hệ, timeline và thời gian. JSON còn có chi tiết từng hàng, assessment và trace.

### 8.2. Các endpoint hiện có

Bảng dùng đường dẫn đầy đủ cho health. Các đường dẫn khác đều bắt đầu bằng `/api/v1`. Có thể xem schema chi tiết của bản đang chạy qua `http://127.0.0.1:8000/docs`, hoặc đổi sang 18000 cho verification.

| Method và path | Dữ liệu vào / chức năng | Kết quả quan trọng |
|---|---|---|
| GET `/health` | Kiểm tra DB bằng `SELECT 1` | `environment`, mode mặc định, DB dialect, worker, phiên bản corpus. Endpoint này chưa kiểm tra key AI |
| POST `/logs/preview` | Multipart có `file`, `source_type` mặc định auto, `field_map` tùy chọn dạng chuỗi JSON | Tên, nguồn, hash, số bản ghi/nguồn, min/max UTC, giờ thiếu timezone, dòng Zeek thiếu giờ và duplicate ID |
| POST `/logs/upload` | Tham số như preview, thêm `reuse_existing`, mặc định false ở API | HTTP 201, dataset ID, `completed` hoặc `reused`. Khi reused có 0 record thêm dù dataset đã chứa dữ liệu |
| GET `/datasets` | `limit`, `offset` hoặc lọc bằng `ids` | Danh sách tệp, số record, metadata, header `X-Total-Count` |
| GET `/events` | Một `dataset_id`, `start_time`, `end_time` bắt buộc. Tùy chọn host, IP, phân trang | Các hàng raw và normalized. Header `X-Total-Count` và `X-Has-More` để duyệt xa hơn trang đầu |
| GET `/evidence/{evidence_id}` | Một UUID bằng chứng đã lưu | Mở lại sự kiện cụ thể và tìm dataset chứa nó |
| POST `/investigate` | JSON của `InvestigationRequest` | Chạy đồng bộ, trả kết quả hoàn chỉnh. 504 khi job hết thời gian, 502 cho các trạng thái chưa hoàn tất khác trong nhánh này |
| POST `/investigations` | Cùng JSON scope | HTTP 202 và ID để hỏi lại. Cách UI bắt đầu một lượt chạy |
| GET `/investigations` | Lịch sử theo trang mới nhất, có limit/offset | ID, progress, tên dataset chính, scope, severity nếu đã có |
| GET `/investigations/{id}` | ID job | Trạng thái, tiến độ, config snapshot, mốc giờ, error và result nếu có |
| POST `/investigations/{id}/cancel` | Yêu cầu dừng job chờ/đang chạy | Trạng thái sau thao tác. Job đã ở trạng thái kết thúc giữ kết quả hiện có |
| GET `/investigations/{id}/report` | `format=json` hoặc `format=markdown` | Xuất cuộc điều tra hoàn tất. HTTP 409 nếu chưa sẵn sàng |
| GET `/alerts` | Có thể lọc `status` và phân trang | Mức ưu tiên, confidence, ba mốc thời gian, lịch sử nhận việc |
| PATCH `/alerts/{id}` | `status`, `note`, tùy chọn `actor` | Đổi trạng thái và nối lịch sử của chính alert |
| PATCH `/investigations/{id}/findings/{finding_id}` | Severity hoặc ID/trạng thái recommendation, cần note | Ghi review trên finding trong job đã hoàn tất |
| GET `/investigations/{id}/audit` | Truy theo job | Các lần review finding theo thời gian |
| GET `/knowledge` | `query` tối đa 200 ký tự | Phiên bản corpus và tối đa năm kỹ thuật có giao từ khóa |
| POST /knowledge/search | Query, filters, top_k, mode và role | Hits, nguồn, rank/reason, counts, fallback và mode thực |
| GET /knowledge/status | Trạng thái kho | Active snapshot, source counts, embedding signature, tình trạng index và lần build |
| GET /knowledge/sources | limit, offset | Metadata, revision và license của nguồn trong snapshot active |
| GET /knowledge/documents/{document_id} | snapshot_id tùy chọn | Excerpt, version, provenance và quan hệ theo snapshot |
| GET `/overview` | `source`, `hours` trong 0–8.760, mặc định mọi thời điểm | Thống kê và các chuỗi dữ liệu tạo dashboard |
| GET `/metrics` | Thống kê kho và job đã chạy | Đếm dataset, event, job, alert. p50/p95 theo thứ hạng trên tối đa 1.000 job hoàn tất gần nhất. Chỉ các hàng có số đo tương ứng mới vào phân bố |

### 8.3. Build, chạy, thay API key

Từ **gốc repository**, dùng PowerShell. Máy cần Docker Compose và `product/.env` hợp lệ. Khi cài lần đầu có thể chép `product/.env.example` thành `product/.env` nếu chưa có, điền mật khẩu PostgreSQL và thông tin provider cần dùng. Giữ key trong môi trường của backend.

```powershell
Push-Location product
docker compose up -d --build
docker compose ps
Invoke-RestMethod http://127.0.0.1:8000/health
Pop-Location
```

Mở `http://127.0.0.1:8501`. Nếu DB trống, giao diện phải phản ánh kho trống. Nếu vừa build lại đã thấy log, gọi `GET /api/v1/datasets` và xem `created_at`, SHA-256, so với lần nhập trước. Volume PostgreSQL được dùng lại qua các lần build. Kiểm tra `/health` để biết đang nhìn product hay verification. Dữ liệu demo cũng có thể đã được người dùng nhập thủ công trong quá khứ.

**Chỉ sửa khóa DeepSeek/Gemini.** Sửa `DEEPSEEK_API_KEY` hoặc `GEMINI_API_KEY` trong `product/.env`. Tạo lại container API để nó đọc cấu hình mới. Đổi biến môi trường không cần biên dịch image. Trong màn hình phân tích, chọn đúng mode. `/health` phản ánh mode mặc định của service, còn `mode` trong request chỉ định provider cho riêng job.

```powershell
Push-Location product
docker compose up -d --no-deps --force-recreate api
docker compose logs --tail 60 api
Pop-Location
```

**Dựng kho thử** để thao tác nhiều lần và lưu log thật riêng với sản phẩm. Compose dùng cùng mã và tách volume theo project name. Nó đặt mặc định offline. Một request chọn online vẫn cần key hợp lệ.

```powershell
Push-Location verification
docker compose --env-file ../product/.env up -d --build
Invoke-RestMethod http://127.0.0.1:18000/health
Pop-Location
```

Mở `http://127.0.0.1:18501`. Để dừng service nhưng giữ dữ liệu, chạy `docker compose stop` ở đúng project (ở verification thêm `--env-file ../product/.env` trước `stop`). Cổng backend được bind vào loopback. API hiện không triển khai đăng nhập/phân quyền theo người dùng. Nếu đổi thiết kế để chia sẻ qua mạng, phải giải quyết quyền đọc raw log, xuất báo cáo, viết review và quản lý dữ liệu của từng người.

### 8.4. Một phép thử từ file mẫu tới evidence qua HTTP

Ví dụ bên dưới chạy tại gốc repository sau khi verification stack đã sẵn sàng. Nó chỉ tạo dữ liệu trong kho thử, tái sử dụng dataset khi tệp giống hệt và yêu cầu offline. Nó dùng thời gian từ kết quả preview để cửa sổ điều tra luôn khớp fixture.

```powershell
$api = 'http://127.0.0.1:18000'
$health = Invoke-RestMethod "$api/health"
if ($health.environment -ne 'verification') { throw 'Chọn lại API kiểm thử' }
$sample = 'verification/logs/samples/synthetic-sysmon.jsonl'
$preview = curl.exe --fail --silent --show-error -F "file=@$sample" "$api/api/v1/logs/preview" | ConvertFrom-Json
$dataset = curl.exe --fail --silent --show-error -F "file=@$sample" -F 'reuse_existing=true' "$api/api/v1/logs/upload" | ConvertFrom-Json
$scope = @{
  dataset_ids = @($dataset.dataset_id)
  start_time = $preview.start_time
  end_time = $preview.end_time
  mode = 'offline'
  strategy = 'multi_agent'
} | ConvertTo-Json
$result = Invoke-RestMethod -Method Post -Uri "$api/api/v1/investigate" -ContentType 'application/json' -Body $scope
$result.coverage
$result.findings | Select-Object rule_id, confidence, severity, evidence_ids
if ($result.evidence.Count -gt 0) {
  $id = $result.evidence[0].evidence_id
  Invoke-RestMethod "$api/api/v1/evidence/$id"
}
```

Trong ví dụ này, mã băm và số sự kiện ở bước xem trước phải khớp với metadata của dataset vừa lưu. Evidence trả về cuối cùng phải mang đúng `dataset_id`. Nếu muốn thử qua giao diện, chọn cùng fixture, cùng UTC và cùng mode. So `rule_id`, số bản ghi và mức ưu tiên thay vì so byte-to-byte hai JSON vì UUID và thời gian chạy được tạo riêng.

### 8.5. Tham số nào thay đổi hành vi?

| Biến / mặc định mã | Phạm vi tác động |
|---|---|
| `DEPLOYMENT_ENVIRONMENT=development`, `DATABASE_URL=sqlite:///./local-dev.db` | Nhãn môi trường và kho local. Compose ghi đè sang product/verification và PostgreSQL |
| `AGENT_MODE=offline`, `DEEPSEEK_MODEL=deepseek-chat`, `GEMINI_MODEL=gemini-2.5-flash` | Provider mặc định và tên model. Có base URL và key riêng cho từng provider. Khả năng tài khoản truy cập model là trạng thái bên ngoài dự án |
| `MAX_UPLOAD_BYTES=5000000`, `MAX_WINDOWS_UPLOAD_BYTES=104857600` | Giới hạn mỗi tệp theo nhánh parser. Streamlit có trần riêng `server.maxUploadSize=100`. Nếu cần tăng, kiểm cả frontend, backend và reverse proxy nếu tự triển khai |
| `MAX_RECORDS=1000` (10–20.000) | Số event cấp cho một lượt điều tra. Dữ liệu đã nhập vẫn có thể tra qua `/events` có phân trang |
| `BEACON_MIN_CONNECTIONS=6`, `BEACON_MAX_CV=0.15` | Số lần thấy kết nối tối thiểu và độ biến thiên tương đối tối đa trong **cùng nhóm**. Quyết định số finding C2 |
| `MAX_TOOL_CALLS=16`, `MAX_AGENT_ITERATIONS=2` | Ngân sách công cụ và vòng tương tác của chuyên gia. Cần xem trace vì giới hạn công cụ khác lượt gọi HTTP đến AI |
| `MAX_LLM_CALLS=9`, `MAX_LLM_TOKENS=30000`, `MAX_OUTPUT_TOKENS=3000` | Hạn mức lượt AI toàn cuộc, tổng token và trần output theo lần gọi. Tăng trần output có thể giúp khi bị cắt nhưng tiêu ngân sách nhiều hơn |
| `LLM_TIMEOUT_SECONDS=90`, `LLM_MAX_RETRIES=1`, `GEMINI_REASONING_EFFORT=low` | Timeout provider, retry có giới hạn, cấu hình suy luận Gemini. Deadline còn lại của job cũng giới hạn thời gian chờ |
| `INVESTIGATION_TIMEOUT_SECONDS=600`, `WORKER_ENABLED=true`, `MAX_CONCURRENT_JOBS=2`, `LEASE_SECONDS=60`, `MAX_PENDING_JOBS=100` | Deadline, vòng worker, sức chứa khi xử lý, thời hạn nhận việc và ngưỡng xếp hàng |
| `ALERT_MIN_SEVERITY=medium`, `ALERT_MIN_CONFIDENCE=low` | Hai ngưỡng cần đồng thời thỏa trên cùng một finding để job tạo alert |

**Cấu hình RAG bổ sung.** RAG_ENABLED mặc định false. RAG_PREFETCH_ENABLED điều khiển nạp trước model. RAG_MAX_SEARCHES_PER_JOB mặc định 8, RAG_MAX_CHUNKS là 5, RAG_MAX_CONTEXT_TOKENS là 2.500 và RAG_SEARCH_TIMEOUT_SECONDS là 5. CPU model, revision, URL nội bộ Qdrant, đường dẫn data/cache, hai top-k ứng viên và RRF K được cấu hình độc lập. Profile verification sử dụng named volume riêng. Các lệnh PowerShell đã dùng, cách phục hồi khi hash upstream đổi và demo outage/restart ở [runbook](RAG_RUNBOOK.md).

### 8.6. Khoanh vùng lỗi theo triệu chứng thực tế

| Triệu chứng | Xem dữ kiện nào đầu tiên? | Hướng xử lý |
|---|---|---|
| Chọn thư mục hoặc ZIP mà UI không nhận | Người dùng vừa chọn container dữ liệu hay một tệp event? | Giải nén vào thư mục riêng. Chọn các tệp log mà parser hỗ trợ. Giữ manifest/ground truth ngoài lượt nhập |
| 413 / UI từ chối tệp lớn | Byte thực, trần UI và giới hạn nhánh parser | Chia tại biên event để từng phần vẫn là định dạng hợp lệ. Đối với XML cần header/root hợp lệ cho từng phần |
| 415 | Đuôi không hỗ trợ hoặc ánh xạ trường đang áp lên nội dung ngoài JSON | Kiểm định dạng thật. Chuyển PCAP thành bản ghi Zeek trước khi nhập. Chỉ đổi phần mở rộng không chuyển được nội dung |
| 422 khi preview | Thông báo về dòng/khóa, nguồn đã ép, timezone, header, cấu trúc hợp lệ, tệp có phải chỉ chứa metadata | Thử auto, xem một record và các tên trường. Ánh xạ JSON nếu cùng ngữ nghĩa nhưng khác tên. Khi file trộn Windows và Zeek, chia theo nguồn |
| 404 khi mở evidence/job | UUID thuộc DB nào, product hay verification? | So `/health`, URL, dataset ID, tìm trong lịch sử đúng môi trường |
| 409 khi xuất | Job hoàn tất chưa? | Mở GET job và kiểm `status` trước khi tải report |
| 429 khi tạo job | Trả từ API backend lúc enqueue hay mã lỗi trong `assessment`? | Backend có thể đã đầy hàng đợi. Provider 429 lại là `rate_limit` do giới hạn dịch vụ/quota tài khoản |
| Có bản ghi nhưng không có finding | Phạm vi, nguồn, số bản ghi được trả, trường luật cần, ngưỡng | So một hàng raw/normalized với điều kiện ở mục 6. Nếu chỉ có Sysmon 3, tra kết nối và bổ sung Zeek conn/DNS để chạy hai luật mạng hiện có |
| `OFFLINE` | `mode` trong kết quả, chiến lược và nguồn kế hoạch | Đây là trạng thái điều tra bằng luật. Muốn đánh giá online, chọn provider khi tạo job mới |
| `authentication` / `model_not_found` / `connection` | HTTP 401/403, 404 hoặc lỗi kết nối từ provider | Kiểm biến mode, model, base URL, quyền của key hoặc đường mạng từ container API. Tạo lại API sau khi đổi env |
| `provider_unavailable` / `timeout` | Tương ứng phản hồi 5xx từ dịch vụ hoặc hết thời gian cho lần gọi | Xem `agent`, mã lỗi và time budget. Đối chứng offline trên cùng scope để xác định phần luật vẫn hoạt động |
| `invalid_structure`, `invalid_reference`, `empty_output`, `output_truncated` | Dạng JSON, trường thiếu, ID model đã nhận, finish reason và trần token | Thu nhỏ phạm vi, đọc diagnostic. Khi phát triển provider, sửa contract/adapter và thử lại với fake response có cùng dạng lỗi |
| `insufficient_evidence` | Là route toàn cuộc, trạng thái specialist hay trạng thái response plan? Tổng event trong scope là bao nhiêu? | Scope rỗng cần chỉnh UTC/bộ lọc/dataset. Specialist có thể thiếu dữ liệu phù hợp. Với response online của mã hiện tại, **0 finding nhưng còn event** vẫn đi vào nhánh lập kế hoạch xác minh |

[Định nghĩa FastAPI](../product/app/main.py) · [Cài đặt môi trường](../product/app/config.py) · [Báo cáo Markdown](../product/app/services/reports.py) · [Chẩn đoán lỗi AI](../product/app/agents/provider_runtime.py)

<a id="kiem-thu"></a>

## 9. Kiểm thử, thực nghiệm và cách đối chứng trên máy thật

### 9.1. Kết quả chạy lại khi viết sổ tay

Ngày 28/11/2026, bộ `pytest` trong `verification` chạy **115 bài, 115 đạt**. Một lượt `scripts.evaluate --mode offline --runs 1` qua FastAPI TestClient và SQLite tạm chạy 17 kịch bản × 3 chiến lược. **51/51** khớp tập mã luật, **51/51** khớp mức severity và **51/51** khớp tập **loại** quan hệ mong đợi. Trung vị thời gian job mà công cụ ghi nhận là 36,342 ms trên máy chạy lần này. Con số này thuộc bộ dữ liệu mô phỏng nhỏ, không bao gồm đo tải Docker/PostgreSQL, upload qua mạng, thao tác trình duyệt hoặc độ trễ AI trực tuyến.

Đã thử riêng đường **preview → upload → điều tra đồng bộ → truy hồi evidence bằng ID** bằng mã hiện tại, trong DB SQLite tạm, offline, không lọc host/IP và với `MAX_RECORDS=1000`. Các lượt dùng một biểu diễn cho mỗi nguồn và chiến lược `multi_agent`. Ba hàng đầu dùng toàn khoảng của tệp. Hàng cuối thu hẹp thời gian để kiểm tra ảnh hưởng của việc lấy mẫu. Bảng ghi **số đo chạy mới**.

| Đầu vào | Đã nhập / xét | Luật khớp | Đối chiếu và ý nghĩa |
|---|---:|---|---|
| `verification/logs/samples/synthetic-sysmon.jsonl` | 10 / 10 | 1 `run_key`, mức toàn cuộc medium | Tái hiện đúng trường hợp “1 findings from 10 scoped records”. Không có nguồn Zeek để ghép flow |
| Bốn JSON hiện có trong `testcase/gemini` | 46 / 46 | 1 `scheduled_task`, 1 `run_key`, 1 `periodic_connection`, mức toàn cuộc medium | Nhận diện 22 Sysmon, 3 DNS, 13 conn, 8 Zeek bổ trợ. Có 13 flow match và 1 `supported_correlation`. Vì vậy kết luận “bộ Gemini hiện tại không có dấu vết C2” không phù hợp với lần chạy đầy đủ này |
| `testcase/Persistence_C2_Test_Logs`, Sysmon JSONL và bốn Zeek `.log` | 18.997 / 1.000 | 2 `registry_change`, mức toàn cuộc informational | 99 flow match, 0 relationship theo finding, 0 finding C2 trong mẫu. Đối chiếu hai nguồn có thể thành công mà các luật C2 vẫn chưa khớp |
| Cũng năm tệp của bộ 18.997 bản ghi, thu hẹp về **20/11/2026 02:46:00–03:00:00 UTC** | 18.997 đã nhập, 251 trong scope / 251 xét | 1 `run_key`, 5 `registry_change`, 2 `periodic_connection`, mức toàn cuộc high | 47 flow match và 12 `supported_correlation`. Cùng bộ tệp, bộ luật, mode và hạn mức. Khác biệt duy nhất trong request là hai biên UTC |

**Một phép đối chứng có thể làm lại bằng giao diện.** Giữ cả năm dataset và bỏ lọc host/IP. Chạy toàn cửa sổ rồi chạy lại đúng 14 phút ở hàng cuối. Trong lần thứ hai, hai nhóm kết nối đủ ngưỡng có lần lượt 14 mẫu (CV làm tròn 0,000) và 12 mẫu (CV xấp xỉ 0,033). Cả hai finding chu kỳ đều có confidence low. Mức high là mức toàn cuộc sau khi xét liên hệ, không biến hai đích thành hai máy chủ C2 đã xác nhận. Cửa sổ được chọn sau khi xem mốc của nhãn C01 trong `ground_truth.csv`, còn API điều tra chỉ nhận năm tệp log cùng hai biên giờ. Đây là phép xác minh một ca đã biết. Nó minh họa ảnh hưởng của lấy mẫu và không dùng để ước lượng khả năng tìm ca mới khi chưa biết giờ.

Chi tiết bộ `Persistence_C2_Test_Logs` là 7.625 Sysmon, 5.686 conn, 1.270 DNS, 616 HTTP, 3.800 SSL. Đã gọi **preview riêng** cho bộ biểu diễn còn lại (`sysmon.xml` và bốn `.tsv`). Từng nguồn cho cùng số hàng như trên. Kiểm tra này chứng minh parser đếm đúng theo manifest cho hai định dạng, chưa phải so từng giá trị ở tất cả các cột giữa hai bản. Manifest ghi `synthetic=true`, seed 42 và bốn host. `ground_truth.csv` dùng để so kết quả sau điều tra. Tên “Gemini” trong đường dẫn chỉ nguồn gốc bộ tệp. Lần chạy kiểm chứng ở trên không gọi Gemini hay DeepSeek.

**Cách tự kiểm ca lớn.** Giữ ZIP nguyên vẹn để lưu bằng chứng. Trong **Nhập log**, chọn năm tệp ở hàng thứ ba, so số hàng trước khi lưu. Trong **Phân tích**, chạy offline, mở coverage và xác nhận tổng 18.997. Muốn kiểm một nhãn trong ground truth, lấy host và khoảng UTC của nhãn, chọn khoảng hẹp đủ chứa chuỗi, chọn đủ nguồn cần thiết và chừa thêm thời gian ở hai biên. Với bộ lọc host, khai đúng host–IP và thời gian hiệu lực nếu cần quan sát cả mạng. Ghi lại bộ luật nào khớp trên scope mới, mở một ID trong raw, rồi so kết quả với lượt toàn ngày. Tổng số bản ghi và số finding phụ thuộc scope. Không dùng số 2 ở bảng để đánh giá recall trên toàn bộ nhãn của tập này.

### 9.2. Các báo cáo đã lưu trước đó

| Bộ đối chứng | Số liệu và cách diễn giải | Nơi kiểm lại |
|---|---|---|
| APT29 Day 1 | 143.884 Sysmon + 2.140 Zeek có giờ = 146.024 event. Có 1.229 Sysmon 3 và 613 Zeek conn. Mười event endpoint có ứng viên chung năm trường, **0** thỏa thêm ±2 giây | Bản đối chiếu toàn bộ trong `results.json`. Sysmon 3 ngày 02/05/2020, Zeek conn ngày 30/04/2020, theo UTC |
| APT29 Day 2 | 407.265 Sysmon + 2.784 Zeek có giờ = 410.049. Có 2.186 Sysmon 3, 1.172 Zeek conn. 407 event endpoint có ứng viên chung năm trường, **0** thỏa thêm ±2 giây. 2.880 dòng loaded_scripts thiếu thời gian tách ra ở intake | Sysmon 3 ngày 02/05/2020, Zeek conn ngày 01/05/2020. Cùng thư mục “day” chưa đủ xác nhận cùng giờ thu. Nguyên nhân chênh ngày còn chưa xác định |
| Một lượt DeepSeek trên một phần Zeek Day 1 | 1.185 trong scope, 1.000 trả về, 0 finding, 2 lần gọi provider, C2 và response hoàn tất. Có kế hoạch xác minh 4 bước | Phân biệt báo cáo này với phép quét toàn bộ một ngày. Không suy ngược từ 0 finding trên mẫu thành 0 hoạt động đáng nghi trong tập gốc |
| DeepSeek trên `testcase/Persistence` | Báo cáo 22 tệp, 411/411 bản ghi được xét, 76 finding, 12/22 tệp có ít nhất một luật khớp | Trong tổng có cả `registry_change` mức thông tin. 76 finding khác với 76 cuộc xâm nhập đã xác nhận |
| DeepSeek trên `testcase/Command and Control` | 9 tệp đầu vào. Một PCAP được chuyển thành hai log Zeek nên có 10 lượt điều tra. Tổng 9.168 bản ghi, xét 3.672, 0 finding theo hai luật C2 hiện có. Riêng `tunna_iis_rdp_smb_tunneling_sysmon_3.evtx` có 12/12 event và 4 bước đề xuất | Bộ gồm cả Sysmon, Windows Event, access log và Zeek. Có tệp giúp chuyên viên tra hoạt động cụ thể dù chưa có luật xác nhận kiểu đường hầm đó |

Các kết quả DeepSeek ở bảng trên là **báo cáo lịch sử**. Chúng chứng minh những lần chạy được ghi đã cho kết quả nào. Tình trạng khóa, quota, tên model thực sự được tài khoản cấp và độ sẵn sàng hiện tại của API cần đo ở thời điểm muốn báo cáo. Khi chuyển file sổ tay sang máy khác, các UUID/hyperlink localhost bên trong artifact chỉ mở lại được nếu đúng DB còn lưu job.

[Đối chiếu APT29](APT29_COMPOUND.md) · Số liệu APT29 từng ngày (`verification/artifacts/apt29/results.json`) · Lượt DeepSeek Day 1 (`verification/artifacts/apt29/day1-deepseek.json`) · Bảng DeepSeek từng tệp (`verification/artifacts/deepseek-testcases.md`) · Manifest bộ 18.997 bản ghi (`testcase/Persistence_C2_Test_Logs/manifest.json`)

### 9.3. 17 kịch bản dùng để đánh giá tự động

| Ca | Giả thiết kiểm thử / kết quả mong đợi |
|---|---|
| `combined` | Có Run Key, chuỗi kết nối định kỳ và cầu nối tiến trình đủ mạnh. Kỳ vọng hai luật và risk high |
| `ambiguous` | Giữ cả hai dấu vết nhưng thiếu liên hệ tiến trình chắc chắn. Có thể lập hypothesis với mapping, risk medium |
| `benign` | Kết nối định kỳ tới đích người vận hành xác nhận có ngữ cảnh hợp lệ. Vẫn giữ quan sát, giảm ưu tiên còn low |
| `negative` | Nền không có dấu vết thuộc bộ luật. Kỳ vọng tập luật rỗng, risk unknown |
| `service-periodic` / `other-process` | Phân biệt sửa service và kết nối cùng process với sửa Run và kết nối bởi process khác. Ca đầu kỳ vọng liên hệ mạnh, ca sau chỉ còn giả thuyết có điều kiện |
| `startup-file` / `startup-cleanup` | Tạo file ở Startup và xóa file ở Startup là hai thao tác khác nhau. Luật phát hiện trường hợp tạo |
| `task-after-document` / `task-cleanup` | Ghi TaskCache sau một sự kiện mở tài liệu là dấu vết task. Xóa khóa task cũ chỉ còn thay đổi registry chung |
| `service-change` / `service-inventory` | Phân biệt sửa đường dẫn service với kiểm kê service có tên “config” |
| `autorun-cleanup` | Xóa giá trị Run được ghi nhận mức thông tin. Đối chứng lỗi gán hành động xóa thành tạo persistence |
| `dns-label` / `dns-multi-label` | Một nhãn dài đủ điều kiện khác với tổng tên miền dài do nhiều nhãn ngắn |
| `short-series` / `split-destinations` | Năm kết nối cùng đích hoặc tám kết nối chia cho hai đích đều thiếu sáu mẫu trên một nhóm |

**Cách tính chỉ số.** Đơn vị ở `evaluate.py` là tập `rule_id` phân biệt trong một kịch bản. Với tập dự đoán P và tập kỳ vọng T, số đúng là độ lớn giao P∩T. Precision = số đúng / |P|. Recall = số đúng / |T|. F1 là trung bình điều hòa khi xác định theo mã. Script có thể trả null khi mẫu số rỗng hoặc không tính được F1. Một trăm event cùng khớp một luật vẫn chỉ tạo một phần tử P cho thước đo này. Kết quả 51/51 ở trên vì thế chưa đo được bao nhiêu trong một trăm event đã bị sót.

`evidence_validity` trong công cụ đánh giá tính tỷ lệ tham chiếu có mặt trong evidence. `evidence_completeness` so các cặp (nguồn, record_index) thu hồi qua tham chiếu với nhãn liên quan. `relationship_match` so tập **loại** quan hệ. `response_refs_ok` kiểm tra tham chiếu trong bước kế hoạch. `unsupported_claim_rate` để null vì chưa có người chấm mệnh đề ngôn ngữ tự nhiên. Chẳng hạn một model có thể dẫn đúng ID của event 3 nhưng diễn giải quá mức rằng đích chắc chắn do kẻ tấn công kiểm soát. Kiểm sự tồn tại của ID không đo được lỗi đó.

```powershell
Push-Location verification
..\.venv\Scripts\python.exe -m pytest -q
..\.venv\Scripts\python.exe -m scripts.evaluate --mode offline --runs 1 --output (Join-Path $env:TEMP 'security-handbook-evaluation.json')
Pop-Location
```

Các lệnh dùng môi trường `.venv` ở gốc đã cài `verification/requirements.txt`. Khi chạy dưới dạng `-m scripts.evaluate`, package `scripts` tự thêm đường dẫn `product`. Khi chạy pytest, `pytest.ini` thiết lập đường dẫn này. Để đánh giá độ dao động runtime/model, tăng `--runs` và báo cáo phân bố trên nhiều lượt. Ba strategy vẫn dùng chung detector. Việc ba chiến lược cho cùng rule set ở offline là hệ quả đúng của thiết kế. Muốn so giá trị của phần AI, cần bộ tiêu chí chấm độc lập cho chất lượng luận giải, phù hợp biện pháp, tính đúng của tham chiếu và chi phí.

[Mã thí nghiệm](../verification/scripts/evaluate.py) · [Nhãn chuẩn của 13 ca](../verification/logs/cases/manifest.json) · [Bốn ca sinh bằng mã](../verification/scripts/scenarios.py) · [Hướng dẫn dựng môi trường thử](../verification/README.md)

### 9.4. Từ máy thật đến một kết quả có thể đối chứng

1. **Chọn một quan sát có thể kiểm lại.** Chẳng hạn một lần truy cập HTTP lành tính từ máy Windows W tới dịch vụ nội bộ L do mình quản lý. Ghi IP hai máy, cổng dịch vụ, UTC bắt đầu/kết thúc, tiến trình tạo request và vị trí cảm biến trước khi thu. Một kết nối là đủ để thử intake và flow match. Kiểm luật định kỳ cần đủ số kết nối trong cùng nhóm.
2. **Thu ở endpoint và mạng.** Kiểm Windows đang ghi kênh `Microsoft-Windows-Sysmon/Operational` và cấu hình đã bật NetworkConnect nếu muốn thấy ID 3. Trên cảm biến ghi nhận interface thực sự thấy lưu lượng của W và L. Ghi giờ hai máy cùng mốc UTC và độ lệch nếu biết. Lưu EVTX và PCAP nguyên bản theo mã ca. PCAP cần được xử lý bằng Zeek để có `conn.log`, `dns.log` hoặc `http.log` dùng cho ứng dụng.
3. **Đóng gói bằng chứng.** Một thư mục trên máy phân tích nên giữ metadata cửa sổ ca, log Sysmon, log Zeek, hash SHA-256 của từng tệp, bản mô tả kỳ vọng riêng và báo cáo sau khi phân tích. Giữ EventRecordID và provider/channel khi xuất Windows. Nếu giữ nhiều định dạng cùng nội dung, chọn một bản cho mỗi lượt.
4. **Kiểm trước upload.** Đếm số hàng, kiểm khoảng giờ, mở một event 3 và một conn để so IP, cổng, giao thức. Script `validate_lab_capture.py` đọc `scenario.json`, `sysmon/sysmon-*.xml` và `zeek/{conn,http,dns}*.log`. Script có giới hạn riêng 5.000.000 byte mỗi phần. Preview API hỗ trợ thêm nhiều định dạng. Ghi rõ đang kiểm bằng công cụ nào.
5. **Phân tích và lưu kết quả.** Chọn đúng dataset cùng ca, UTC đủ rộng, mapping khi lọc host. Lưu ID cuộc điều tra, JSON, Markdown, mode và coverage. So thời gian gốc với `skew_ms` và số ứng viên. Nếu không thấy, tách lần lượt khả năng cấu hình endpoint không ghi, vị trí cảm biến không thấy mạng, xuất sai kênh, đồng hồ lệch, parser thiếu trường hoặc lấy mẫu bỏ sót.
6. **Đối chứng sau cùng.** Ghi cụ thể “A và B khớp các trường nào”, “Câu nào là giả thuyết”, “Còn thiếu trường nào để xác minh”. Khi so trước/sau một biện pháp, thu lần hai với cùng phương pháp, cùng độ dài cửa sổ và ghi thay đổi đã được phê duyệt. Một lần ghi mẫu thành công chứng minh đường thu/lưu/đọc hoạt động ở phép thử đó.

[Hướng dẫn thu và đối chiếu một kết nối thật](DOI_CHIEU_LOG.md) · [Bố trí lab, thu log, đối chứng và lưu hồ sơ](REAL_MACHINE_LAB.md) · [Định nghĩa sự kiện của Microsoft Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon) · [Cấu trúc log của Zeek](https://docs.zeek.org/en/current/tutorial/logs.html)

### 9.5. Kiểm chứng nâng cấp RAG ngày 01/12/2026

Baseline 115/115 test trên checkout trước sửa. Sau tích hợp, 51 lượt offline tắt RAG và 51 lượt bật RAG đều khớp baseline theo bản ghi nguồn/record_index sau khi loại UUID sinh mới. Đối chứng gồm findings với confidence, classification, recommendations, severity, risk, relationships, flow match, coverage, evidence raw/normalized và alert. Benchmark retrieval dùng 60 câu, 52 có tài liệu đích và 8 yêu cầu abstain. Tập nhãn có revision nguồn, chia theo cả họ câu hỏi. Bench generation dùng 15 ca synthetic ghép cặp ở bốn điều kiện, có cả scope rỗng. Kết quả retrieval, nguồn thực sự được model dẫn và trạng thái duyệt của con người được ghi riêng trong [báo cáo thực nghiệm](RAG_EVALUATION.md).

| Phương pháp / CPU local | Recall@5 trên 52 câu có nhãn tài liệu | p95 truy xuất warm |
|---|---:|---:|
| Legacy, năm bản ghi | 0,1923 | 0,086 ms |
| BM25, snapshot E5 | 0,7981 | 2,750 ms |
| Dense E5-small | 0,6731 | 57,855 ms |
| Hybrid E5-small | 0,8942 | 39,075 ms |
| Hybrid BGE-M3 | 0,9712 | 170,804 ms |

E5 có 384 chiều, BGE-M3 có 1.024 chiều. Cùng một corpus được index hai lần ở hai snapshot tách biệt. Hybrid chỉ abstain đúng 1/8 câu ngoài phạm vi trong bộ này. Ở benchmark DeepSeek ghép cặp, 55/60 lượt hoàn tất toàn bộ phần AI. Bốn lượt thiếu evidence đúng theo thiết kế và một specialist gặp lỗi kết nối. Các output được chấp nhận của G2 dẫn 111/111 mã tri thức hợp lệ, G3 dẫn 110/110. Đã chuẩn bị 272 mục để người đánh giá chấm mức hỗ trợ của nguồn và độ phù hợp của khuyến nghị. Hiện chưa có điểm chấm độc lập. Bộ test toàn repo có 133 bài khi chạy cả real embedding trên CPU; lệnh mặc định bỏ qua bài cần weights.

<a id="ban-do"></a>

## 10. Bản đồ thư mục và file

Đọc theo chiều phụ thuộc. Người dùng đi vào `product/frontend`. Frontend gọi `product/app/main.py`. Từ đây API đi sang `ingestion` để nhập hoặc `services` để điều tra. Services nối `agents` với `tools` và `db`. Kiểu dữ liệu giữa các tầng nằm ở `schemas`. Chiều phụ thuộc của kiểm thử đi từ `verification` vào `product`. Một bản build sản phẩm độc lập chỉ cần ngữ cảnh build `product/` cùng cấu hình triển khai.

```text
multi-agent-security/
├── product/                mã chạy cho người dùng và cấu hình Docker sản phẩm
│   ├── app/                API, lưu trữ, bộ đọc log, agent và nghiệp vụ
│   │   ├── ingestion/      bytes của tệp → raw, normalized, nguồn và UTC
│   │   ├── db/             schema vật lý, kết nối, migration
│   │   ├── schemas/        hợp đồng request, response và trạng thái đồ thị
│   │   ├── tools/          truy vấn trong phạm vi, thống kê, luật, tương quan
│   │   ├── agents/         từng vai trò và giao tiếp provider
│   │   └── services/       đồ thị, job, dashboard, triage và báo cáo
│   └── frontend/           Streamlit, biểu đồ, giao diện nhập và theme
├── verification/           công cụ, môi trường, dữ liệu và đầu ra kiểm thử
│   ├── tests/              bộ hồi quy pytest
│   ├── scripts/            các lệnh xác minh, seed, evaluation
│   ├── lab/                cấu hình thu và công cụ cho máy lab
│   ├── logs/               ca có nhãn, mẫu nhỏ, nơi giữ bản thu riêng
│   └── artifacts/          báo cáo chạy trước, ảnh và DB thử cục bộ
├── testcase/               các bộ đầu vào tải về hoặc mô phỏng thêm
└── docs/                   hướng dẫn, hồ sơ thiết kế và sổ tay này
```

### 10.1. Gốc, môi trường build và giao diện

| File | Trách nhiệm và nơi dùng |
|---|---|
| [README.md](../README.md) | Điểm vào cho người cài dự án, mô tả chức năng và cách khởi động. Khi hướng dẫn khác nhau về hành vi, đối chiếu với backend và test của chức năng đó. |
| [.gitignore](../.gitignore) | Quy định Git bỏ qua môi trường ảo, bí mật, DB, cache, artifact và log thực nghiệm cục bộ. Khi chia sẻ repo, một số báo cáo chạy cũ có thể chỉ còn trên máy tác giả. |
| [.vscode/settings.json](../.vscode/settings.json) | Thiết lập editor cho terminal Python dùng env file. Docker lấy biến từ Compose. |
| [product/compose.yaml](../product/compose.yaml) | Định nghĩa ba service, điều kiện DB healthy, bind cổng và volume sản phẩm. |
| [product/.env.example](../product/.env.example) | Mẫu tên biến cấu hình cho người cài. Giá trị bí mật được người vận hành đặt trong bản riêng `product/.env`. |
| [product/.dockerignore](../product/.dockerignore) | Loại env, cache và DB khỏi ngữ cảnh của image. Compose vẫn có thể truyền biến vào container lúc chạy. |
| [product/Dockerfile](../product/Dockerfile) | Build backend bằng Python 3.12 và uv, chép requirements và `app/`, chạy Uvicorn trên 8000. |
| [product/requirements.txt](../product/requirements.txt) | Khoảng phiên bản FastAPI, Uvicorn, Pydantic Settings, LangGraph, OpenAI SDK, SQLAlchemy/psycopg, multipart, defusedxml và binding EVTX. Định dạng backend có dependency mới phải cập nhật tại đây. |
| [product/frontend/Dockerfile](../product/frontend/Dockerfile) | Cài yêu cầu UI, chép danh sách module UI, CSS và `.streamlit`, chạy Streamlit trên 8501. Khi tách một module UI mới cần đưa nó vào image. |
| [product/frontend/requirements.txt](../product/frontend/requirements.txt) | Dependency riêng cho Streamlit, requests, Pandas và Altair. |
| [product/frontend/.streamlit/config.toml](../product/frontend/.streamlit/config.toml) | Theme sáng, primary `#006C9C`, nền `#F2F6FA`, màu chữ `#172B4D`, maxUploadSize, toolbar và telemetry của giao diện. |
| [product/frontend/app.py](../product/frontend/app.py) | Entry point UI, điều hướng và state, HTTP helper, form điều tra, render timeline/bằng chứng/kế hoạch/báo cáo, theo dõi job và review alert. |
| [product/frontend/import_ui.py](../product/frontend/import_ui.py) | Bộ chọn nhiều tệp, map trường, lưu cache preview, bảng trạng thái từng file, biên nhận dùng lại/lưu mới và nút phân tích các dataset. |
| [product/frontend/overview_ui.py](../product/frontend/overview_ui.py) | Chuyển payload dashboard thành thẻ số, biểu đồ và danh sách sự kiện. Chọn lại nguồn/khoảng giờ và mở chi tiết bản ghi. |
| [product/frontend/style.css](../product/frontend/style.css) | Khoảng cách, màu, chữ, lưới và kiểu điều khiển của giao diện. Khi sửa tương phản/khoảng cách cần xem cả desktop và màn hình hẹp. |

`.git/` chứa lịch sử và metadata của Git. `.venv/` là trình thông dịch cùng thư viện đã cài trên máy phát triển. `__pycache__/`, `.pytest_cache/` và các tệp `.pyc` là sản phẩm tự sinh. Chúng không quy định logic của đồ án. `product/.env` có thể chứa key và mật khẩu thật, chỉ cần ghi lại tên biến trong báo cáo.

### 10.2. Backend theo file

| File | Trách nhiệm và nơi dùng |
|---|---|
| [main.py](../product/app/main.py) | Tạo FastAPI app/lifespan, đăng ký HTTP route, xác thực qua request model, nhận multipart, ghi dataset, expose job/evidence/review/metrics. Khi sửa giao thức API, lần theo file này trước. |
| [common.py](../product/app/common.py) | Hàm `utcnow`, `utc`, `iso` và formatter log JSON. Giữ UTC nhất quán giữa SQLite/PostgreSQL và phát log kỹ thuật có chọn trường. |
| [config.py](../product/app/config.py) | Pydantic Settings đọc biến môi trường và `product/.env`, đặt kiểu, mặc định và biên validation. Nguồn đối chiếu cho bảng tham số ở mục 8. |
| [db/database.py](../product/app/db/database.py) | Tạo SQLAlchemy engine, session factory, tùy chọn SQLite, `hide_parameters`, và gọi migration khi khởi động. |
| [db/models.py](../product/app/db/models.py) | Mô hình Dataset, Event, Investigation, Finding, Alert, AuditEntry cùng chỉ mục và biểu thức `event_source` cho dữ liệu cũ. |
| [db/migrations.py](../product/app/db/migrations.py) | Khởi tạo hoặc nâng DB cũ, bổ sung cột/index và backfill sự kiện. Cần đọc song song models khi sửa schema. |
| [ingestion/upload.py](../product/app/ingestion/upload.py) | Điều phối toàn bộ preview/upload. Chọn parser từ biểu diễn và nguồn, áp field map, tính digest, kiểm trần byte, tập hợp metadata và quyết định nguồn dataset. |
| [ingestion/normalize.py](../product/app/ingestion/normalize.py) | Chuẩn hóa Sysmon theo alias và kiểu trường. Ví dụ chuyển hai cách viết IP/cổng/GUID về một bộ khóa để detector và tương quan sử dụng. |
| [ingestion/sysmon_parser.py](../product/app/ingestion/sysmon_parser.py) | Schema Sysmon JSONL gọn, đọc từng dòng, kiểm thuộc tính bắt buộc, timezone và tạo record số thứ tự. |
| [ingestion/sysmon_xml_parser.py](../product/app/ingestion/sysmon_xml_parser.py) | Đọc tuần tự XML Windows Event cho Sysmon, xử lý namespace, System và EventData, lấy dữ liệu cấp event. Cung cấp cả giao diện danh sách lẫn iterator. |
| [ingestion/windows_logs.py](../product/app/ingestion/windows_logs.py) | Giải EVTX, đọc OTRF JSONL nhiều provider, phân biệt Sysmon/Windows Event, lấy giờ, host, Event ID, sửa cách biểu diễn dữ liệu để lưu DB. |
| [ingestion/zeek_parser.py](../product/app/ingestion/zeek_parser.py) | Phân loại loại stream, chuyển kiểu từ header ASCII TSV, đọc dạng JSON, chuẩn hóa conn/DNS/HTTP/loại khác và đọc combined OTRF. Trọng tâm khi thêm một dạng Zeek mới. |
| [ingestion/web_access.py](../product/app/ingestion/web_access.py) | Nhận và tách IIS W3C cùng access log Apache hỗ trợ, tạo event nguồn `web_access` với trường HTTP và thông tin để đối chứng. |
| [schemas/investigation.py](../product/app/schemas/investigation.py) | `HostMapping`, `InvestigationRequest`, `Evidence` và `InvestigationResponse`. Xác thực UTC, host/IP, số dataset, mode/strategy và cấu trúc kết quả công khai. |
| [schemas/investigation_state.py](../product/app/schemas/investigation_state.py) | Kiểu trạng thái nội bộ truyền qua các node LangGraph. Mở rộng khi cần chuyển một kết quả trung gian mới giữa các agent. |
| [schemas/domain.py](../product/app/schemas/domain.py) | Kiểu severity/confidence và schema assessment, response plan/step, cập nhật alert/finding. Đọc khi provider báo sai cấu trúc hoặc cần thay đổi quy trình review. |
| [tools/shared.py](../product/app/tools/shared.py) | Giữ request, deadline, ngân sách, cache bằng chứng, dispatch tool, trace, điều kiện SQL, sampling, thống kê beacon và tuần tự hóa Event. Thay đổi ở đây có thể tác động mọi agent. |
| [tools/detection.py](../product/app/tools/detection.py) | Hàm dựng finding, nhận dạng thao tác service và cài đặt hai họ luật Persistence/C2. Tất cả bảy mã luật trong mục 6 xuất phát tại đây. |
| [tools/correlation.py](../product/app/tools/correlation.py) | Bộ năm trường có hướng, phép khớp mạng gần nhất, liên hệ giữa finding persistence và Zeek, cơ chế hạ xuống hypothesis khi chỉ có mapping. |
| [tools/attack.py](../product/app/tools/attack.py) | Corpus năm kỹ thuật ATT&CK đã chọn, version và phép truy hồi theo từ khóa/ID. Kết quả gồm nguồn, phiên bản, ngày review và mapping candidate. |
| [tools/sysmon_tools.py](../product/app/tools/sysmon_tools.py) | Hàm tra cứu Python cũ `search_sysmon_events` nhận host/dataset/UTC, đọc tối đa 100 hàng. Đây là giao diện tương thích, khác với bộ công cụ của graph hiện tại. |
| [agents/supervisor_agent.py](../product/app/agents/supervisor_agent.py) | Xem nguồn có mặt trong mẫu, giữ ngân sách cho response và lập kế hoạch các node. Mã routing xác định được bằng điều kiện Python. |
| [agents/persistence_agent.py](../product/app/agents/persistence_agent.py) | Chạy truy vấn/cây tiến trình và luật persistence, có thể thêm assessment. Giữ entry point Python cũ `run_persistence_agent` cho caller hiện hữu. |
| [agents/c2_agent.py](../product/app/agents/c2_agent.py) | Lấy thống kê beacon, chạy luật C2, kết hợp findings từ bước trước và gọi specialist theo chiến lược đã chọn. |
| [agents/correlation_agent.py](../product/app/agents/correlation_agent.py) | Điều phối phép nối nguồn trên mẫu. Chỉ gọi diễn giải đa tác tử cho vai trò correlation khi đã có quan hệ cần giải thích. |
| [agents/specialists.py](../product/app/agents/specialists.py) | Chuẩn bị context và chọn evidence theo vai trò, cho phép tool call giới hạn, đọc/kiểm assessment, quản lý trường hợp AI dẫn ID sai và trả trạng thái bước. |
| [agents/provider_runtime.py](../product/app/agents/provider_runtime.py) | Adapter gọi mô hình qua SDK, lựa chọn output format, tham số model, theo dõi token/retry/thời gian, giải JSON và ánh xạ ngoại lệ thành lỗi có thể đọc được. |
| [agents/response_agent.py](../product/app/agents/response_agent.py) | Tổng hợp kế hoạch duy nhất, chọn evidence, kiểm schema và ID, trả fallback cục bộ khi lượt AI không hoàn tất. |
| [services/workflow.py](../product/app/services/workflow.py) | Khai báo node và cạnh LangGraph, verify evidence, gọi risk và response, gắn bản ghi tri thức ATT&CK trước khi kết thúc. |
| [services/investigations.py](../product/app/services/investigations.py) | Service job/worker, claim, lease, hủy/timeout, chạy graph, ghép kết quả, ghi finding và alert trong DB, lưu số đo. |
| [services/risk.py](../product/app/services/risk.py) | Phiên bản rubric, thứ tự severity, nâng/hạ mức theo luật, liên hệ và độ quan trọng tài sản. Định nghĩa của chữ “high” trong kết quả. |
| [services/recommendations.py](../product/app/services/recommendations.py) | Playbook mỗi luật, pha xử lý theo severity, tiêu chí xác minh và gom nhóm cho kế hoạch offline/fallback. |
| [services/reports.py](../product/app/services/reports.py) | Render Markdown từ JSON kết quả, gồm đường truy bằng chứng và nội dung kế hoạch. Mở lại report dùng kết quả đã lưu. |
| [services/overview.py](../product/app/services/overview.py) | Truy vấn SQL min/max, bucket theo giờ sự kiện, phân bố nguồn/loại, recent events và số alert. Là backend các biểu đồ tổng quan. |

Các file `__init__.py` ở `product/app` và các package con xác lập cấu trúc import Python. Chức năng nội dung nằm trong các module được liệt kê trên. Riêng `verification/scripts/__init__.py` chủ động thêm đường dẫn `product` khi chạy script dạng module.

### 10.3. Môi trường kiểm thử và công cụ dòng lệnh

| File | Trách nhiệm và nơi dùng |
|---|---|
| [README.md](../verification/README.md) | Hướng dẫn cài thư viện, chạy test/evaluation, khởi động stack tách riêng và thử provider. |
| [requirements.txt](../verification/requirements.txt) | Kéo dependency từ cả backend/frontend rồi thêm pytest và httpx để kiểm qua giao diện công khai. |
| [pytest.ini](../verification/pytest.ini) | Chỉ thư mục test, thêm `../product` và thư mục hiện hành vào pythonpath, chọn nơi lưu cache. |
| [compose.yaml](../verification/compose.yaml) | Dùng lại Dockerfile của product, DB riêng, cổng 18000/18501 và nhãn `verification`. |
| [scripts/__init__.py](../verification/scripts/__init__.py) | Bổ sung đường dẫn import product khi chạy `python -m scripts.…` từ thư mục verification. |
| [scripts/paths.py](../verification/scripts/paths.py) | Tính đường dẫn gốc product, fixtures, artifacts độc lập với thư mục đang đứng. |
| [scripts/target.py](../verification/scripts/target.py) | Đọc health, từ chối seed/ghi thử nếu đích không mang nhãn verification. Tránh đưa fixture tự động vào kho product. |
| [scripts/scenarios.py](../verification/scripts/scenarios.py) | Sinh bốn ca gốc, đọc các ca từ manifest, cung cấp bản ghi và serializer mẫu cho các script/evaluation. |
| [scripts/generate_demo.py](../verification/scripts/generate_demo.py) | Sinh các file synthetic trong logs/samples cho demo thủ công. Thao tác này tạo file, chưa upload vào API. |
| [scripts/sysmon_loader.py](../verification/scripts/sysmon_loader.py) | Đọc fixture `sysmon.jsonl` thành các dict dùng ở phía thử nghiệm. |
| [scripts/seed_demo.py](../verification/scripts/seed_demo.py) | Trên API verification, upload ca mô phỏng, tạo job offline, đợi kết quả và lưu artifact theo tùy chọn. |
| [scripts/check_stack.py](../verification/scripts/check_stack.py) | Xác minh health/DB, kết quả, report và các đường API trên stack thật với ID của ca đã seed. |
| [scripts/check_ui.py](../verification/scripts/check_ui.py) | Chạy Streamlit AppTest dựa trên API verification có dữ liệu. Kiểm luồng thao tác và kết quả UI. |
| [scripts/check_downloaded_logs.py](../verification/scripts/check_downloaded_logs.py) | Duyệt tệp testcase được hỗ trợ, so preview/upload, chạy điều tra từng tệp, kiểm tham chiếu và ghi kết quả. Có tùy chọn offline hoặc DeepSeek, có thể so số Event Viewer cung cấp. |
| [scripts/check_apt29.py](../verification/scripts/check_apt29.py) | Kiểm hai ngày bộ compound, dùng dữ liệu Windows và Zeek cùng ngày, so tuple/UTC trên toàn tập, ghi số liệu tách riêng với phần sample của điều tra. |
| [scripts/prepare_compound_sysmon.py](../verification/scripts/prepare_compound_sysmon.py) | Lọc JSONL Windows của ZIP compound theo provider Sysmon, chia thành các phần và ghi manifest/hash để truy về nguồn. |
| [scripts/check_postgres_migration.py](../verification/scripts/check_postgres_migration.py) | Thử migration trên schema PostgreSQL dành riêng trong DB thử, kiểm khả năng đọc dữ liệu cũ và dọn schema kiểm thử. |
| [scripts/check_ai_provider.py](../verification/scripts/check_ai_provider.py) | Kiểm một provider thật với log mô phỏng trong DB tạm, có thể lưu trace cho thử nghiệm synthetic. |
| [scripts/provider_smoke.py](../verification/scripts/provider_smoke.py) | Chạy thí nghiệm provider thật giới hạn trên log synthetic, cho phép đổi model và đường dẫn lưu kết quả. |
| [scripts/evaluate.py](../verification/scripts/evaluate.py) | Chạy ca theo mode/strategy qua API, tính metric rule/evidence/severity/quan hệ, token và runtime. Ghi báo cáo JSON có điều kiện đo. |
| [scripts/validate_lab_capture.py](../verification/scripts/validate_lab_capture.py) | Đọc manifest máy thật và các phần XML/Zeek, đo digest, event count, host và tỷ lệ thuộc cửa sổ ca. Dùng để kiểm trước upload. |
| [lab/README.md](../verification/lab/README.md) | Vai trò công cụ tại Windows lab và nơi bắt đầu khi thu thật. |
| [lab/sysmon-lab.xml](../verification/lab/sysmon-lab.xml) | Cấu hình thu Sysmon riêng cho môi trường thực hành, kiểm tra event cần thu trước khi dùng. |
| [lab/Export-LabLogs.ps1](../verification/lab/Export-LabLogs.ps1) | Xuất cửa sổ thời gian lab, giữ EVTX, tạo các phần XML và ghi metadata/hash. |
| [lab/Invoke-LabScenario.ps1](../verification/lab/Invoke-LabScenario.ps1) | Tạo hoạt động mô phỏng có kiểm soát để sinh dấu vết đối chứng trên lab và ghi manifest ca. Docker không tự chạy file này. |

### 10.4. Từng nhóm test giữ hợp đồng nào?

| File | Trách nhiệm và nơi dùng |
|---|---|
| [conftest.py](../verification/tests/conftest.py) | Khởi tạo đường dẫn DB tạm, ép offline và tắt worker mặc định trước khi import backend. |
| [helpers.py](../verification/tests/helpers.py) | Các hàm tạo scope, nạp dữ liệu và gọi API dùng chung cho test. |
| [test_api.py](../verification/tests/test_api.py) | Lượt health → upload → investigate, input sai, dataset không có và timezone bắt buộc. |
| [test_case_library.py](../verification/tests/test_case_library.py) | Kiểm nhất quán ca mô phỏng/nhãn với kết quả luật, ưu tiên và tập bằng chứng. |
| [test_frontend_timeline.py](../verification/tests/test_frontend_timeline.py) | Giữ timeline đọc được timestamp có và không có phần giây thập phân trong cùng tập. Bao phủ lỗi Pandas người dùng từng thấy. |
| [test_jobs_and_migrations.py](../verification/tests/test_jobs_and_migrations.py) | Worker chạy job, khôi phục lease hết hạn, claim đồng thời, budget và bảo toàn DB phiên bản cũ. |
| [test_log_workspace.py](../verification/tests/test_log_workspace.py) | Luồng preview/lưu, dedup, overview, EVTX và OTRF, source từng event, mapping và nhiều biến thể Windows/Zeek JSON. Nơi phù hợp để thêm mẫu cho một lỗi upload mới. |
| [test_multisource.py](../verification/tests/test_multisource.py) | Kiểm Zeek JSON/TSV, chuẩn hóa trường, scope nhiều nguồn, liên hệ, benign context, review, alert và export. |
| [test_provider.py](../verification/tests/test_provider.py) | Kiểm tool scope và tham chiếu được provider nhìn thấy, gồm sửa lỗi ID trong C2 bằng mock. |
| [test_provider_runtime.py](../verification/tests/test_provider_runtime.py) | Kiểm adapter provider, phân loại lỗi/giới hạn của lượt gọi và xử lý kiểu trả về. |
| [test_quality.py](../verification/tests/test_quality.py) | Điều kiện luật, validate trường tùy chọn, giới hạn scope/record, ngưỡng alert và entry point cũ. |
| [test_response_plan.py](../verification/tests/test_response_plan.py) | Kiểm playbook, kế hoạch AI tổng hợp, fallback và tham chiếu bằng chứng ở bước ứng phó. |
| [test_sysmon_xml.py](../verification/tests/test_sysmon_xml.py) | Kiểm parser XML, cấu trúc Windows, trường hệ thống, dữ liệu tùy chọn và đầu vào hỏng. |
| [test_verification_target.py](../verification/tests/test_verification_target.py) | Đảm bảo công cụ ghi dữ liệu thử chỉ chạy vào môi trường khai báo là verification. |
| [test_xml_upload_api.py](../verification/tests/test_xml_upload_api.py) | Kiểm từ upload XML qua API tới DB và evidence, gồm trường hợp tệp có lỗi. |

`verification/tests/__init__.py` đánh dấu package test. Khi tìm lỗi, chọn test cùng hợp đồng cần giữ trước, sau đó chạy toàn bộ suite để kiểm các nhánh khác dùng chung parser hoặc tool.

### 10.5. Dữ liệu, artifact và tài liệu

| Vị trí | Nội dung và cách sử dụng |
|---|---|
| `verification/logs/samples/` | `sysmon.jsonl` là fixture cơ sở, `sysmon-event-viewer.xml` là mẫu XML. `synthetic-sysmon.jsonl`, `synthetic-zeek_conn.jsonl`, `synthetic-zeek_dns.jsonl`, `synthetic-zeek_http.jsonl` và `synthetic-conn.tsv` phục vụ demo. JSONL conn và TSV dùng đối chứng hai biểu diễn |
| `verification/logs/cases/` | Mỗi thư mục là một ca trong mục 9.3. `manifest.json` chứa luật/mức/loại quan hệ và record kỳ vọng. `README.md` diễn giải và hướng dẫn tái lập. Để riêng các ca khi upload |
| `verification/logs/captures/`, `logs/archive/` trong verification | Captures cho ca tự thu, archive cho dữ liệu lưu riêng. `.gitkeep` chỉ giữ chỗ. [README kho log](../verification/logs/README.md) mô tả phân loại |
| `verification/artifacts/` | Báo cáo JSON, Markdown, ảnh UI, DB thử, cache và bản sao cấu trúc cũ. Các nhóm tên `evaluation-*`, `deepseek-*`, `gemini-*`, `stack-*`, `ui-*`, `apt29/` phản ánh từng thí nghiệm. File `layout-backup-*` là bản lưu trước đây. Không dùng những bản sao trong artifact để sửa sản phẩm |
| `testcase/Persistence/`, `testcase/Command and Control/` | Các tệp đã chọn để thử từng đầu vào. Có EVTX, log truy cập hoặc PCAP tùy ca. Dữ liệu được lưu riêng khỏi code chạy |
| `testcase/OTRF/`, `testcase/EVTX-ATTACK-SAMPLES-master/` | Bản/danh mục dữ liệu bên ngoài trong workspace. Mỗi EVTX có thể là kênh Windows khác nhau. Đọc provider/channel và timestamp của từng bản ghi trước khi chọn luật áp dụng |
| `testcase/apt29/` | `day1` và `day2` có nguồn mạng và archive Windows. Mỗi ngày chọn các phần Sysmon và một biểu diễn Zeek. Các tệp combined có thể bao hàm lại nội dung các stream lẻ |
| `testcase/gemini/` | Bốn file JSON ở bản kiểm tra này, nhận diện được theo trường bên trong. Tên do công cụ sinh không nhất thiết giống tên loại stream |
| `testcase/Persistence_C2_Test_Logs/` và `.zip` cùng tên | Bộ mô phỏng 18.997 bản ghi. README giải thích ca, manifest đếm theo nguồn, ground_truth phục vụ chấm độc lập. Chọn JSONL + .log hoặc XML + TSV, số cụ thể ở mục 9.1 |
| [ARCHITECTURE.md](ARCHITECTURE.md) và [IMPLEMENTATION_STATUS.md](IMPLEMENTATION_STATUS.md) | Tài liệu kiến trúc và trạng thái triển khai tại thời điểm soạn. So lại hành vi hiện hành qua source/test |
| [MANUAL_PRODUCT_TEST.md](MANUAL_PRODUCT_TEST.md) và [bản HTML](MANUAL_PRODUCT_TEST.html) | Hướng dẫn kiểm thủ công qua sản phẩm. HTML để mở bằng trình duyệt |
| [REAL_MACHINE_LAB.md](REAL_MACHINE_LAB.md) và [DOI_CHIEU_LOG.md](DOI_CHIEU_LOG.md) | Dựng môi trường thu log và đối chiếu một kết nối từ nguồn tới dashboard |
| [TESTCASE_WINDOWS.md](TESTCASE_WINDOWS.md) và [APT29_COMPOUND.md](APT29_COMPOUND.md) | Hướng dẫn làm việc với tệp Windows và bộ nhiều nguồn APT29 cùng các kết quả đối chứng |
| [EVALUATION.md](EVALUATION.md) | Phương pháp/giới hạn đánh giá. Chọn số liệu đúng với phiên bản, chế độ và phạm vi báo cáo |

Nếu gửi riêng sổ tay cho GPT, các con số và điều kiện chính đã được ghi trong nội dung. Khi cần kiểm nguồn hoặc bảo vệ một kết luận, mở liên kết trong checkout có mã và artifact tương ứng.

### 10.6. Mã nguồn và hồ sơ RAG

| Khu vực | Vị trí và mục đích |
|---|---|
| Quản trị tri thức | product/knowledge giữ registry, lock và quan hệ nội bộ. product/app/rag/ingestion phụ trách fetch, parse, chunk và publish. |
| Lưu trữ | rag/tables.py và repository.py giữ content/version, membership, trạng thái build và active pointer bằng SQLAlchemy. |
| Truy xuất | rag/retrieval/lexical.py tính exact, BM25, RRF. dense.py chuẩn bị encoder đã pin, vector cache/Qdrant và optional rerank. rag/service.py thực thi deadline, lọc và fallback. |
| Tích hợp và trình bày | rag/context.py lắp context, lưu ledger theo vai trò. rag/api.py phục vụ search/status/sources/document. frontend/knowledge_ui.py hiển thị tài liệu và nguồn trong lịch sử. |
| Kiểm chứng | verification/rag_fixtures, tests/test_rag_*, scripts/evaluate_rag.py, rag_generation.py và review_rag.py. scripts/check_rag_stack.py và check_rag_lifecycle.py dùng stack verification. Artifacts thật nằm trong verification/artifacts/rag. |

<a id="thay-doi"></a>

## 11. Muốn thay đổi chức năng nào thì sửa ở đâu?

Các mục dưới là hướng dẫn phát triển. Những thay đổi mô tả ở dạng “nếu muốn…” chưa được tính vào chức năng đã triển khai hoặc số liệu thực nghiệm hiện tại.

### 11.1. Muốn nhập thêm một loại log hay một kiểu xuất mới

**Quyết định đầu tiên** là tệp chứa loại sự kiện đã biết nhưng có hình dạng khác, hay mang ngữ nghĩa hoàn toàn mới. Ví dụ một Sysmon có `src.device` thay cho `Computer` vẫn có khái niệm “máy ghi nhận”. Một dòng thống kê tổng hợp theo ngày mà không có event time, host hay flow lại không tự biến thành quan sát kết nối bằng cách đổi tên trường.

| Tình huống | Mã cần xem/sửa | Minh chứng để chấp nhận thay đổi |
|---|---|---|
| JSON mới chỉ khác tên/đường dẫn trường | Thử `field_map` ở preview và upload. Nếu muốn auto cho một họ export phổ biến, thêm dấu hiệu trong `ingestion/upload.py` và ánh xạ trong parser thích hợp | So UTC, số hàng, ít nhất một raw và normalized. Import lại đúng mapping phải dùng lại đúng dataset. Mapping khác không được coi là cùng diễn giải |
| Cùng nội dung nhưng bao trong object/array, encoding hoặc TSV có header khác | Hàm nhận diện và đọc cấu trúc, `document_row` hoặc `zeek_parser`. Dùng dấu hiệu cấu trúc ổn định, tránh gắn điều kiện vào tên “gemini” hay tên file riêng | Có fixture mới, fixture định dạng cũ và một file hỏng. Preview không ghi, upload file hỏng không để dataset dở dang |
| Một stream Zeek phụ cần hiển thị vài trường riêng | Xem `stream_source` và `_normalize` trong `zeek_parser.py`. Nếu chỉ cần tra cứu, có thể giữ `zeek_other` và lưu stream/chi tiết. Nếu cần cấp loại nguồn mới xuyên suốt, cập nhật bảng nguồn ở intake, API, frontend, overview và tool lọc | Hiện đúng nguồn/stream, vẫn xem được raw, truy vấn và dashboard có số đếm khớp |
| Một họ log mới có cơ chế thời gian và trường riêng | Viết bộ đọc trong `ingestion/`, thêm dispatch, kiểm phép chọn nguồn, đăng ký source type và hỗ trợ giao diện. Nếu cần detector, thiết kế điều kiện và routing ở bước sau | Kiểm nguồn, thời gian, provenance, giới hạn kích thước và lỗi dòng. Chứng minh import độc lập trước khi đo khả năng phát hiện |
| Giữ một trường mới để lọc rất thường xuyên | Thêm trường normalized. Nếu cần chỉ mục SQL, đổi `db/models.py`, `db/migrations.py`, phần ghi trong `main.py` và backfill dữ liệu cũ. Cập nhật serializer và scope nếu API nhận bộ lọc mới | Test cả DB mới và DB cũ. So một hàng đã nhập trước thay đổi với một hàng mới. Đo truy vấn trên PostgreSQL nếu dùng kết quả hiệu năng cho sản phẩm |
| Upload file lớn thường xuyên | Kiểm dòng nào đang đọc cả tệp/cả mảng, trần Streamlit và hai trần backend. Lựa chọn chia theo record hoặc thiết kế parser đọc tuần tự. Giữ hash, record_index và rollback lỗi | Đo peak memory, thời gian preview/lưu và số record trên tệp thực tế. Bài kiểm tra dung lượng cần nêu định dạng và số byte |

**Ví dụ yêu cầu hoàn chỉnh cho một bản sửa intake.** “File có 120 Windows events, 117 Sysmon và 3 event từ provider khác. Sau preview phải thấy 120 event kèm hai bộ đếm. Record 45 phải giữ EventRecordID và UtcTime khớp nguồn. Upload lần hai có `reuse_existing=true` không thêm hàng. Nếu dòng 87 sai kiểu, báo vị trí và DB không giữ 86 dòng trước.” Tiêu chí cụ thể như vậy giúp phát hiện lỗi dù thông báo UI vẫn báo “đã nhận file”.

### 11.2. Muốn thêm luật, cải thiện recall hoặc giảm false positive

1. **Viết giả thuyết thành điều kiện kiểm được.** Ghi loại nguồn, trường bắt buộc, cửa sổ giờ/khóa nhóm, cách xử lý thiếu dữ liệu và một tình huống lành tính có cùng bề ngoài. Kiểm raw → normalized có giữ đủ các trường trước khi sửa luật.
2. **Chọn đúng lớp.** Luật trên một event thêm vào `tools/detection.py`. Tín hiệu cần thống kê nhiều event có thể cần phép tính ở `tools/shared.py` rồi dùng kết quả trong detector. Liên hệ giữa event/tiến trình thuộc `tools/correlation.py`. Tạo `rule_id` ổn định, evidence IDs, classification, confidence và limitations có căn cứ.
3. **Xem hậu quả hành vi.** Nếu thêm luật persistence vào chuỗi `if/elif`, vị trí nhánh quyết định event nào còn vào `registry_change`. Nếu một event cần ra hai finding độc lập, cần sửa hợp đồng và kỳ vọng chấm, thay vì chỉ đổi thứ tự. Nếu luật mạng dùng đếm tần suất, phải báo rõ grouping và phạm vi lấy mẫu.
4. **Định nghĩa cách sử dụng kết quả.** Nếu có mức/điều kiện ưu tiên riêng sửa `services/risk.py`, cập nhật phiên bản rubric khi ý nghĩa thay đổi. Ghi câu verify cụ thể trong `services/recommendations.py`. Khi có căn cứ kỹ thuật ATT&CK cần thêm vào corpus thì ghi đúng ID, nguồn, thời điểm review. Một kỹ thuật mới trong corpus không làm số liệu detection thay đổi.
5. **Kiểm tra hồi quy.** Thêm ca dương, ca âm gần giống, ca thiếu trường, bản ghi ở biên thời gian và nếu liên quan thì ca hai process khác GUID. Đặt nhãn trước khi chạy. Chạy `test_quality`, `test_multisource`, `test_case_library` và evaluation. So sự thay đổi trên cả benign/negative. Đừng điều chỉnh ngưỡng chỉ để một tệp có tên “C2” cho ra finding.
6. **Nếu thay ngưỡng có sẵn.** `BEACON_MIN_CONNECTIONS` và `BEACON_MAX_CV` đổi qua env, tạo lại API rồi chạy lại đúng scope. Chẳng hạn hạ min từ 6 còn 5 khiến ca `short-series` có thể bắt đầu khớp. Báo cáo kèm ngưỡng, record cap và phiên bản. Với `long_dns_label`, ngưỡng 40 là hằng trong mã detector, chưa có biến cấu hình tương ứng.

### 11.3. Muốn thay đổi tương quan, agent hoặc cách đưa biện pháp

| Yêu cầu | Nơi thay đổi và điểm cần giữ |
|---|---|
| Tăng cửa sổ trùng giờ hoặc xử lý NAT | Cửa sổ 2 giây xuất hiện ở hai phép nối, cảnh báo network windows và script kiểm APT29. Cần thống nhất cách cấu hình và cập nhật test biên. Nếu bổ sung mapping NAT, lưu căn cứ/time range và phân biệt “khớp trực tiếp” với “khớp sau chuyển đổi”. Tăng cửa sổ kéo thêm ứng viên trùng tình cờ |
| Lấy mẫu phần cuối hoặc chia đều toàn ngày | Sửa `SharedTools.events`. Trả chiến lược và số lượng từng nguồn trong `coverage`. Giữ thứ tự có thể tái lập khi cùng timestamp. So recall cho ca diễn ra đầu/cuối và tác động tới chu kỳ theo khoảng cách giữa các event |
| Dùng thêm ngữ cảnh cho specialist | Chỉnh `prioritized_events` và `_compact` ở `agents/specialists.py`. Đo số token và đúng bằng chứng model nhìn thấy. Mở lại kiểm thử provider cho cả ID trực tiếp và ID trong thống kê |
| Thêm một công cụ chỉ đọc | Khai báo tên/argument cho provider, đăng ký dispatch/allowlist ở SharedTools, gắn scope hiện hành và budget, giới hạn kết quả và ghi trace. Test yêu cầu trỏ ngoài dataset, timeout, hủy và tham chiếu không hợp lệ |
| Thêm provider | Sửa danh sách mode trong schema và logic tạo job, map cấu hình key/model/URL, adapter output format, diagnostics, specialist/response và nhãn UI. Thử fake provider trước, sau đó smoke trên dữ liệu mô phỏng để xác nhận provider thực sự chấp nhận schema |
| Thêm agent mới | Có tên/loại state nếu cần, thêm node/cạnh vào `services/workflow.py` và điều kiện tại supervisor. Quy định nguồn cần có, công cụ được cấp, nơi ghi kết quả và lỗi cục bộ. Viết ca node phải được bỏ qua khi thiếu nguồn |
| Muốn đề xuất rõ hơn, một lần cho cả job | Hành động tiêu chuẩn và tiêu chí kiểm ở `recommendations.py`. Context/prompt/validator và fallback ở `response_agent.py`, `schemas/domain.py`. Render cả UI lẫn Markdown. Kiểm trên ca risk thấp, high, không có finding nhưng có event, rỗng, và provider lỗi |
| Sửa nội dung “không đủ bằng chứng” | Truy xem chuỗi phát từ route, specialist, response agent hay UI dịch thông báo. Thay đúng chỗ và giữ phân biệt scope rỗng, không khớp luật, provider lỗi, hết budget. Một chữ “an toàn” cho cả bốn sẽ làm sai ý nghĩa |

### 11.4. Muốn sửa giao diện, biểu đồ, cảnh báo hoặc cấu trúc dự án

| Mong muốn | Chỗ sửa đầu tiên | Kiểm lại qua luồng bình thường |
|---|---|---|
| Trang nhập ít chữ, dễ nhìn nguồn lỗi | `frontend/import_ui.py` cho state/label, `style.css` cho bố cục. Giữ tên tệp, nguồn, số bản ghi, UTC, lỗi từng hàng và biên nhận | Chọn hai tệp, một đúng một sai, sửa nguồn/mapping, lưu tệp hợp lệ, chọn lại đúng file xem dùng lại, vào trang phân tích đúng dataset |
| Thêm số liệu/biểu đồ Tổng quan | `services/overview.py` tạo aggregate nếu chưa có API field, `frontend/overview_ui.py` render, CSS/theme kiểm độ tương phản | Kiểm DB trống, một record, log cũ cách hiện tại nhiều năm, hai nguồn lệch thời gian và khung giờ có giây thập phân |
| Đổi timeline kết quả và bảng raw | `frontend/app.py`, giữ chuyển timestamps ISO với độ chính xác hỗn hợp sang UTC | Mở `test_frontend_timeline.py` và thử tệp có `Z`, `+07:00`, giây nguyên cùng microsecond |
| Nới giới hạn chọn input | Giới hạn 50 tệp/lượt nhập ở UI khác giới hạn 20 dataset/job của schema. Còn có giới hạn query/list, UI multiselect, request validation và context model | Nhập nhiều tệp qua nhiều lượt phải còn tìm lại được ID. Job phải báo rõ phạm vi/coverage và không tạo sai scope |
| Thay điều kiện sinh alert | Ngưỡng cấu hình, `services/investigations.py` khi lưu job và `risk.py` nếu đổi rubric | Test có finding nhưng thiếu một ngưỡng, có nhiều finding lệch severity/confidence, một alert mỗi job và lịch sử sau review |
| Thêm field trong báo cáo | Tạo trường trong result khi chạy job, thêm schema nếu top-level, cập nhật renderer `services/reports.py` và tab tương ứng trong UI | Thử JSON và Markdown với cả job cũ lưu trước thay đổi lẫn job mới. Dùng mặc định khi trường chưa có ở dữ liệu cũ |
| Sắp xếp lại thư mục | Kiểm build context/COPY trong hai Dockerfile, import Python, `verification/scripts/paths.py` và `scripts/__init__.py`, `pytest.ini`, Compose và links tương đối trong docs | Build riêng `product/`, chạy pytest từ verification, chạy preview → upload → điều tra có bằng chứng, xem UI và xuất report |
| Muốn build sạch và tự nhập tay | Dùng product Compose ở mục 8 và chọn đúng môi trường. Tệp nằm trong `testcase/` không tự xuất hiện trong DB | `/health` xác nhận product. `GET /datasets` phản ánh lịch sử thật của volume. Dùng kho kiểm thử riêng để thử seed |

### 11.5. Thêm tri thức và thay đổi retrieval

Để thêm tài liệu nội bộ, khai báo source và parser, xác nhận quyền dùng, pin lock, chạy dry-run, ingest rồi kiểm phiên bản mới qua search/documents. Khi upstream rút tài liệu, bỏ nguồn khỏi manifest mới và kiểm lại membership ở cả hai snapshot. Đổi encoder, pooling, tokenizer hay cách tạo embedding text yêu cầu chữ ký mới và build lại collection. Giữ snapshot cũ trong thời gian còn job cần sử dụng. Với thay đổi bộ xếp hạng, khóa nhãn trước, so trên cùng corpus, công bố cả no-answer và độ trễ; dùng rubric người duyệt cho kết luận về chất lượng nhận định. [Quy trình đã diễn tập](RAG_RUNBOOK.md)

<a id="gioi-han"></a>

## 12. Giới hạn khoa học và cách trình bày khi bảo vệ

### 12.1. Có thể khẳng định đến đâu?

| Kết luận | Điều kiện để phát biểu chính xác |
|---|---|
| “Hệ thống nhập được tệp này” | Preview đếm hợp lý, upload trả dataset ID, truy ra được ít nhất một raw record. Nếu tuyên bố nhập đủ, so số hàng/giờ/hash với nguồn độc lập |
| “Phát hiện có thay đổi cấu hình tự chạy” | Chỉ đúng khi ID sự kiện, thao tác ghi và đường dẫn đã đối chiếu phù hợp luật. Để nói chương trình tự chạy thật cần event thực thi hoặc bằng chứng tương ứng |
| “Có chuỗi liên lạc đều” | Nêu nguồn, khóa nhóm, n, thời gian quan sát và CV. Để nói độc hại cần thêm nghiệp vụ/tình báo đã xác minh, ngữ cảnh tiến trình và điều tra nội dung phù hợp |
| “Có đối chiếu endpoint với mạng” | Báo ID hai phía, năm trường, chênh giờ và số ứng viên. Nếu chỉ có host–IP và khoảng giờ, phải diễn đạt ở mức giả thuyết |
| “AI góp phần xử lý sự cố” | Nêu vai trò, mode/model, assessment đã hoàn tất, nguồn của kế hoạch, một lời giải thích gắn ID và tiêu chí người trực phải kiểm. Đổi sang fallback thì ghi nguồn cục bộ |
| “Đồ án hoạt động ổn trên dữ liệu kiểm” | Báo rõ 115 test, 17 ca × 3 chiến lược, đơn vị chấm và môi trường. Muốn tuyên bố tổng quát về recall, nhận định AI hoặc triển khai ngoài thực tế cần bộ nhãn/đo độc lập tương ứng |

### 12.2. Những câu hội đồng dễ hỏi

**Tại sao gọi là multi-agent khi offline vẫn chạy được?** Đồ thị chia trách nhiệm theo vai trò điều phối, hai chuyên gia, tương quan, xác minh và đề xuất. Các dữ kiện có thể đo dùng thuật toán Python. Offline giữ quy trình đó để tái lập. Online thêm diễn giải ngôn ngữ và kế hoạch dựa trên evidence. Muốn chứng minh đa tác tử có lợi, phải so phần diễn giải/đề xuất với baseline cùng điều kiện.

**Tại sao chọn cả Sysmon và Zeek?** Sysmon cho tiến trình, đường dẫn và biến đổi trên endpoint. Zeek quan sát từ cảm biến mạng. Một bên có thể liên hệ hoạt động với process, bên kia xác nhận một flow thực sự đi qua vị trí thu. Cả hai còn phụ thuộc cấu hình thu, thời gian, vị trí và độ đầy đủ của bản ghi.

**ATT&CK được dùng như thế nào?** Năm candidate của các luật và đường lookup cũ tiếp tục dùng corpus curated. Kho mở rộng nhập object và mitigation từ STIX đã pin để analyst tra cứu và agent nhận nguồn trước generation. Detector vẫn tự tính CV, dùng ngưỡng số kết nối, chiều dài nhãn và rubric triage của đồ án. Mã candidate không xác nhận mục đích độc hại của một sự kiện.

**Vì sao không gộp Sysmon với Zeek theo IP và khoảng giờ cho nhanh?** Một máy có thể có nhiều process kết nối cùng IP. Một IP còn có thể đổi chủ hoặc bị NAT. Khớp đủ năm trường, UTC và GUID giảm các liên hệ trùng ngẫu nhiên. Chế độ giả thuyết vẫn giữ quan sát yếu có ích cho analyst, đồng thời ghi rõ giới hạn.

**Một counterexample quan trọng của chính dự án là gì?** Hai nguồn APT29 có nhiều event trùng tuple nhưng cửa sổ UTC của cùng thư mục ngày lại rời nhau. Trên bộ mô phỏng 18.997 record, có 99 cặp quan sát kết nối được ghép trong mẫu đầu vào nhưng không có finding C2. Hai kết quả cho thấy nhập được dữ liệu, ghép được kết nối và phát hiện được C2 là ba phép kiểm độc lập.

**Một hướng cải thiện có thể đo được là gì?** Ví dụ so chính sách lấy mẫu đầu kỳ với phương án lấy theo các cửa sổ thời gian trên cùng bộ ca có nhãn đầu/giữa/cuối. Giữ các luật, scope, max_records và môi trường giống nhau. Đo riêng recall ở mức rule và mức event, độ đầy đủ evidence, thời gian và số token. Từ đó mới có cơ sở kết luận thay đổi cải thiện điều gì và tốn chi phí bao nhiêu.

**Đọc đúng kết quả RAG.** Recall@5 tính trên document ID có nhãn; precision dùng mẫu số 5 cố định sau dedup. Một cited ref hợp lệ biểu thị model đã nhận đoạn đó. Entailment và độ thích hợp của hành động cần người đọc so với nguồn/evidence. Đặc biệt, một câu hỏi về sự cố riêng của người dùng có thể trùng từ với corpus và trả hit dù kho không có câu trả lời cho sự cố ấy. Báo rõ tỷ lệ abstain, cold load, trường hợp fallback và số ca hoàn tất trước khi so sánh các mode.

### 12.3. Hồ sơ cần lưu cùng một con số trong tiểu luận

- **Đầu vào** gồm nguồn gốc, loại thật/mô phỏng, file và SHA-256, số bản ghi mỗi nguồn, thời gian UTC, cách định nhãn và nơi giữ bản gốc.
- **Thí nghiệm** gồm phiên bản mã hoặc commit kèm ghi nhận thay đổi local, cấu hình không chứa bí mật, DB, mode/model/strategy, ngưỡng luật, cách lấy mẫu và ID cuộc điều tra.
- **Kết quả** gồm tổng nhập, tổng trong scope, tổng được xét, số finding theo rule, số loại/cặp quan hệ, ít nhất một mã evidence có thể đối chứng, trạng thái AI và nguồn đề xuất.
- **Diễn giải** gồm giả thuyết, khả năng lành tính, giới hạn thu thập/lấy mẫu, biện pháp có điều kiện, người xác minh và phép đo để đánh giá sau xử lý.

**Nguồn đọc tiếp.** Microsoft mô tả sự kiện và đặc tính của Sysmon. Tài liệu Zeek giải thích sự liên hệ giữa conn, HTTP, DNS và các stream khác. MITRE mô tả các kỹ thuật được dùng để gắn nhãn candidate. Các file nguồn và báo cáo nội bộ ở những chương trước là căn cứ cho điều kiện luật và số đo riêng của đồ án. [Microsoft Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon) · [Zeek logs](https://docs.zeek.org/en/current/tutorial/logs.html) · [Run Keys / Startup Folder](https://attack.mitre.org/techniques/T1547/001/) · [Scheduled Task](https://attack.mitre.org/techniques/T1053/005/) · [Windows Service](https://attack.mitre.org/techniques/T1543/003/) · [Web Protocols](https://attack.mitre.org/techniques/T1071/001/) · [DNS](https://attack.mitre.org/techniques/T1071/004/)
