# Tổng hợp vấn đề đã phát hiện & Phân công xử lý (`general_MalAna`)

Tài liệu này tổng hợp các lỗi và thiếu sót đã kiểm tra trực tiếp trong mã nguồn `general_MalAna`, kèm phân công cho các subagent xử lý. (Các trao đổi mở rộng như MCP hay auto-screenshot chu kỳ tạm gác lại theo yêu cầu.)

---

## A. Danh sách vấn đề đã phát hiện

### 1. Lỗi logic & An toàn (Code Bugs)
1. **`core/bridge.py` — Lỗi đường dẫn tương đối khi gọi `detonate`**:
   - `cli.py` kiểm tra `os.path.isfile(args.sample)` theo thư mục gốc, nhưng `AgentPipelineBridge.detonate()` chạy `mal.py` với `cwd=self.pipeline_dir` (`pipeline/`). Nếu truyền `sample_path` tương đối (khi `guest_sample=False`), `mal.py` sẽ không tìm thấy file.
   - **Cách sửa**: Chuẩn hóa `os.path.abspath(sample_path)` trước khi truyền vào `mal.py`.
2. **`core/safety.py` — `is_allowed_artifact()` bỏ qua `max_mb`**:
   - Hàm `is_allowed_artifact(filename, allow_exts, max_mb=64)` có tham số `max_mb` nhưng chỉ kiểm tra phần mở rộng (`ext`), không kiểm tra kích thước file.
   - **Cách sửa**: Bổ sung tham số tùy chọn `size_bytes=None` (và tự đọc `os.path.getsize(filename)` nếu `filename` là file tồn tại trên đĩa) để thực sự chặn file vượt quá `max_mb * 1024 * 1024`.
3. **`core/vm_manager.py` — `is_running()` dễ sai khi `vmx` là đường dẫn tương đối**:
   - `vmrun list` trả về đường dẫn tuyệt đối, nhưng `is_running()` so sánh trực tiếp `vmx` chưa qua `os.path.abspath(vmx)`.
   - **Cách sửa**: Chuẩn hóa `os.path.abspath(vmx)` trước khi so sánh `os.path.normcase(...)`.
4. **`cli.py` — Thoát im lặng khi thiếu subcommand**:
   - Chạy `python cli.py vm` hoặc `python cli.py bridge` không kèm action (`list`, `check`, ...) hiện thoát với exit code `0` mà không in hướng dẫn.
   - **Cách sửa**: In help của subparser tương ứng và `sys.exit(1)`.

### 2. Thiếu sót tích hợp & Chất lượng phân tích
5. **`IOCExtractor` chưa được nối vào luồng `scan` và `reporter.py`**:
   - `modules/intelligence/ioc_extractor.py` chưa được gọi trong `PEAnalyzer` hoặc `cli.py scan`, nên phần `## Indicators of Compromise (IOCs)` trong `modules/reporting/reporter.py` không có dữ liệu.
   - **Cách sửa**: Trích xuất chuỗi ASCII/UTF-16LE an toàn trong `PEAnalyzer`, chạy `IOCExtractor.extract_from_text(...)` để điền `results["iocs"]`, và để `build_markdown_report(meta, iocs=None)` tự fallback sang `meta.get("iocs")`.
6. **`modules/intelligence/yara_generator.py` — Rule YARA bị dư biến `$mz` và quá lỏng**:
   - Khi mẫu chỉ có các section chuẩn (`.text`, `.data`, `.rdata`), `$mz = "MZ"` được khai báo trong `strings:` nhưng không dùng trong `condition:`, và điều kiện chỉ dựa vào `uint16(0) == 0x5A4D` + `filesize`.
   - **Cách sửa**: Chỉ khai báo `$mz` nếu dùng hoặc thay bằng các chuỗi/API đáng ngờ lấy từ `capabilities` / `iocs` (nếu có) để rule chặt chẽ hơn và không còn unused string.
7. **Chưa có bộ unit test tự động (`tests/`)**:
   - Chưa có test kiểm tra hồi quy cho `PEAnalyzer`, `IOCExtractor`, `yara_generator`, `safety.py`, `VMManager`, `AgentPipelineBridge`.

### 3. Thiếu sót cấu hình môi trường (Cần người dùng tự điền theo máy)
8. **Chưa có `config/config.json` và `pipeline/host/config.json`**:
   - Hiện mới có `*.example.json` (và `config/config.example.json` đang chứa đường dẫn `.vmx` mẫu của tác giả). Cần copy sang `config.json` và điền đường dẫn `.vmx`, `vmrun.exe`, `clean_snapshot` thực tế trên máy.
9. **Chưa có `pipeline/vendor/fakenet3.5.zip`**:
   - Cần tự tải FakeNet-NG đặt vào `pipeline/vendor/` nếu dùng `--mode full`.
10. **`.agents/skills/malware-analysis-ida-bridge/SKILL.md`**:
    - Vẫn chứa đường dẫn máy cũ (`C:\Users\ZenixLapiditoptop\...`) và mật khẩu mẫu.

---

## B. Phân công cho các Subagent

| Subagent | Phạm vi file sở hữu | Nhiệm vụ chính |
| :--- | :--- | :--- |
| **Subagent 1 (`Core & CLI Fixer`)** | `core/bridge.py`, `core/safety.py`, `core/vm_manager.py`, `cli.py` | Sửa `abspath` trong `bridge.detonate` và `vm_manager.is_running`; thực thi check `max_mb` trong `is_allowed_artifact`; xử lý thiếu subcommand trong `cli.py`. |
| **Subagent 2 (`Static & Intel Fixer`)** | `modules/static/pe_analyzer.py`, `modules/intelligence/yara_generator.py`, `modules/reporting/reporter.py` | Trích xuất strings & nối `IOCExtractor` vào `PEAnalyzer` + `reporter.py`; sửa unused string `$mz` và làm giàu rule trong `yara_generator.py`. |
| **Subagent 3 (`Test & Verification`)** | `tests/` (tạo mới) | Viết unit test bằng `unittest` cho `core/` và `modules/`, chạy kiểm thử toàn bộ sau khi Subagent 1 & 2 hoàn tất. |
