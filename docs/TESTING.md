# Chiến lược và Hạ tầng Kiểm thử NEA - Testing Strategy

Tài liệu này mô tả cấu trúc kiểm thử chuẩn được thiết lập từ Phase 0 để bảo đảm mọi thay đổi mã nguồn đều đi kèm bằng chứng kiểm chứng thực tế.

---

## 1. Cấu trúc và Phân loại Kiểm thử

Hạ tầng kiểm thử sử dụng `pytest`, `pytest-asyncio`, `ruff` và `mypy` cấu hình tập trung trong [pyproject.toml](../pyproject.toml), chia thành bốn nhóm thư mục dưới `tests/`:

- `tests/unit/`: Kiểm thử đơn vị cô lập cho cấu hình, exceptions, redaction, vault, policy, Skill Manifest và các bộ tính toán mạng.
- `tests/integration/`: Kiểm thử tương tác giữa ORM models, Alembic migrations, SQLite constraints và Audit Log.
- `tests/simulation/`: Kiểm thử kịch bản đa hãng trên môi trường lab GNS3 hoặc EVE-NG từ giai đoạn tích hợp lab trở đi.
- `tests/physical_device/`: Bộ kiểm thử có cổng chặn an toàn, chỉ chạy khi có phần cứng thật và được người dùng cho phép rõ ràng phạm vi.

Các pytest marker được khai báo sẵn gồm `unit`, `integration`, `security`, `simulation` và `physical_device`.

---

## 2. Lệnh Kiểm thử và Kiểm tra Tĩnh tại Phase 0

Chạy toàn bộ từ thư mục gốc repository bằng môi trường ảo `.venv`:

```powershell
.venv\Scripts\python.exe -m pytest -v
.venv\Scripts\python.exe -m ruff check .
.venv\Scripts\python.exe -m mypy configs core database security tests
```

Kiểm tra migration thủ công trên một tệp SQLite tạm:

```powershell
$env:NEA_DATABASE_URL = "sqlite:///.runtime/test_check.db"
.venv\Scripts\python.exe -m alembic upgrade head
```

---

## 3. Quy tắc Xác minh Theo Nhãn

- Chỉ gắn nhãn `UNIT_VERIFIED` cho module khi cả happy path lẫn failure/boundary path đều vượt qua unit test với mock I/O phù hợp.
- Chỉ gắn nhãn `OFFLINE_INTEGRATION_VERIFIED` khi đã kiểm thử liên kết thực giữa nhiều lớp như Alembic + SQLite + Repository + Audit Log hoặc giữa nhiều module nghiệp vụ với mock device.
- Chỉ gắn nhãn `SIMULATOR_VERIFIED` khi đã chạy thành công trên GNS3 hoặc EVE-NG.
- Tuyệt đối không gắn nhãn `PHYSICAL_DEVICE_VERIFIED` từ kết quả mock hay simulator.

---

## 4. Thư viện 47 Kịch bản Giả lập Offline

Bộ kịch bản tại `ai/training/catalog.py` gồm 47 tình huống thuộc 7 nhóm (`switching`, `routing`, `firewall`, `wireless`, `wan_sdwan`, `multi_vendor`, `infrastructure`) trải đều trên cả 10 hãng. Agent nhận đầu vào ẩn nguyên nhân gốc (`ScenarioAgentInput`), chẩn đoán từ telemetry mô phỏng, tra cứu sổ tay chính hãng và được chấm độc lập 7 trục trước khi lưu Workflow Memory ở trạng thái `SIMULATED`.

```powershell
.venv\Scripts\nea.exe train --all --no-record
```

Toàn bộ kết quả từ lệnh trên mang nhãn `OFFLINE_INTEGRATION_VERIFIED` và không thay thế cho `SIMULATOR_VERIFIED` hay `PHYSICAL_DEVICE_VERIFIED`.
