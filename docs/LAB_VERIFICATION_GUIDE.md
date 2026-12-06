# Hướng dẫn Dựng Lab Kiểm chứng Thật cho NEA V2

Mọi bài test tự động mặc định trong kho mã chỉ chứng minh được mức `OFFLINE_INTEGRATION_VERIFIED`. Để đạt nhãn `SIMULATOR_VERIFIED` trước khi cắm vào hạ tầng thật, có thể dựng nhanh phòng lab ảo theo hai cách dưới đây.

## 1. Dựng nhanh MikroTik CHR trong 5 phút trên Windows

1. Tải ảnh đĩa CHR VHDX cho Hyper-V hoặc VMDK cho VMware tại trang tải MikroTik chính thức.
2. Tạo máy ảo 1 vCPU, 256 MB RAM, gắn tối thiểu 2 card mạng gồm một card Host-Only hoặc Bridged nối laptop và một card Internal nối VLAN test.
3. Đăng nhập console ảo mặc định `admin` không mật khẩu, đặt mật khẩu quản trị và kiểm tra IP trên `ether1`:

```mikrotik
/user/set admin password="<MAT_KHAU_LAB_CUA_BAN>"
/ip/address/print
```

4. Khai báo vào NEA và lưu mật khẩu vào Windows Credential Vault:

```powershell
.venv\Scripts\nea.exe devices add --name lab-chr --vendor mikrotik --host 192.168.56.101 --username admin
.venv\Scripts\nea.exe devices set-password --name lab-chr
```

## 2. Dựng Lab Cisco IOS-XE / FortiGate trên EVE-NG hoặc GNS3

1. Mở topo gồm `CORE-SW`, `FLOOR2-SW` và `FW-EDGE` kết nối tới Cloud Bridge về máy Windows.
2. Mở SSH trên cả ba thiết bị hoặc gắn Serial Console COM ảo bằng `com0com` / named pipe.
3. Đăng ký từng thiết bị bằng `nea devices add` rồi `nea devices set-password` để giữ mật khẩu trong Vault thay vì lưu plaintext.

## 3. Hai Kịch bản Smoke Test Bắt buộc

### Smoke Test Kịch bản 1 - Tìm lỗi sự cố thật
1. Chạy `.venv\Scripts\nea.exe triage --device lab-chr` hoặc cắm cáp COM và chạy `.venv\Scripts\nea.exe triage --com COM3`.
2. Xác nhận NEA đọc được output không bị kẹt phân trang `--More--`, trích đúng IP láng giềng và xuất tệp Markdown trong `.runtime/triage/` không lộ mật khẩu.
3. Mở Antigravity và gọi `nea_ssh_jump_show` từ Core sang switch tầng để xác minh jump thành công và thoát về dấu nhắc Core sạch sẽ.

### Smoke Test Kịch bản 2 - Đẩy cấu hình có kiểm duyệt 1 bước
1. Chạy `.venv\Scripts\nea.exe deploy --plan examples\multi_floor_camera\manifest.yaml --dry-run` để kiểm tra cú pháp và cảnh báo `AntiLockoutAnalyzer`.
2. Khi chạy thật, kiểm tra bản sao lưu tự động sinh ra trong `.runtime\backups\field\`, diff SHA-256 khớp và lệnh `verify_commands` chạy đạt sau khi đẩy.
3. Chỉ sau khi hoàn tất cả hai bước trên cùng bằng chứng output thật mới nâng trạng thái hãng tương ứng lên `SIMULATOR_VERIFIED` trong [docs/PROGRESS_V2.md](PROGRESS_V2.md).
