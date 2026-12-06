---
name: nea-backup-audit
description: Sao lưu cấu hình hàng loạt, đối chiếu diff SHA-256 theo thời gian và rà soát lỗ hổng quản trị cơ bản.
---

# Quy trình Sao lưu và Rà soát Cấu hình

## Bước 1. Liệt kê thiết bị và sao lưu sạch bí mật
- Gọi `nea_list_devices` để rà soát danh sách thiết bị đang quản lý trong `.runtime/devices.yaml`.
- Thực thi `nea_backup_config` cho từng thiết bị cần kiểm tra; mọi mật khẩu, enable secret và chuỗi SNMP tự động che bởi `SecretRedactor` kèm mã kiểm toàn vẹn SHA-256.

## Bước 2. So sánh sai khác và kiểm tra bề mặt quản trị
- Gọi `nea_list_backups` và `nea_diff_configs` để đối chiếu bản sao lưu mới với mốc chuẩn trước đó.
- Ghi nhận các điểm rủi ro phổ biến như Telnet hoặc HTTP còn mở, thiếu NTP/Syslog hoặc VLAN native mặc định chưa tách, rồi báo cáo ngắn gọn cho kỹ sư quyết định bước xử lý kế tiếp.
