---
name: nea-configure
description: Thiết kế và đẩy cấu hình CLI chính xác theo từng hãng với sao lưu bắt buộc, phân tích chống tự khóa SSH và xác nhận một bước.
---

# Quy trình Cấu hình Động An toàn Một Bước

## Bước 1. Đọc hiện trạng và tra sổ tay hãng
- Gọi `nea_get_running_config` hoặc `nea_run_show` để nắm chính xác tên cổng, VLAN đang chạy và phiên bản OS.
- Gọi `nea_search_vendor_docs` theo đúng hãng và phiên bản trước khi sinh lệnh để tránh lỗi lệch đời OS như RouterOS v6 vs v7 hoặc IOS-XE 17 vs Catalyst cũ.

## Bước 2. Stage cấu hình và phân tích rủi ro
- Đẩy bộ lệnh dự kiến vào `nea_stage_config` nhằm kiểm tra cú pháp qua Driver Registry, tính `diff_hash` SHA-256 và lấy báo cáo `AntiLockoutAnalyzer`.
- Nếu `risk_level` ở mức `HIGH` hoặc `CRITICAL`, trình bày rõ cảnh báo chống tự khóa quản trị kèm cơ chế tự hoàn tác khuyến nghị như `reload in`, Safe Mode `Ctrl+X`, hoặc `config-transaction`.

## Bước 3. Chờ xác nhận và thực thi
- Không tự ý gọi `nea_apply_staged_config` khi người dùng chưa tạo mã duyệt ngoài luồng.
- Khi kỹ sư đồng ý, hướng dẫn họ chạy `.venv\Scripts\nea.exe approve --change <change_id> --hash <diff_hash>` ở cửa sổ CLI riêng để lấy `approval_id` và `approval_token` dùng một lần, rồi mới gọi `nea_apply_staged_config` với `run_backup=true` để hệ thống sao lưu trước khi đẩy và chạy lệnh xác minh sau cài đặt.
- Nếu kết nối mất giữa chừng hoặc cần hoàn tác, dùng `nea_rollback_or_guide` để lấy mã SHA-256 bản backup gần nhất và hướng dẫn khôi phục.
