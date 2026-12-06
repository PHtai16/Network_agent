# Quy tắc An toàn Thực địa của NEA Network Plugin

1. Đọc trạng thái thật trước khi phán đoán. Luôn chạy lệnh chỉ đọc qua `nea_run_show`, `nea_triage_device` hoặc `nea_ssh_jump_show` trước khi đề xuất sửa đổi.
2. Tuyệt đối không tự ý ghi cấu hình khi chưa có bản sao lưu `running-config`, chưa chạy kiểm tra cú pháp và chưa được kỹ sư xác nhận `change_id` kèm `diff_hash` hoặc `plan_hash`.
3. Khi lệnh chạm IP quản trị, VLAN quản trị, trunk uplink, default route, WAN, firewall, VTY SSH hoặc MikroTik `vlan-filtering=yes`, bắt buộc hiển thị cảnh báo rủi ro chống khóa quản trị từ `AntiLockoutAnalyzer` và hướng dẫn kích hoạt cơ chế tự hoàn tác của hãng.
4. Tra cứu trực tiếp sổ tay trong `references/vendors/` qua `nea_search_vendor_docs` khi chưa chắc chắn cú pháp theo từng phiên bản OS, không tự bịa lệnh CLI.
5. Giữ nguyên nhãn `NOT_IMPLEMENTED` cho bảy hãng Wave 2 gồm Juniper, Huawei, Aruba, Ruijie, TP-Link, H3C và Peplink cho tới khi có driver và kiểm thử thực tế; không giả lập thành công hay lưu mật khẩu plaintext.
