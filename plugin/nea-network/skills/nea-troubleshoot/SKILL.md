---
name: nea-troubleshoot
description: Chẩn đoán sự cố mạng theo bằng chứng thực tế qua Serial Console, SSH trực tiếp và SSH Jump nhiều tầng từ lớp L1 tới L4.
---

# Quy trình Điều tra Sự cố Mạng Thực địa

> Lưu ý V3.0: quy trình điều tra tổng quát 7 bước theo bằng chứng cho cả Antigravity và Claude Code hiện chuẩn hóa tại `plugin/nea-network/skills/network-troubleshooting/SKILL.md`. Skill `nea-troubleshoot` được giữ lại để tương thích ngược.

## Bước 1. Khám phá điểm vào và dò cổng COM
- Nếu kỹ sư đang cắm cáp Console USB-to-Serial, gọi `nea_list_com_ports` trước để xác định cổng COM khả dụng và cảnh báo ngay nếu PuTTY hay Tera Term đang khóa cổng.
- Nếu kết nối qua SSH, gọi `nea_list_devices` để lấy metadata và khóa Vault thiết bị đầu vào.

## Bước 2. Thu thập dữ liệu L1 tới L4 chỉ đọc
- Chạy `nea_triage_device` trên Core hoặc thiết bị cửa ngõ trước, kết hợp `nea_search_vendor_docs` nếu cần bổ sung lệnh chẩn đoán chuyên biệt theo hãng.
- Bám sát output thật từ các nhóm lệnh L1 phần cứng và PoE, L2 bảng MAC, STP và CDP/LLDP neighbor, L3 ARP, bảng định tuyến, PPPoE và NAT/ACL.

## Bước 3. Kiểm tra chéo thiết bị tầng dưới
- Từ danh sách IP neighbor thu được, dùng `nea_run_show` trực tiếp qua SSH nếu laptop thông mạng quản trị, hoặc dùng `nea_ssh_jump_show` để nhảy SSH ngay từ phiên CLI đang mở trên Core.
- Nếu uplink mất kết nối hoàn toàn khiến không nhảy SSH sang được, chỉ rõ cổng vật lý hoặc hướng lỗi trên Core và hướng dẫn kỹ sư chuyển cáp Console sang đúng switch tầng nghi vấn.

## Bước 4. Kết luận rõ ràng
- Tách ba phần rạch ròi: nguyên nhân đã chứng minh kèm trích đoạn output, các giả thuyết chưa đủ bằng chứng, và bộ lệnh khắc phục cùng cách rollback an toàn.
- Nếu sự cố đáng ghi nhớ sau xử lý, đề xuất lưu qua `nea_save_field_note` đã tự động lọc bí mật.
