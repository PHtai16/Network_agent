---
name: nea-multi-floor-deploy
description: Chuẩn bị bộ file cấu hình riêng từng thiết bị và triển khai mạng nhiều tầng cho Camera, NVR và Wi-Fi theo thứ tự DAG an toàn.
---

# Quy trình Triển khai Cấu hình Nhiều Tầng

## Bước 1. Thiết kế bộ file .cfg và Manifest YAML
- Đọc bảng phân hoạch IP/VLAN, tên thiết bị từng tầng và sơ đồ đấu nối.
- Sinh file `.cfg` riêng cho từng thiết bị kèm tên đúng, VLAN Camera/NVR/MGMT, cổng PoE và trunk uplink; tạo file `manifest.yaml` xác định `depends_on` từ tầng access xa nhất hướng về switch trung tâm.
- Tham khảo mẫu tại `examples/multi_floor_camera/manifest.yaml`.

## Bước 2. Bootstrap switch mới nếu chưa có SSH
- Với switch mới chưa mở quản trị từ xa, hướng dẫn cắm cáp COM và chạy `nea bootstrap --com COM3 --file <bootstrap.cfg>` để nạp IP quản trị và SSH ban đầu.

## Bước 3. Stage và đẩy hàng loạt theo DAG
- Gọi `nea_stage_batch_plan` trỏ tới `manifest.yaml` để kiểm cú pháp toàn bộ thiết bị, sắp xếp thứ tự DAG và nhận `plan_hash`. Có thể gọi `nea_execute_batch_plan` với `dry_run=true` ở chế độ chỉ đọc để kiểm tra toàn bộ kế hoạch.
- Khi đẩy cấu hình thật qua MCP, hiển thị bảng tóm tắt rủi ro từng tầng và hướng dẫn kỹ sư tự chạy `.venv\Scripts\nea.exe approve --plan <plan_id> --hash <plan_hash>` ở CLI riêng để lấy `approval_id` và `approval_token` dùng một lần trước khi gọi `nea_execute_batch_plan`. Hệ thống tự khóa các nhánh phụ thuộc phía sau nếu một switch tầng gặp lỗi.
- Khi cần bàn giao hồ sơ cuối cùng cho công trình, dùng `nea_export_report` cho project tương ứng hoặc chạy CLI offline `nea deploy --plan manifest.yaml` khi phòng server mất 4G.
