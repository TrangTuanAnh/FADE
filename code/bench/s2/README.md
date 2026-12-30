# Phép thử độ bền

Các phép thử của Bảng 7, viết sau khi FADE đã chốt. Kế hoạch ghi trước khi chạy nằm trong
[PROTOCOL_S2.md](PROTOCOL_S2.md).

| Tệp | Việc làm |
| --- | --- |
| `fetch_cache.py` | Tải lịch sử Git của các dự án gốc |
| `build_syn2.py`, `run_e1.sh` | Bộ fork nhân tạo độc lập và ba biến đổi: thêm dòng trống và chú thích, chuyển hàm sang tệp khác, đổi tên biến |
| `build_drop.py` | Fork đã nhận bản vá rồi làm mất, và nhóm đối chứng vẫn còn bản vá |
| `blockscope_eval.py` | Chạy BlockScope (cần tải mã nguồn riêng) |
| `aggregate_s2.py` | Tổng hợp kết quả |
| `identity_labels.py`, `eval_real.py`, `aggregate_real.py` | Gán nhãn fork thật bằng so khớp tệp và đánh giá, cần dữ liệu không công bố |
