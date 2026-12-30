# Chạy thử và kiểm chứng

Chạy mọi lệnh từ thư mục gốc của repo, sau khi đã `pip install -r artifact/requirements.txt`.

| Tệp | Dùng để |
| --- | --- |
| `run_example.py` | Chạy FADE trên một dự án (khoảng 1 phút, cần mạng) |
| `verify_numbers.py` | Tính lại các số chính của báo cáo từ `dataset/` (vài giây) |
| [REPRODUCE.md](REPRODUCE.md) | Hướng dẫn chạy lại toàn bộ thí nghiệm, và mỗi bảng, mỗi hình lấy từ tệp nào |
| `link_dataset.py` | Chép dữ liệu từ `dataset/` vào nơi các script trong `code/` đọc |
| `requirements.txt` | Các thư viện Python cần cài |
| `CHECKSUMS.sha256` | Mã băm của mọi tệp, để kiểm tra tệp còn nguyên vẹn |
| [figures/](figures/) | Hình của báo cáo ở dạng PDF |
