# Mã nguồn

Chạy script từ thư mục này, sau khi đã chạy `python -I artifact/link_dataset.py` ở thư mục gốc. Các lệnh cụ thể có
trong [artifact/REPRODUCE.md](../artifact/REPRODUCE.md).

| Đường dẫn | Nội dung |
| --- | --- |
| `oracles/fade/s07_fork_fix.py` | **Phần chính của FADE:** xác định fork và kiểm tra bản vá (bước 1 và 2) |
| `oracles/fade/s15_fad_db.py` | Tạo bản ghi OSV cho fork (bước 3) |
| `oracles/fade/s16_binary_scan.py`, `s17_binary_eval.py` | Quét binary và đánh giá kết quả quét (bước 4) |
| `scripts/`, `oracles/linesig_relaxed/` | Phương pháp so sánh LineSig và LineSig relaxed |
| `bench/evaluate.py` | Bộ đánh giá chung, có sẵn PaReco-style và ReDeBug |
| `bench/build_*.py` | Dựng các tập dữ liệu và fork nhân tạo |
| `bench/analyze.py`, `compare.py`, `late_analysis.py` | Khoảng tin cậy và kiểm định thống kê |
| `bench/s2/` | Bộ fork nhân tạo độc lập, phép thử bản vá bị mất, BlockScope |
| `bench/s4/` | Cho các phương pháp so sánh dùng bản vá do FADE chọn |
| `bench/shift/` | Vẽ Fig. 3 và Fig. 4 |

Mặc định `bench/evaluate.py` tắt bằng chứng lịch sử Git (`--mode content`), vì nhãn của tập dữ liệu được suy ra từ tag
phát hành. Dùng `--mode full` để bật.
