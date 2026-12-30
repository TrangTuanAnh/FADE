# FADE

Tệp quan trọng nhất là `s07_fork_fix.py`. Các tệp khác chuẩn bị đầu vào hoặc dùng kết quả của nó.

| Bước trong báo cáo | Tệp | Việc làm |
| --- | --- | --- |
| 1 và 2 | `s07_fork_fix.py` | Xác định commit của fork và phiên bản gốc, chọn bản vá, kiểm tra lịch sử và nội dung mã, ra kết luận |
| 3 | `s15_fad_db.py` | Tạo bản ghi OSV mang tên của fork cho `govulncheck` |
| 4 | `s16_binary_scan.py`, `s17_binary_eval.py` | Quét binary phát hành và đánh giá kết quả quét |

**Khảo sát các mainnet Cosmos**

| Tệp | Việc làm |
| --- | --- |
| `s01_inventory.py`, `s02_refs.py` | Lập danh sách mainnet, tìm phiên bản của từng chain |
| `s03_gomod.py`, `s03b_deployed_gomod.py` | Lấy `go.mod` ở từng phiên bản |
| `s04_classify.py` | Tìm các thư viện bị thay bằng fork |
| `s05_advisories.py` | Tải advisory từ Go vulnerability database |
| `s06_version_match.py`, `s06b_summary.py` | So khớp theo số phiên bản, gồm cả cách của `govulncheck` |
| `s08_landscape.py`, `s09_deployed.py`, `s10_metrics.py`, `s13_exposure.py` | Phiên bản đang chạy và số liệu khảo sát |

**Phần dùng chung và đánh giá**

| Tệp | Việc làm |
| --- | --- |
| `common.py`, `gomod.py` | Đường dẫn, gọi Git, so sánh phiên bản Go, đọc `go.mod` |
| `s18_ablation.py`, `s20_silver.py` | Đánh giá trên fork thật và trên các bản phát hành trong lúc phát triển |

Chạy thử nhanh: `python -I artifact/run_example.py` ở thư mục gốc của repo.
