# Đánh giá

Chạy từ thư mục `code/`, sau `python -I artifact/link_dataset.py`. Thứ tự lệnh có trong
[REPRODUCE.md](../../artifact/REPRODUCE.md).

**Dựng dữ liệu**

| Tệp | Tập dữ liệu |
| --- | --- |
| `build_splits.py`, `build_devx.py` | `dev`, `gate`, `final` và `devx` |
| `build_synthetic.py` | Fork nhân tạo chỉ khác bản phát hành ở bản vá (`*_syn`) |
| `build_late.py`, `build_preintro.py` | Bản phát hành muộn hơn, và bản có trước khi lỗ hổng xuất hiện |

**Chạy và phân tích**

| Tệp | Việc làm |
| --- | --- |
| `evaluate.py` | Chạy một phương pháp trên một tập. Có sẵn PaReco-style và ReDeBug |
| `run_final.sh`, `run_final_ablation.sh`, `run_ablation.sh` | Bảng 5 và Bảng 6 |
| `run_late.sh`, `late_analysis.py` | Các bản phát hành muộn hơn (Bảng 7) |
| `run_timing.sh` | Đo thời gian chạy (Bảng 8) |
| `analyze.py`, `compare.py` | Khoảng tin cậy và kiểm định thống kê |
| `diagnose.py` | Xem lý do các mục sai hoặc chưa rõ, chỉ dùng trên tập phát triển |
| `realworld.py`, `v3_fork_fix.py` | Đánh giá trên fork thật, cần dữ liệu không công bố |

**Thư mục con:** [s2/](s2/) phép thử độ bền, [s4/](s4/) các phương pháp so sánh dùng bản vá do FADE chọn,
[shift/](shift/) vẽ Fig. 3 và Fig. 4.
