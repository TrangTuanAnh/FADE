# Hướng dẫn chạy lại

Muốn chạy thử FADE nhanh, dùng `python -I artifact/run_example.py` (khoảng 1 phút, cần mạng). Tài liệu này dành cho việc
kiểm chứng báo cáo.

Có ba mức, từ nhanh đến lâu. Mọi mức đều bắt đầu từ thư mục gốc của repo, sau khi đã chạy
`pip install -r artifact/requirements.txt`.

## Mức 1: kiểm tra số liệu (vài giây)

```bash
python -I artifact/verify_numbers.py
sha256sum -c artifact/CHECKSUMS.sha256 --quiet    # tùy chọn, kiểm tra tệp còn nguyên vẹn
```

Kết quả mong đợi: dòng cuối của lệnh đầu là `ALL VALUES MATCH`; lệnh sau không in gì.

## Mức 2: tính lại thống kê và vẽ lại hình (vài phút)

```bash
python -I artifact/link_dataset.py                # chép dữ liệu vào nơi các script đọc
cd code
python -I bench/analyze.py                        # khoảng tin cậy và kiểm định, Mục 4.4
python -I bench/s4/analyze_s4.py                  # phương pháp so sánh dùng bản vá do FADE chọn
python -I bench/shift/shift_analysis.py --from-stats ../dataset/aggregates/shift_stats.json    # Fig. 3
python -I bench/shift/stress_figure.py --release-only                                          # Fig. 4
```

- Thống kê nằm ở `code/bench/analysis-output/tables.md`. Dòng `n12 (locked) vs t0 (tuning only)` của tập final cho
  `+13.7 [+6.9; +21.1]`, tức mức hơn của FADE so với LineSig relaxed.
- Hình nằm ở `code/bench/shift/figures/`.

## Mức 3: chạy lại FADE từ đầu (vài giờ, cần mạng và khoảng 0,8 GB đĩa)

Cần Git 2.40 trở lên và Bash. Làm Mức 2 trước để có dữ liệu trong `code/`.

```bash
cd code
export PROP_SCRATCH=$HOME/.cache/fade
python -I bench/s2/fetch_cache.py upstreams                  # tải các repo gốc
python -I bench/build_synthetic.py dev devx gate final       # dựng fork nhân tạo
bash bench/run_final.sh                                      # Bảng 5
bash bench/run_final_ablation.sh                             # Bảng 6
bash bench/run_late.sh && python -I bench/late_analysis.py   # các phiên bản muộn hơn, Bảng 7
python -I bench/s2/build_syn2.py final && bash bench/s2/run_e1.sh                    # bộ fork độc lập, Bảng 7
python -I bench/s2/build_drop.py late && python -I bench/s2/build_drop.py final      # bản vá bị mất, Bảng 7
```

BlockScope là mã của bên thứ ba nên không kèm theo. Muốn chạy, đặt mã nguồn (commit `2bfbc6e`) vào
`$PROP_SCRATCH/tools/BlockScope`, cài `nltk==3.8.1 strsimpy==0.2.1 GitPython pydriller pytz`, rồi chạy
`bench/s2/blockscope_eval.py` và `bench/s4/blockscope_anchor.py`.

## Mỗi kết quả trong báo cáo nằm ở đâu

| Báo cáo | Tệp |
| --- | --- |
| Các tập dữ liệu (Mục 4.2) | `dataset/splits/` |
| Bảng 4, Fig. 3 | `dataset/aggregates/shift_*`, `artifact/figures/shift-failures.pdf` |
| Bảng 5, nhóm 1 và FADE | `dataset/results/`: `final_n12` (FADE), `final_m0` (LineSig), `final_t0` (LineSig relaxed), `final_redebug`, `pareco_final`, `blockscope_final`, và bản trên fork nhân tạo `*_syn*` |
| Bảng 5, nhóm 2 | `dataset/results_s4/*_line.json` |
| Fig. 4 | `artifact/figures/fig_release.pdf` (`fig_stress.pdf` thêm các phép thử của Bảng 7) |
| Bảng 6 | `dataset/results/final_abl_n12_no-*` |
| Bảng 7 | `dataset/results/`: `final_syn2_*`, `late_*`, `preintro_*`, `*_drop_*`, `*_keep_*` |
| Thời gian chạy (Bảng 8) | `dataset/results/timing_*` |

Các dòng về fork thật và binary (Bảng 7, Bảng 8) chỉ có số tổng hợp trong `dataset/aggregates/`, vì dữ liệu chi tiết
chỉ ra những hệ thống có thể còn lỗ hổng. Script xử lý chúng vẫn có trong `code/` để đọc, nhưng không chạy được khi
thiếu dữ liệu đó.
