# Kết quả từng mục

Tên tệp gồm tập dữ liệu và phương pháp. Ví dụ `final_n12.json` là FADE trên tập `final`. Cách đọc một tệp và ý nghĩa các
tên có trong [../README.md](../README.md).

| Báo cáo | Tệp |
| --- | --- |
| Bảng 5 | `final_n12` (FADE), `final_m0` (LineSig), `final_t0` (LineSig relaxed), `final_redebug`, `pareco_final`, `blockscope_final`, và bản trên fork nhân tạo `*_syn*` |
| Bảng 6 | `final_abl_n12_no-*` |
| Bảng 7 | `final_syn2_*`, `late_*`, `preintro_*`, `*_drop_*`, `*_keep_*` |
| Bảng 8, thời gian chạy | `timing_*` |

- Trong nhóm `*_drop_*` và `*_keep_*`: `dropstrict` là FADE đầy đủ, `n12` là FADE khi chưa có bước kiểm tra bản vá bị
  mất, `dropreg` là một cách viết khác của bước này và không được dùng.
- `*_full` và `*_fullmode`: có bật bằng chứng lịch sử Git.
- `cmp_*`: so sánh từng cặp hai phương pháp.
- Các tệp còn lại là kết quả trên tập phát triển.
