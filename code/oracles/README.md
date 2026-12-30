# Các bộ kiểm tra bản vá

Mỗi thư mục là một phương pháp hoàn chỉnh: nhận một fork và một advisory, trả lời bản vá còn trong mã hay không.

| Thư mục | Phương pháp |
| --- | --- |
| [fade/](fade/) | **FADE** |
| [linesig_relaxed/](linesig_relaxed/) | LineSig relaxed |
| [../scripts/](../scripts/) | LineSig |

Ba thư mục có cùng danh sách tệp và chỉ khác nhau ở `s07_fork_fix.py`, nơi ra quyết định. Nhờ vậy
`bench/evaluate.py` đổi được phương pháp bằng tham số `--oracle <thư mục>`.
