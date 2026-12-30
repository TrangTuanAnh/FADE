# Dữ liệu

Toàn bộ dữ liệu lấy từ các dự án Go công khai và Go vulnerability database (bản ngày 8/10/2026, giấy phép CC BY 4.0).
Không có kết quả nào trên các chain đang triển khai.

| Thư mục | Nội dung |
| --- | --- |
| `splits/` | Các mục cần đánh giá. `dev`, `devx` để phát triển, `gate` để kiểm tra trước khi chốt, `final` để đánh giá cuối. Đuôi `_syn` là fork nhân tạo |
| `pool/` | Danh sách ứng viên ban đầu, trước khi chia tập |
| `vulndb/` | Các advisory được dùng, giữ nguyên bản gốc |
| `vulndb_core/` | 29 advisory của các thư viện lõi Cosmos, dùng cho tập `dev`, `late` và `preintro` |
| `results/` | Kết quả từng mục của mọi lần chạy |
| `results_s4/` | Kết quả khi các phương pháp so sánh dùng bản vá do FADE chọn |
| `aggregates/` | Số liệu tổng hợp |

Mỗi thư mục có README riêng, mô tả từng nhóm tệp.

## Cách đọc một tệp kết quả

Mỗi tệp có `meta` (cấu hình lần chạy), `metrics` (số tổng hợp) và `rows` (mỗi mục một dòng):

| Trường | Ý nghĩa |
| --- | --- |
| `advisory`, `path`, `tag` | Mã advisory, thư viện và phiên bản được xét |
| `truth` | Nhãn đúng: `vuln` hoặc `safe` |
| `label` | Kết luận của phương pháp: `vuln`, `safe` hoặc `unknown` |
| `how`, `rec` | Bằng chứng dẫn đến kết luận |

Tỉ lệ đúng C là phần `label` trùng `truth`. Tỉ lệ sai W là phần `label` khác `truth` mà không phải `unknown`.

## Tên các lần chạy

| Tên | Phương pháp |
| --- | --- |
| `n12` | FADE (bản chốt) |
| `m0`, `t0` | LineSig, LineSig relaxed |
| `pareco`, `redebug`, `blockscope` | PaReco-style, ReDeBug, BlockScope adapter |
| `*_abl_n12_no-<thành phần>` | FADE khi bỏ một thành phần |
| `*_line` | Phương pháp so sánh dùng bản vá do FADE chọn |
| `*_drop_*`, `*_keep_*` | Phép thử bản vá bị mất và nhóm đối chứng |
| `c1`, `c2`, `n2` đến `n8` | Các bản thử trong lúc phát triển |
