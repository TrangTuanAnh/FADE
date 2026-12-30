# Các tập đánh giá

Mỗi mục là một cặp (phiên bản, advisory) kèm nhãn đúng.

| Tệp | Số mục | Dùng để |
| --- | ---: | --- |
| `dev`, `devx` | 204, 749 | Phát triển FADE |
| `gate` | 474 | Kiểm tra trước khi chốt |
| **`final`** | **864** | **Đánh giá cuối, 21 dự án không dùng khi phát triển (Bảng 5)** |
| `final_syn` | 176 | Fork nhân tạo chỉ khác bản phát hành ở bản vá (Bảng 5) |
| `final_syn2`, `final_syn2_fmt`, `final_syn2_move`, `final_syn2_rename` | 122, 117, 117, 113 | Bộ fork nhân tạo độc lập, và khi thêm dòng trống, chuyển hàm, đổi tên biến |
| `final_drop`, `late_drop` | 123, 77 | Fork đã nhận bản vá rồi làm mất |
| `*_keep_fmt`, `*_keep_move` | 241 hoặc 282 | Nhóm đối chứng: mã thay đổi nhưng bản vá còn nguyên |
| `late` | 733 | Bản phát hành muộn hơn, đều đã vá |
| `preintro` | 447 | Bản phát hành trước khi lỗ hổng xuất hiện |

`dev_syn`, `devx_syn` và `gate_syn` là fork nhân tạo của các tập tương ứng. Tệp `.log.json` ghi lý do một mục được dựng
hay bị bỏ qua. `MANIFEST*.json` ghi cách chia tập.

**Các trường chính:** `advisory` (mã advisory), `path` (thư viện), `slug` (dự án trên GitHub), `tag` (phiên bản hoặc
commit), `truth` (nhãn đúng, `vuln` hoặc `safe`).
