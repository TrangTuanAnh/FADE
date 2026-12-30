# FADE: phát hiện lỗ hổng bị che khuất trong các fork Go

Đồ án cuối kỳ môn NT547, Nhóm 2, Trường Đại học Công nghệ Thông tin, ĐHQG-HCM.

**Tên đề tài:** Hidden in Plain Forks: Fork-Aware Vulnerability Advisories for Replaced Go Dependencies

## Thành viên

| Họ và tên | MSSV |
| --- | --- |
| Trang Tuan Anh | 24520131 |
| Nguyen Dang Khoa | 24520825 |

Giảng viên hướng dẫn: ThS. Tuan-Dung Tran. Đồng tác giả bài báo: Nhat-Quang To-Nguyen.

## Bài toán

Nhiều blockchain Cosmos không dùng nguyên thư viện gốc như `cosmos-sdk`. Họ dùng một **fork**, tức bản sao đã
chỉnh sửa, và khai báo trong `go.mod`:

```
replace github.com/cosmos/cosmos-sdk => github.com/<chain>/cosmos-sdk <phiên bản của fork>
```

Khi thư viện gốc có lỗ hổng, một **advisory** (bản tin công bố lỗ hổng) được phát hành cho tên của thư viện
gốc. Công cụ quét chính thức của Go, `govulncheck`, lại tra theo tên của fork nên không tìm thấy gì. Fork đã vá
và fork còn lỗ hổng vì thế cho cùng một báo cáo trống.

Trong 81 mainnet Cosmos mà nhóm truy được mã nguồn, 45 mainnet dùng fork của một thư viện lõi. `govulncheck` không
báo gì cho các fork này trong những binary phát hành mà nhóm quét được.

**Câu hỏi của đề tài:** mã của fork còn chứa bản vá của advisory hay không?

## Giải pháp và kiến trúc

FADE nhận một dòng `replace` và một advisory, rồi trả lời **vulnerable** (thiếu bản vá), **safe** (đã vá) hoặc
**unknown** (chưa đủ bằng chứng).

![Kiến trúc FADE](docs/figures/fig1_method.png)

1. **Xác định fork.** Tìm commit `c` của fork và phiên bản gốc `b` mà fork tách ra.
2. **Kiểm tra bản vá.** Chọn bản vá đúng với nhánh phát hành của fork, rồi xét hai loại bằng chứng:
   - Lịch sử Git cho biết bản vá đã từng vào fork, nên chỉ được dùng để kết luận safe.
   - Nội dung mã cho biết bản vá có còn ở đó không, nhờ vậy phát hiện được bản vá đã nhận rồi bị mất.
3. **Tạo advisory cho fork.** Mỗi kết luận vulnerable thành một bản ghi OSV (định dạng advisory chuẩn) mang tên
   của fork, để `govulncheck` đọc được mà không cần sửa công cụ.
4. **Đối chiếu với binary.** Kiểm tra xem đoạn mã có lỗ hổng có nằm trong binary phát hành không.

## Cài đặt và chạy

**Cài đặt.** Cần Git 2.40 trở lên và Python 3.10 đến 3.12.

```bash
git clone https://github.com/TrangTuanAnh/FADE.git
cd FADE
pip install -r artifact/requirements.txt
```

**Chạy FADE trên một dự án** (khoảng 1 phút, cần mạng):

```bash
python -I artifact/run_example.py
```

Script tải lịch sử Git của `quic-go`, một dự án nhỏ trong tập đánh giá, rồi hỏi FADE xem từng phiên bản còn thiếu bản
vá của từng advisory hay không:

```
release     advisory        FADE        label
v0.37.1     GO-2023-2160    vulnerable  vulnerable
v0.37.4     GO-2023-2160    safe        safe
...
14 correct, 0 wrong, 0 unknown of 14 pairs; 14/14 equal to the recorded results
```

`quic-go` là dự án dễ, FADE đúng hết. Muốn thử dự án khác, thêm tên vào cuối lệnh: `multiversx/mx-chain-go` có 9 trên 26
cặp chưa rõ, `usememos/memos` có 2 trên 17 cặp sai.

**Kiểm tra số liệu của báo cáo** (vài giây, không cần mạng):

```bash
python -I artifact/verify_numbers.py
```

Script tính lại Bảng 5, Bảng 6 và phép thử bản vá bị mất từ dữ liệu trong `dataset/`, rồi in `ALL VALUES MATCH` khi
mọi số khớp.

Cách vẽ lại hình và chạy lại toàn bộ thí nghiệm có trong [artifact/REPRODUCE.md](artifact/REPRODUCE.md).

## Kết quả

Đánh giá trên 864 cặp (phiên bản, advisory) của 21 dự án Go không dùng khi phát triển, và 176 fork nhân tạo chỉ
khác bản phát hành ở bản vá. Hai tập này tắt các quy tắc dựa vào lịch sử Git, vì nhãn được suy ra từ tag phát hành và
khoảng phiên bản.

BlockScope, ReDeBug và PaReco là các công trình trước. LineSig là phương pháp cơ sở, so toàn bộ thay đổi giữa hai bản
phát hành. Trong bảng, các phương pháp này dùng commit vá ghi trong cơ sở dữ liệu lỗ hổng.

| Phương pháp | Đúng | Sai | Chưa rõ | Sai trên fork nhân tạo |
| --- | ---: | ---: | ---: | ---: |
| BlockScope adapter | 30,9% | 12,96% | 56,1% | 22,73% |
| ReDeBug | 44,9% | 15,74% | 39,4% | 22,73% |
| LineSig | 47,7% | 1,62% | 50,7% | 10,23% |
| PaReco-style | 51,3% | 1,85% | 46,9% | 2,27% |
| LineSig relaxed | 52,7% | 1,74% | 45,6% | 9,09% |
| **FADE** | **66,3%** | **0,93%** | **32,8%** | **0,00%** |

- **So với phương pháp tốt thứ hai trong bảng:** FADE đúng hơn LineSig relaxed 13,7 điểm phần trăm (khoảng tin cậy
  95%: 6,9 đến 21,1).
- **Lý do chính là chọn đúng bản vá:** khi dùng bản vá do FADE chọn, PaReco-style tăng từ 51,3% lên 64,2%, còn kém
  FADE 2,1 điểm.
- **Fork thật:** không sai trên 223 cặp gán nhãn bằng so khớp tệp; 3 cảnh báo sai trên 80 cặp gán nhãn bằng rà
  soát mã nguồn (mô hình ngôn ngữ đề xuất nhãn, nhóm kiểm tra thủ công).
- **Bản vá bị mất:** phát hiện 108 trên 123 trường hợp dựng sẵn, còn chỉ xem lịch sử Git thì không phát hiện được.
- **Binary thật:** `govulncheck` từ không báo gì chuyển sang báo 30 phát hiện trong 11 binary, trong đó 28 được gán
  nhãn vulnerable.

![Tỉ lệ đúng và sai trên 864 cặp, kèm khoảng tin cậy 95%](docs/figures/fig4_correct_wrong.png)

*Dấu rỗng: dùng commit vá trong cơ sở dữ liệu (FADE khi đó bỏ bước tìm lại bản vá). Dấu đặc: dùng commit vá do FADE
chọn.*

**Hạn chế**

- Khi hàm bị chuyển sang tệp khác, FADE sai 10,3%, PaReco-style sai 4,3%.
- Trên các bản phát hành muộn hơn, nếu tắt lịch sử Git, FADE sai 5,2%, PaReco-style sai 1,9%.
- FADE chạy lâu gấp 1,9 và 3,3 lần LineSig trên hai tập đo thời gian.
- Kết luận vulnerable nghĩa là thiếu bản vá, chưa chứng minh lỗ hổng khai thác được.

## Cấu trúc thư mục

| Thư mục | Nội dung |
| --- | --- |
| [code/](code/) | Mã nguồn FADE, các phương pháp so sánh, đánh giá và thống kê |
| [dataset/](dataset/) | Bộ dữ liệu, advisory và kết quả từng mục |
| [artifact/](artifact/) | Ví dụ chạy FADE, script kiểm số, hướng dẫn chạy lại, hình của báo cáo |
| [docs/](docs/) | Hình trong README |

## Dữ liệu không công bố

Kết quả của FADE trên các chain, fork và binary đang được dùng thật không có trong repo, vì công bố lúc này có thể gây
hại cho hệ thống đang chạy. Repo chỉ có số liệu tổng hợp của phần này, trong `dataset/aggregates/`.
