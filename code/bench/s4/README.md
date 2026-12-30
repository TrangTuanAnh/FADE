# So sánh khi dùng cùng bản vá

Đưa bản vá do FADE chọn cho PaReco-style, ReDeBug và BlockScope, để tách phần lợi do chọn đúng bản vá khỏi phần lợi do
cách so khớp (Bảng 5, nhóm 2). Kế hoạch ghi trước khi chạy nằm trong [PROTOCOL_S4.md](PROTOCOL_S4.md).

| Tệp | Việc làm |
| --- | --- |
| `anchors.py` | Ghi lại bản vá FADE chọn cho từng mục |
| `eval_anchor.py`, `blockscope_anchor.py` | Chạy các phương pháp so sánh với bản vá đó |
| `analyze_s4.py` | Tính tỉ lệ đúng, sai và kiểm định thống kê |
| `fig_synthetic.py` | Vẽ kết quả trên 176 fork nhân tạo |
| `real_pareco.py`, `breakdowns.py` | Kết quả trên fork thật và binary, cần dữ liệu không công bố |
