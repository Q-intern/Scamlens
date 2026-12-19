# ScamLens — web phân tích & cảnh báo lừa đảo

## Chạy
```bash
pip install -r requirements.txt
ADMIN_PASSWORD=doi-mat-khau uvicorn main:app --reload
# mở http://localhost:8000
```
Không đặt `ADMIN_PASSWORD` thì mật khẩu Admin ngẫu nhiên được in ra console ở lần chạy đầu (tài khoản `admin@scamlens.local`).
Biến môi trường: `ADMIN_EMAIL`, `ADMIN_PASSWORD`, `SCAMLENS_SECRET`, `SCAMLENS_DATA` (thư mục dữ liệu SQLite).

Test: `pip install pytest httpx && pytest tests`

## Cấu trúc
- `main.py` API + phục vụ giao diện · `model_service.py` bộ máy chấm điểm · `kb.py` hỏi đáp · `db.py`, `security.py`
- `static/` giao diện (index.html, style.css, app.js) theo design system "ScamLens Civic Safety"

## Gắn PhoBERT
Đặt mô hình đã train vào `scam_model/` (nhãn 1 = lừa đảo) và cài torch + transformers. `model_service.py` tự nạp lười và gộp vào điểm; lỗi thì quay về quy tắc. (Đường này chưa được kiểm thử vì chưa có mô hình.)

## Còn là bản demo
OCR chạy bằng Tesseract.js trên trình duyệt (thay PaddleOCR); URL dùng đặc trưng thủ công (thay LightGBM); SQLite thay DynamoDB; hỏi đáp là truy xuất BM25, chưa dùng Bedrock.
