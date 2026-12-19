"""Chuẩn hóa văn bản tiếng Việt, chống lách luật (obfuscation/teencode) và làm sạch nhiễu OCR."""
from __future__ import annotations

import re
import unicodedata

# Ký tự ẩn (zero-width / soft-hyphen) thường bị kẻ lừa đảo chèn để né bộ lọc từ khóa
INVISIBLE_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u2064\ufeff\u00ad]")

# Bảng ánh xạ ký tự đồng hình (Cyrillic / Greek -> Latin) hay dùng trong tin nhắn & tên miền giả
HOMOGLYPH_MAP = str.maketrans({
    "а": "a", "е": "e", "і": "i", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x",
    "А": "A", "В": "B", "Е": "E", "К": "K", "М": "M", "Н": "H", "О": "O", "Р": "P", "С": "C", "Т": "T", "Х": "X",
    "α": "a", "ο": "o", "ρ": "p", "ν": "v",
})

# Từ viết tắt / teencode phổ biến trong tin nhắn SMS, Zalo, Messenger tiếng Việt
ABBREV_PATTERNS: list[tuple[re.Pattern, str]] = [
    (re.compile(r"\b0tp\b"), "otp"),
    (re.compile(r"\bm[a4] ?0tp\b"), "ma otp"),
    (re.compile(r"\bck\b"), "chuyen khoan"),
    (re.compile(r"\bstk\b"), "so tai khoan"),
    (re.compile(r"\btk\b"), "tai khoan"),
    (re.compile(r"\bsdt\b"), "so dien thoai"),
    (re.compile(r"\bctv\b"), "cong tac vien"),
    (re.compile(r"\b(ko|khg|k0|hong)\b"), "khong"),
    (re.compile(r"\b(dc|dk)\b"), "duoc"),
    (re.compile(r"\bnh\b"), "ngan hang"),
    (re.compile(r"\bgd\b"), "giao dich"),
    (re.compile(r"\bcmnd\b"), "cccd"),
    (re.compile(r"\bbhxh\b"), "bao hiem xa hoi"),
    (re.compile(r"\bbhyt\b"), "bao hiem y te"),
    (re.compile(r"\btncn\b"), "thue thu nhap ca nhan"),
]

# Gom các chữ cái đơn bị ngăn bởi dấu chấm/gạch/khoảng trắng để né lọc, VD: "c.h.u.y.e.n" -> "chuyen", "o.t.p" -> "otp"
DOTTED_WORD_RE = re.compile(r"\b([a-zA-ZÀ-ỹ])(?:[._\-]([a-zA-ZÀ-ỹ])){2,}\b")
SPACED_LETTERS_RE = re.compile(r"(?<![a-zA-ZÀ-ỹ])([a-zA-Z])(?:\s+([a-zA-Z])){3,}(?![a-zA-ZÀ-ỹ])")

# Nhiễu giao diện thanh trạng thái / khung chat thường gặp khi chụp màn hình điện thoại
OCR_CHROME_LINE_RE = re.compile(
    r"^\s*(?:"
    r"\d{1,2}:\d{2}(?:\s*(?:AM|PM|SA|CH))?(?:\s+\d{1,3}%)?"
    r"|(?:4G|5G|LTE|Wi-?Fi)(?:\s+\d{1,3}%)?"
    r"|Đã xem(?:\s+\d{1,2}:\d{2})?"
    r"|Đã nhận|Đã gửi|Đang nhập\.{0,3}"
    r"|[<‹«]\s*(?:Quay lại|Trở về|Tin nhắn)"
    r"|Nhập tin nhắn\.{0,3}|Aa"
    r")\s*$",
    re.IGNORECASE,
)

# Sửa lỗi OCR tách khoảng trắng quanh dấu chấm / gạch chéo của URL
OCR_BROKEN_PROTO_RE = re.compile(r"\b(https?)\s*:\s*/\s*/\s*", re.IGNORECASE)
OCR_BROKEN_DOMAIN_RE = re.compile(
    r"\b([a-zA-Z0-9][a-zA-Z0-9\-]{2,})\s*\.\s*(com|vn|net|org|top|xyz|vip|click|online|site|shop|icu|live|info|gov|edu)(?:\s*\.\s*(vn))?\b",
    re.IGNORECASE,
)
# Sửa chữ O thành số 0 ở đầu số điện thoại di động Việt Nam (VD: O912 345 678)
OCR_PHONE_O_RE = re.compile(r"(?<![A-Za-z0-9])[Oo]([35789](?:[ .\-]?\d){8})(?!\d)")


def strip_invisible(text: str) -> str:
    """Loại bỏ ký tự ẩn zero-width và chuẩn hóa NFC."""
    return INVISIBLE_RE.sub("", unicodedata.normalize("NFC", text))


def fold(text: str) -> str:
    """Bỏ dấu tiếng Việt + hạ chữ thường, GIỮ NGUYÊN độ dài (1 ký tự -> 1 ký tự) để map vị trí highlight."""
    text = unicodedata.normalize("NFC", text)
    out = []
    for ch in text:
        if ch in "đĐ":
            out.append("d")
            continue
        d = unicodedata.normalize("NFD", ch)
        base = d[0] if d else ch
        out.append(base.lower()[:1] or base)
    return "".join(out)


def deobfuscate(text: str) -> str:
    """Tạo bản văn bản đã giải mã lách luật & mở rộng viết tắt để đối chiếu ngữ nghĩa phụ trợ.

    Lưu ý: chuỗi trả về có thể khác độ dài so với bản gốc, dùng cho tầng phát hiện chống lách luật.
    """
    cleaned = strip_invisible(text).translate(HOMOGLYPH_MAP)
    cleaned = DOTTED_WORD_RE.sub(lambda m: re.sub(r"[._\-]", "", m.group(0)), cleaned)
    cleaned = SPACED_LETTERS_RE.sub(lambda m: re.sub(r"\s+", "", m.group(0)), cleaned)
    norm = fold(cleaned)
    norm = re.sub(r"\s+", " ", norm).strip()
    for rx, repl in ABBREV_PATTERNS:
        norm = rx.sub(repl, norm)
    return norm


def clean_ocr_text(raw_text: str) -> tuple[str, list[str]]:
    """Làm sạch nhiễu phổ biến từ ảnh chụp màn hình Zalo, Messenger, SMS sau khi chạy OCR.

    Trả về `(cleaned_text, fixes)` gồm nội dung đã dọn và danh sách các bước sửa đã áp dụng.
    """
    fixes: list[str] = []
    text = strip_invisible(raw_text or "").replace("\r\n", "\n").replace("\r", "\n")

    lines = text.split("\n")
    kept_lines = []
    removed_chrome = 0
    for line in lines:
        if OCR_CHROME_LINE_RE.match(line):
            removed_chrome += 1
            continue
        kept_lines.append(line.strip())
    if removed_chrome:
        fixes.append(f"Đã lọc {removed_chrome} dòng nhiễu thanh trạng thái / khung chat")
    text = "\n".join(line for line in kept_lines if line)

    if OCR_BROKEN_PROTO_RE.search(text):
        text = OCR_BROKEN_PROTO_RE.sub(lambda m: m.group(1).lower() + "://", text)
        fixes.append("Đã nối lại giao thức đường link bị ngắt khoảng trắng")

    if OCR_BROKEN_DOMAIN_RE.search(text):
        def _join_dom(m: re.Match) -> str:
            base = f"{m.group(1)}.{m.group(2)}"
            return f"{base}.{m.group(3)}" if m.group(3) else base

        new_text = OCR_BROKEN_DOMAIN_RE.sub(_join_dom, text)
        if new_text != text:
            text = new_text
            fixes.append("Đã nối lại tên miền bị OCR chèn khoảng trắng")

    if OCR_PHONE_O_RE.search(text):
        text = OCR_PHONE_O_RE.sub(r"0\1", text)
        fixes.append("Đã sửa chữ O nhận nhầm thành số 0 ở đầu số điện thoại")

    text = re.sub(r"[ \t]{2,}", " ", text).strip()
    return text, fixes


def jaccard_similarity(a: str, b: str, ngram: int = 3) -> float:
    """Độ tương đồng Jaccard trên tập n-gram từ/ký tự chuẩn hóa (dùng lọc trùng dữ liệu J >= 0.85 theo mục 4.3)."""
    na = fold(strip_invisible(a))
    nb = fold(strip_invisible(b))
    toks_a = re.findall(r"[a-z0-9]+", na)
    toks_b = re.findall(r"[a-z0-9]+", nb)
    if len(toks_a) >= ngram and len(toks_b) >= ngram:
        sa = {" ".join(toks_a[i:i + ngram]) for i in range(len(toks_a) - ngram + 1)}
        sb = {" ".join(toks_b[i:i + ngram]) for i in range(len(toks_b) - ngram + 1)}
    else:
        sa = set(toks_a)
        sb = set(toks_b)
    if not sa and not sb:
        return 1.0
    if not sa or not sb:
        return 0.0
    return len(sa & sb) / len(sa | sb)
