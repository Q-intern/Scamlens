"""Trích xuất, chuẩn hóa, che dữ liệu nhạy cảm và phân tích định danh (SĐT, email, STK, CCCD, thẻ)."""
from __future__ import annotations

import re
from typing import Callable, Optional

from scamlens.rules_catalog import BRANDS
from scamlens.url_analyzer import analyze_url, extract_host, noisy_or, registered_domain

Lookup = Callable[[str, str], Optional[dict]]

TLDS = (
    "com|net|org|vn|info|xyz|top|click|vip|icu|live|shop|online|site|cc|tk|ml|ga|cf|gq|work|"
    "buzz|cfd|me|io|co|link|app|store|biz|ly|gl|id|club|fun|pro|asia|cn|ru|sbs|rest|today|world|cyou|cam"
)
EMAIL_RE = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)*\.[A-Za-z]{2,}")
URL_RE = re.compile(
    r"(?i)(?:\b(?:https?://|www\.)[^\s<>\"'«»]+)"
    r"|(?:(?<![\w@./\-])[a-z0-9][a-z0-9\-]*(?:\.[a-z0-9\-]+)*\.(?:" + TLDS + r")(?![a-z0-9\-])(?:/[^\s<>\"'«»]*)?)"
)
PHONE_LAND_RE = re.compile(r"(?<![\d+])02(?:[ .\-]?\d){9}(?!\d)")
PHONE_VN_RE = re.compile(r"(?<![\d+])(?:\+84|84|0)(?:[ .\-]?\d){9}(?!\d)")
PHONE_INTL_RE = re.compile(r"(?<![\w+])\+(?!84)\d{1,3}(?:[ .\-]?\d){6,12}(?!\d)")
HOTLINE_RE = re.compile(r"(?<!\d)1[89]00[ .\-]?\d{4,6}(?!\d)")
LONGNUM_RE = re.compile(r"(?<![\d.])\d{9,19}(?![\d])")
TRAILING = ".,;:!?)]}»…\"'"

OTP_CTX_RE = re.compile(
    r"(?i)((?:otp|m[aã] x[aá]c (?:th[uự]c|minh|nh[aậ]n)|m[aã] pin|m[aậ]t kh[aẩ]u|cvv|cvc|ma xac thuc|ma xac minh|mat khau)"
    r"[^\d\n]{0,15})(\d{3,8})"
)
CARD_RE = re.compile(r"(?<![\d])\d{4}(?:[ -]\d{4}){3,4}(?!\d)")

FREE_MAIL = {
    "gmail.com", "yahoo.com", "outlook.com", "hotmail.com", "icloud.com", "proton.me", "protonmail.com",
    "yahoo.com.vn", "live.com", "mail.com", "zoho.com", "aol.com",
}
DISPOSABLE = {
    "mailinator.com", "10minutemail.com", "guerrillamail.com", "tempmail.com", "yopmail.com",
    "trashmail.com", "sharklasers.com", "maildrop.cc", "temp-mail.org", "dispostable.com",
}
OFFICIAL_WORDS = (
    "congan", "bocongan", "canhsat", "vienkiemsat", "toaan", "bank", "cskh", "hotro", "support",
    "admin", "noreply", "security", "baomat", "chamsoc", "tuyendung", "hr", "service", "ngan-hang",
    "dichvucong", "vneid", "cucthue", "hoanthue", "baohiem",
)
VN_MOBILE_PREFIX = {"03", "05", "07", "08", "09"}
HIGH_RISK_INTL_PREFIXES = {
    "+855": "Campuchia (+855)",
    "+95": "Myanmar (+95)",
    "+856": "Lào (+856)",
    "+63": "Philippines (+63)",
    "+234": "Nigeria (+234)",
    "+44": "Anh (+44 — hay dùng số ảo VoIP)",
}

KIND_LABEL = {
    "url": "Đường link", "phone": "Số điện thoại", "email": "Email",
    "bank_account": "Số tài khoản", "cccd": "Số CCCD", "hotline": "Tổng đài",
}
LEVEL_LABEL = {"low": "Thấp", "medium": "Trung bình", "high": "Cao"}


def level_of(p: float) -> str:
    return "high" if p >= 0.60 else "medium" if p >= 0.30 else "low"


def _overlaps(span: tuple[int, int], taken: list[tuple[int, int]]) -> bool:
    return any(span[0] < b and a < span[1] for a, b in taken)


def extract_entities(text: str) -> list[dict]:
    """Trả về danh sách thực thể theo thứ tự xuất hiện, không chồng lấn."""
    taken: list[tuple[int, int]] = []
    found: list[dict] = []

    def add(kind: str, m_start: int, m_end: int, raw: str):
        span = (m_start, m_end)
        if _overlaps(span, taken):
            return
        taken.append(span)
        found.append({"kind": kind, "raw": raw, "start": m_start, "end": m_end})

    for m in EMAIL_RE.finditer(text):
        add("email", m.start(), m.end(), m.group())

    for m in URL_RE.finditer(text):
        raw = m.group().rstrip(TRAILING)
        if raw.count("(") < raw.count(")"):
            raw = raw.rstrip(")")
        if len(raw) < 4:
            continue
        add("url", m.start(), m.start() + len(raw), raw)

    for rx in (PHONE_LAND_RE, PHONE_VN_RE):
        for m in rx.finditer(text):
            add("phone", m.start(), m.end(), m.group())
    for m in PHONE_INTL_RE.finditer(text):
        add("phone", m.start(), m.end(), m.group())
    for m in HOTLINE_RE.finditer(text):
        add("hotline", m.start(), m.end(), m.group())

    for m in LONGNUM_RE.finditer(text):
        d = m.group()
        kind = "cccd" if len(d) == 12 and d.startswith("0") else "bank_account"
        add(kind, m.start(), m.end(), d)

    found.sort(key=lambda e: e["start"])
    return found


def normalize_phone(raw: str) -> str:
    digits = re.sub(r"\D", "", raw)
    if raw.strip().startswith("+") and not digits.startswith("84"):
        return "+" + digits
    if digits.startswith("84") and len(digits) == 11:
        digits = "0" + digits[2:]
    return digits


def _luhn_ok(num: str) -> bool:
    total, alt = 0, False
    for ch in reversed(num):
        n = int(ch)
        if alt:
            n *= 2
            if n > 9:
                n -= 9
        total += n
        alt = not alt
    return total % 10 == 0


def mask_sensitive(text: str) -> str:
    """Thay OTP, số thẻ, CCCD, STK, SĐT, email, URL bằng quy ước token chuẩn ([PHONE], [BANK_ACC], [URL]…).

    Đồng thời dùng làm hàm chuẩn hóa đầu vào cho mô hình học máy (nhất quán với mục 4.3 Hồ sơ đề tài).
    """
    text = OTP_CTX_RE.sub(lambda m: m.group(1) + "[OTP]", text)
    text = CARD_RE.sub(lambda m: "[CARD]" if _luhn_ok(re.sub(r"\D", "", m.group())) else m.group(), text)
    ents = extract_entities(text)
    out, last = [], 0
    for e in ents:
        out.append(text[last:e["start"]])
        digits = re.sub(r"\D", "", e["raw"])
        if e["kind"] == "phone":
            tok = "[PHONE]"
        elif e["kind"] == "hotline":
            tok = e["raw"]
        elif e["kind"] == "email":
            tok = "[EMAIL]"
        elif e["kind"] == "url":
            tok = "[URL]"
        elif e["kind"] == "cccd":
            tok = "[CCCD]"
        elif 13 <= len(digits) <= 19 and _luhn_ok(digits):
            tok = "[CARD]"
        else:
            tok = "[BANK_ACC]"
        out.append(tok)
        last = e["end"]
    out.append(text[last:])
    return "".join(out)


def mask_display(kind: str, value: str) -> str:
    """Dạng che một phần để hiển thị / lưu quản trị (không lộ định danh đầy đủ)."""
    if kind == "phone":
        return value[:4] + "***" + value[-3:] if len(value) >= 9 else "***"
    if kind == "email":
        local, _, dom = value.partition("@")
        return (local[:2] + "***@" + dom) if dom else "***"
    if kind == "url":
        host = extract_host(value)
        return host + "/…" if "/" in re.sub(r"^\w+://", "", value).rstrip("/") else host
    if kind in ("bank_account", "cccd"):
        return "****" + re.sub(r"\D", "", value)[-4:]
    return value


def detect_kind(value: str) -> str:
    v = value.strip()
    if "@" in v and EMAIL_RE.fullmatch(v):
        return "email"
    digits = re.sub(r"\D", "", v)
    if re.fullmatch(r"\+?[\d\s.\-]{8,20}", v) and 8 <= len(digits) <= 15:
        if v.startswith("+") or (digits.startswith(("0", "84")) and len(digits) in (10, 11)):
            return "phone"
        return "bank_account"
    return "url"


def canonical(kind: str, raw: str) -> str:
    """Giá trị chuẩn hóa dùng để băm HMAC / đối chiếu cơ sở dữ liệu cộng đồng."""
    if kind == "phone":
        return normalize_phone(raw)
    if kind == "email":
        return raw.strip().lower()
    if kind == "url":
        host = extract_host(raw)
        return registered_domain(host[4:] if host.startswith("www.") else host)
    return re.sub(r"\D", "", raw)


def analyze_phone(value: str) -> tuple[float, list[dict]]:
    reasons, ps = [], []

    def hit(p: float, label: str):
        ps.append(p)
        reasons.append({"label": label, "weight": int(round(p * 100))})

    if value.startswith("+"):
        matched_region = next((name for pfx, name in HIGH_RISK_INTL_PREFIXES.items() if value.startswith(pfx)), None)
        if matched_region:
            hit(0.45, f"Đầu số quốc tế từ {matched_region} — rất hay bị lợi dụng cho tổng đài giả mạo")
        else:
            hit(0.35, "Số điện thoại quốc tế (ngoài +84) — hay gặp ở cuộc gọi / tin nhắn lừa đảo")
    else:
        d = value
        if len(d) == 11 and d.startswith("02"):
            hit(0.15, "Đầu số cố định / tổng đài VoIP (02x) — cảnh giác nếu tự xưng công an, tòa án hoặc bưu điện")
        elif len(d) == 10 and d[:2] not in VN_MOBILE_PREFIX:
            hit(0.40, "Đầu số không thuộc di động Việt Nam thông dụng")
        if len(d) >= 10 and re.search(r"(\d)\1{5,}", d):
            hit(0.10, "Dãy số lặp bất thường")
    return noisy_or(ps), reasons


def analyze_email(value: str, url_ml_fn: Optional[Callable[[str], Optional[float]]] = None) -> tuple[float, list[dict]]:
    reasons, ps = [], []

    def hit(p: float, label: str):
        ps.append(p)
        reasons.append({"label": label, "weight": int(round(p * 100))})

    local, _, dom = value.lower().partition("@")
    if dom in DISPOSABLE:
        hit(0.45, "Dùng dịch vụ email tạm thời (disposable email)")
    if dom in FREE_MAIL and any(w in local.replace(".", "").replace("_", "").replace("-", "") for w in OFFICIAL_WORDS):
        hit(0.55, "Email miễn phí nhưng tên người gửi giả dạng cơ quan / bộ phận chính thức")
    if dom in FREE_MAIL:
        for brand in BRANDS:
            if len(brand) >= 4 and brand in local:
                hit(0.55, f"Email miễn phí nhưng tên chứa thương hiệu “{brand}”")
                break
    if dom and dom not in FREE_MAIL:
        ml_p = url_ml_fn(dom) if url_ml_fn else None
        p, rs = analyze_url(dom, ml_prob=ml_p)
        if p > 0:
            ps.append(p)
            reasons.extend(rs)
    return noisy_or(ps), reasons


def analyze_entity(
    kind: str,
    raw: str,
    lookup: Optional[Lookup] = None,
    url_ml_fn: Optional[Callable[[str], Optional[float]]] = None,
) -> dict:
    value = canonical(kind, raw)
    reasons: list[dict] = []
    ps: list[float] = []

    if kind == "url":
        ml_p = url_ml_fn(raw) if url_ml_fn else None
        p, reasons = analyze_url(raw, ml_prob=ml_p)
        ps.append(p)
    elif kind == "phone":
        p, reasons = analyze_phone(value)
        ps.append(p)
    elif kind == "email":
        p, reasons = analyze_email(value, url_ml_fn=url_ml_fn)
        ps.append(p)
    elif kind == "hotline":
        reasons = [{"label": "Đầu số tổng đài (1800/1900) — vẫn nên xác minh nếu tin yêu cầu chuyển tiền", "weight": 0}]
    elif kind == "cccd":
        reasons = [{"label": "Có số CCCD trong nội dung — không nên gửi cho người lạ", "weight": 0}]

    community = None
    if lookup and kind in ("phone", "email", "url", "bank_account"):
        community = lookup(kind, value)
        if community and community.get("published"):
            if community.get("verified_official"):
                cp = 0.88
                src_note = community.get("source_note") or "danh sách xác minh của Quản trị viên"
                reasons.append({"label": f"Nằm trong nguồn cảnh báo đã xác minh ({src_note})", "weight": int(cp * 100)})
            else:
                n = community.get("count", 0)
                cp = min(0.90, 0.75 + 0.03 * max(0, n - 3))
                reasons.append({"label": f"Đã bị người dùng báo cáo {n} lần (đã được Admin duyệt)", "weight": int(cp * 100)})
            ps.append(cp)

    p = noisy_or(ps)
    lvl = level_of(p)
    return {
        "kind": kind,
        "kind_label": KIND_LABEL.get(kind, kind),
        "display": mask_display(kind, raw if kind != "phone" else value),
        "value": value if kind in ("phone", "email", "url") else mask_display(kind, raw),
        "score": int(round(p * 100)),
        "risk_level": lvl,
        "risk_label": LEVEL_LABEL[lvl],
        "reasons": reasons,
        "community": community,
    }
