"""Phân tích đường link (URL): trích xuất vector 17 đặc trưng số cho mô hình học máy (LightGBM/sklearn)
kết hợp nhận diện giả mạo thương hiệu (typosquatting / homoglyph / .gov.vn giả / tệp .apk độc hại).
"""
from __future__ import annotations

import math
import re
from collections import Counter
from urllib.parse import urlparse

from scamlens.rules_catalog import BRANDS, OFFICIAL_DOMAINS

TWO_LEVEL = {
    "com.vn", "net.vn", "org.vn", "gov.vn", "edu.vn", "ac.vn", "biz.vn", "info.vn", "name.vn",
    "co.uk", "com.au", "com.cn", "co.jp", "com.sg", "co.id", "co.th",
}
SHORTENERS = {
    "bit.ly", "tinyurl.com", "cutt.ly", "t.ly", "rb.gy", "is.gd", "s.id", "shorturl.at", "ow.ly",
    "buff.ly", "tiny.cc", "goo.gl", "t.co", "rebrand.ly", "bom.so", "shorte.st", "lnkd.in", "v.gd",
}
SUSPICIOUS_TLDS = {
    "xyz", "top", "click", "vip", "icu", "live", "shop", "online", "site", "cc", "tk", "ml", "ga",
    "cf", "gq", "work", "buzz", "cfd", "sbs", "rest", "fun", "club", "today", "world", "link", "cyou", "cam",
}
FREE_HOSTING = (
    "blogspot.com", "weebly.com", "wixsite.com", "github.io", "netlify.app", "vercel.app",
    "pages.dev", "web.app", "firebaseapp.com", "000webhostapp.com", "sites.google.com",
    "forms.gle", "glitch.me", "herokuapp.com", "workers.dev", "carrd.co", "webflow.io", "ngrok-free.app",
)
URL_KEYWORDS = (
    "login", "signin", "verify", "xacthuc", "xacminh", "update", "secure", "otp", "nhanthuong",
    "trungthuong", "khuyenmai", "support", "hotro", "account", "taikhoan", "bonus", "gift",
    "quatang", "kiemtra", "capnhat", "confirm", "hoanthue", "vneid", "dichvucong", "sinhtrac",
)
GOV_IMPERSONATION_TOKENS = ("dichvucong", "vneid", "chinhphu", "bocongan", "thuedientu", "baohiemxahoi", "gdtgov")
_LOOKALIKE = str.maketrans({"0": "o", "1": "l", "3": "e", "5": "s", "4": "a", "8": "b"})

URL_FEATURE_NAMES: tuple[str, ...] = (
    "url_length",
    "host_length",
    "path_length",
    "host_entropy",
    "digit_ratio",
    "hyphen_count",
    "subdomain_depth",
    "is_ip",
    "is_shortener",
    "has_at_symbol",
    "is_punycode",
    "suspicious_tld",
    "free_hosting",
    "keyword_count",
    "is_http_only",
    "has_apk_download",
    "brand_spoof_level",
)


def extract_host(value: str) -> str:
    v = value.strip()
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.\-]*://", v):
        v = "http://" + v
    try:
        h = urlparse(v).hostname or ""
    except ValueError:
        h = ""
    return h.lower().rstrip(".")


def registered_domain(host: str) -> str:
    labels = host.split(".")
    if len(labels) <= 2:
        return host
    if ".".join(labels[-2:]) in TWO_LEVEL:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def noisy_or(ps) -> float:
    r = 1.0
    for p in ps:
        r *= 1.0 - max(0.0, min(0.99, p))
    return 1.0 - r


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = Counter(s)
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def _edit_distance_le1(a: str, b: str) -> bool:
    """Kiểm tra nhanh khoảng cách Levenshtein == 1 (sai đúng 1 ký tự — typosquatting)."""
    if a == b or abs(len(a) - len(b)) > 1:
        return False
    if len(a) == len(b):
        return sum(1 for x, y in zip(a, b) if x != y) == 1
    # Chênh lệch 1 ký tự
    if len(a) > len(b):
        a, b = b, a
    i = j = diffs = 0
    while i < len(a) and j < len(b):
        if a[i] == b[j]:
            i += 1
            j += 1
        else:
            diffs += 1
            if diffs > 1:
                return False
            j += 1
    return True


def _detect_brand_spoof(host: str, reg: str, trusted: bool) -> tuple[int, str | None]:
    """Trả về `(mức_giả_mạo, nhãn_lý_do)`: 0 = không, 1 = chứa tên thương hiệu, 2 = nhại ký tự / sai 1 chữ."""
    if trusted:
        return 0, None
    host_flat = host.replace(".", "").replace("-", "")
    host_look = host_flat.translate(_LOOKALIKE).replace("rn", "m").replace("vv", "w").replace("cl", "d")
    sld = reg.split(".")[0].replace("-", "")

    # Giả mạo cổng cơ quan nhà nước (.gov.vn giả như dichvucong-gov.com, vneid-vn.top)
    if not reg.endswith(".gov.vn"):
        if any(tok in host_flat for tok in GOV_IMPERSONATION_TOKENS) or re.search(r"(^|[\-.])gov([\-.]|vn)", host):
            return 2, "Tên miền giả dạng Cổng dịch vụ công / cơ quan nhà nước (không phải .gov.vn chính thức)"

    for brand, doms in BRANDS.items():
        if len(brand) < 4 and brand not in {"bidv", "ghn", "evn", "tiki", "momo", "acb", "vib", "shb", "msb", "ocb"}:
            continue
        if len(brand) >= 4 and brand in host_flat and reg not in doms:
            return 1, f"Tên miền chứa “{brand}” nhưng không phải tên miền chính thức đã biết"
        if len(brand) >= 4 and brand in host_look and brand not in host_flat:
            return 2, f"Tên miền viết nhại thương hiệu “{brand}” (thay ký tự giống nhau)"
        if len(brand) >= 5 and reg not in doms and _edit_distance_le1(sld, brand):
            return 2, f"Tên miền sai khác 1 ký tự so với thương hiệu “{brand}” (typosquatting)"

    return 0, None


def extract_url_features(value: str) -> dict[str, float]:
    """Trích xuất từ điển 17 đặc trưng số của URL (phục vụ huấn luyện & suy luận LightGBM / sklearn)."""
    raw = value.strip()
    host = extract_host(raw)
    if not host:
        return {k: 0.0 for k in URL_FEATURE_NAMES}
    reg = registered_domain(host)
    path = re.sub(r"^\w+://[^/]*", "", raw if "://" in raw else "http://" + raw)
    tld = host.rsplit(".", 1)[-1] if "." in host else ""
    trusted = reg in OFFICIAL_DOMAINS or reg.endswith(".gov.vn") or reg.endswith(".edu.vn")

    is_ip = bool(re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", host))
    sld = host.split(".")[0] if not is_ip else host
    digits = sum(c.isdigit() for c in host)
    flat = (host + path).lower().replace("-", "").replace("_", "")
    kws = [k for k in URL_KEYWORDS if k in flat]
    spoof_lvl, _ = _detect_brand_spoof(host, reg, trusted)
    authority_part = raw.split("?")[0].split("//", 1)[-1].split("/")[0]
    has_apk = bool(re.search(r"\.(apk|exe|bat|msi|scr)($|[?#])", path.lower()))

    return {
        "url_length": float(len(raw)),
        "host_length": float(len(host)),
        "path_length": float(len(path)),
        "host_entropy": round(shannon_entropy(sld), 4),
        "digit_ratio": round(digits / max(1, len(host)), 4),
        "hyphen_count": float(host.count("-")),
        "subdomain_depth": float(max(0, len(host.split(".")) - len(reg.split(".")))),
        "is_ip": 1.0 if is_ip else 0.0,
        "is_shortener": 1.0 if reg in SHORTENERS else 0.0,
        "has_at_symbol": 1.0 if "@" in authority_part else 0.0,
        "is_punycode": 1.0 if "xn--" in host else 0.0,
        "suspicious_tld": 1.0 if (not trusted and tld in SUSPICIOUS_TLDS) else 0.0,
        "free_hosting": 1.0 if any(host.endswith(h) for h in FREE_HOSTING) else 0.0,
        "keyword_count": float(0 if trusted else len(kws)),
        "is_http_only": 1.0 if raw.lower().startswith("http://") else 0.0,
        "has_apk_download": 1.0 if (not trusted and has_apk) else 0.0,
        "brand_spoof_level": float(spoof_lvl),
    }


def extract_url_feature_vector(value: str) -> list[float]:
    """Trả về mảng đặc trưng theo đúng thứ tự `URL_FEATURE_NAMES`."""
    feats = extract_url_features(value)
    return [feats[name] for name in URL_FEATURE_NAMES]


def analyze_url(value: str, ml_prob: float | None = None) -> tuple[float, list[dict]]:
    """Đánh giá rủi ro URL: trả về `(xác_suất_rủi_ro 0..1, danh_sách_lý_do)`."""
    raw = value.strip()
    host = extract_host(raw)
    reasons: list[dict] = []
    if not host or ("." not in host and not re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", host)):
        return 0.0, [{"label": "Không đọc được tên miền", "weight": 0}]

    reg = registered_domain(host)
    path = re.sub(r"^\w+://[^/]*", "", raw if "://" in raw else "http://" + raw)
    tld = host.rsplit(".", 1)[-1]
    ps: list[float] = []

    def hit(p: float, label: str):
        ps.append(p)
        reasons.append({"label": label, "weight": int(round(p * 100))})

    trusted = reg in OFFICIAL_DOMAINS or reg.endswith(".gov.vn") or reg.endswith(".edu.vn")

    if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", host):
        hit(0.60, "Đường link dùng địa chỉ IP thay vì tên miền")
    if reg in SHORTENERS:
        hit(0.35, "Link rút gọn che giấu địa chỉ đích thật")
    if "@" in raw.split("?")[0].split("//", 1)[-1].split("/")[0]:
        hit(0.50, "Link chứa ký tự @ để đánh lừa tên miền")
    if "xn--" in host:
        hit(0.50, "Tên miền dùng ký tự Unicode giả dạng (punycode)")
    if not trusted and re.search(r"\.(apk|exe|msi|scr)($|[?#])", path.lower()):
        hit(0.80, "Link tải trực tiếp tệp cài đặt (.apk / .exe) nguy cơ chứa mã độc chiếm quyền điện thoại")
    if not trusted and tld in SUSPICIOUS_TLDS:
        hit(0.30, f"Đuôi miền .{tld} hay bị lạm dụng cho trang giả mạo")
    if any(host.endswith(h) for h in FREE_HOSTING):
        hit(0.30, "Trang dựng trên dịch vụ lưu trữ / biểu mẫu miễn phí, dễ tạo giả")
    if host.count("-") >= 3:
        hit(0.25, "Tên miền chứa nhiều dấu gạch ngang bất thường")
    if len(host.split(".")) - len(reg.split(".")) >= 3:
        hit(0.20, "Tên miền có nhiều cấp con bất thường")
    if sum(c.isdigit() for c in host.split(".")[0]) >= 4:
        hit(0.15, "Tên miền chứa nhiều chữ số ngẫu nhiên")
    if not trusted and len(host.split(".")[0]) >= 12 and shannon_entropy(host.split(".")[0]) >= 3.65:
        hit(0.20, "Tên miền có chuỗi ký tự độ ngẫu nhiên (entropy) cao")

    flat = (host + path).lower().replace("-", "").replace("_", "")
    kws = [k for k in URL_KEYWORDS if k in flat]
    if kws and not trusted:
        hit(0.20 if len(kws) == 1 else 0.30, "Chứa từ khóa dụ nhập thông tin: " + ", ".join(kws[:3]))
    if len(raw) > 90:
        hit(0.10, "Đường link rất dài")
    if raw.lower().startswith("http://"):
        hit(0.10, "Không dùng giao thức mã hóa HTTPS")

    spoof_lvl, spoof_reason = _detect_brand_spoof(host, reg, trusted)
    if spoof_lvl and spoof_reason:
        hit(0.85 if spoof_lvl >= 2 else 0.75, spoof_reason)

    if ml_prob is not None and not trusted and ml_prob >= 0.55:
        hit(ml_prob * 0.85, f"Mô hình đặc trưng URL đánh giá nguy cơ giả mạo ({ml_prob:.0%})")

    p = noisy_or(ps)
    if trusted:
        p = min(p, 0.05)
        reasons.append({"label": "Tên miền thuộc danh sách chính thức đã biết", "weight": 0})
    return p, reasons
