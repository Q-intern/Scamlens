"""Bộ máy hợp nhất đa tín hiệu của ScamLens (Facade điều phối `scamlens.*`).

Kết hợp 4 nhóm tín hiệu theo Bảng 6 Hồ sơ đề tài:
1. Nội dung tin nhắn: Quy tắc ngữ nghĩa (kèm giải mã teencode/lách luật) + PhoBERT / TF-IDF+SVM.
2. Đường link (URL): 17 đặc trưng cấu trúc + nhận diện giả mạo thương hiệu + mô hình URL ML.
3. Định danh (SĐT, email, STK): Đối chiếu CSDL cộng đồng đã duyệt, danh sách xác minh & bất thường định dạng.
4. Sự kết hợp (Combo): Khuếch đại có kiểm soát khi nhiều nhóm tín hiệu nguy hiểm cùng xuất hiện.
"""
from __future__ import annotations

from typing import Callable, Optional

from scamlens.entity_analyzer import (
    EMAIL_RE,
    KIND_LABEL,
    LEVEL_LABEL,
    Lookup,
    analyze_email,
    analyze_entity as _analyze_entity,
    analyze_phone,
    canonical,
    detect_kind,
    extract_entities,
    level_of,
    mask_display,
    mask_sensitive,
    normalize_phone,
)
from scamlens.ml_adapters import (
    get_engine_status,
    predict_phobert,
    predict_sms_baseline,
    predict_url_ml,
    reset_models,
)
from scamlens.rules_catalog import (
    ADVICE_BY_SCENARIO,
    BCA_SEVEN_GROUPS,
    BENIGN_OTP,
    BRANDS,
    DISCLAIMER,
    EMERGENCY_HOTLINES,
    OFFICIAL_DOMAINS,
    OTP_NOTICE,
    SCENARIOS,
    detect_relevant_hotlines,
    get_active_rules,
)
from scamlens.text_norm import clean_ocr_text, deobfuscate, fold, strip_invisible
from scamlens.url_analyzer import (
    URL_FEATURE_NAMES,
    analyze_url,
    extract_url_feature_vector,
    extract_url_features,
    noisy_or,
    registered_domain,
)

__all__ = [
    "EMAIL_RE",
    "SCENARIOS",
    "BCA_SEVEN_GROUPS",
    "EMERGENCY_HOTLINES",
    "KIND_LABEL",
    "LEVEL_LABEL",
    "DISCLAIMER",
    "BRANDS",
    "OFFICIAL_DOMAINS",
    "URL_FEATURE_NAMES",
    "fold",
    "deobfuscate",
    "clean_ocr_text",
    "extract_entities",
    "normalize_phone",
    "mask_sensitive",
    "mask_display",
    "detect_kind",
    "canonical",
    "analyze_url",
    "analyze_phone",
    "analyze_email",
    "analyze_entity",
    "lookup_identifier",
    "predict_text",
    "predict_batch",
    "extract_url_features",
    "extract_url_feature_vector",
    "get_engine_status",
    "reset_models",
]


def analyze_entity(kind: str, raw: str, lookup: Optional[Lookup] = None, use_ml: bool = True) -> dict:
    """Phân tích một thực thể đơn lẻ kèm tra cứu cộng đồng và mô hình URL ML (nếu bật)."""
    url_fn = predict_url_ml if use_ml else None
    return _analyze_entity(kind, raw, lookup=lookup, url_ml_fn=url_fn)


def lookup_identifier(raw: str, kind: Optional[str] = None, lookup: Optional[Lookup] = None) -> dict:
    """Tra cứu độc lập SĐT / email / URL / số tài khoản (luồng C4)."""
    kind = kind if kind in ("url", "phone", "email", "bank_account") else detect_kind(raw)
    ent = analyze_entity(kind, raw.strip(), lookup)
    if ent["risk_level"] == "high":
        advice = [
            "Không liên hệ, không bấm vào đường dẫn, không chuyển tiền.",
            "Chặn người gửi và gửi báo cáo lên ScamLens để cảnh báo cộng đồng.",
        ]
    elif ent["risk_level"] == "medium":
        advice = [
            "Xác minh độc lập qua kênh chính thức (website / tổng đài tự tra cứu) trước khi phản hồi.",
            "Tuyệt đối không cung cấp mã OTP, mật khẩu, CVV hay ảnh chụp CCCD.",
        ]
    else:
        advice = [
            "Chưa thấy dấu hiệu rõ ràng — điều đó không đồng nghĩa an toàn tuyệt đối.",
            "Nếu bị yêu cầu chuyển tiền, cài file .apk hoặc đọc OTP, hãy dừng lại ngay.",
        ]
    ent["advice"] = advice
    ent["disclaimer"] = DISCLAIMER
    return ent


def predict_text(
    text: str,
    lookup: Optional[Lookup] = None,
    *,
    from_ocr: bool = False,
    ablate: Optional[set[str]] = None,
) -> dict:
    """Phân tích toàn diện nội dung tin nhắn / ảnh chụp OCR (luồng C2 & C3).

    Tham số:
    - `from_ocr`: Nếu `True`, tự động dọn nhiễu giao diện ảnh chụp màn hình & nối URL/SĐT bị gãy.
    - `ablate`: Tập các nhóm tín hiệu cần tắt để chạy thí nghiệm Ablation Study ở GĐ4
      (`{"rules", "ml", "url", "identity", "combo"}`).
    """
    disabled = ablate or set()
    ocr_fixes: list[str] = []

    if from_ocr:
        cleaned, ocr_fixes = clean_ocr_text(text)
        text = cleaned if cleaned else strip_invisible(text).strip()
    else:
        text = strip_invisible(text).strip()

    norm = fold(text)
    deobf = deobfuscate(text)
    signals: list[dict] = []
    highlights: list[dict] = []
    scen_score: dict[str, float] = {}

    benign_otp = bool(BENIGN_OTP.search(norm) or BENIGN_OTP.search(deobf))
    otp_notice = bool(OTP_NOTICE.search(norm) or OTP_NOTICE.search(deobf))
    legit_notice = benign_otp and otp_notice

    # 1. Tín hiệu quy tắc nội dung (2 lượt: lượt 1 trên văn bản gốc giữ vị trí, lượt 2 chống lách luật/viết tắt)
    triggered_ids: set[str] = set()
    if "rules" not in disabled:
        for rid, label, w, scen, rx in get_active_rules():
            if rid == "otp_request" and benign_otp:
                continue
            m = rx.search(norm)
            if m:
                triggered_ids.add(rid)
                phrase = text[m.start():m.end()].strip()
                signals.append({
                    "id": rid,
                    "kind": "text",
                    "label": label,
                    "weight": int(round(w * 100)),
                    "category": scen,
                    "evidence": phrase,
                })
                if 2 <= len(phrase) <= 80:
                    highlights.append({"text": phrase, "label": label})
                if scen:
                    scen_score[scen] = 1.0 - (1.0 - scen_score.get(scen, 0.0)) * (1.0 - w)
                continue

            # Lượt 2: đối chiếu trên chuỗi đã giải mã viết tắt / ký tự ngăn cách (teencode / obfuscation)
            m2 = rx.search(deobf)
            if m2:
                triggered_ids.add(rid)
                ev = deobf[m2.start():m2.end()].strip()
                signals.append({
                    "id": rid,
                    "kind": "text",
                    "label": label + " (phát hiện qua viết tắt / lách ký tự)",
                    "weight": int(round(w * 100)),
                    "category": scen,
                    "evidence": ev,
                })
                if scen:
                    scen_score[scen] = 1.0 - (1.0 - scen_score.get(scen, 0.0)) * (1.0 - w)

    # 2. Trích xuất & đánh giá thực thể (URL + SĐT / Email / STK)
    ents = extract_entities(text)
    entities: list[dict] = []
    url_ps: list[float] = []
    id_ps: list[float] = []
    seen = set()
    use_ml = "ml" not in disabled

    for e in ents:
        if e["kind"] == "url" and "url" in disabled:
            continue
        if e["kind"] != "url" and "identity" in disabled:
            continue
        key = (e["kind"], canonical(e["kind"], e["raw"]))
        if key in seen:
            continue
        seen.add(key)
        info = analyze_entity(e["kind"], e["raw"], lookup=lookup, use_ml=use_ml)
        info["raw_text"] = e["raw"]
        entities.append(info)
        if info["score"] > 0:
            if e["kind"] == "url":
                url_ps.append(info["score"] / 100.0 * 0.9)
            else:
                id_ps.append(info["score"] / 100.0)
            top = max(info["reasons"], key=lambda r: r["weight"], default=None)
            if top and top["weight"] > 0:
                sig_kind = (
                    "community"
                    if info["community"] and info["community"].get("published")
                    else e["kind"]
                )
                signals.append({
                    "id": f"ent_{e['kind']}",
                    "kind": sig_kind,
                    "label": f"{info['kind_label']} {info['display']}: {top['label']}",
                    "weight": info["score"],
                    "category": None,
                })
        if e["kind"] in ("url", "phone", "email") and info["score"] >= 30:
            highlights.append({"text": e["raw"], "label": f"{info['kind_label']} đáng ngờ"})

    # 3. Suy luận ngữ cảnh kết hợp thực thể & kịch bản
    bad_url = any(e["kind"] == "url" and e["score"] >= 50 for e in entities)
    if "ngan_hang" in scen_score and (triggered_ids & {"otp_request", "lock_threat", "bank_verify", "credit_card_scam"} or bad_url):
        scen_score["ngan_hang"] = max(scen_score["ngan_hang"], 0.45)
    if "dich_vu_cong" in scen_score and (bad_url or triggered_ids & {"remote_app", "click_link", "otp_request"}):
        scen_score["dich_vu_cong"] = max(scen_score["dich_vu_cong"], 0.48)
    if "thanh_toan" in scen_score and (bad_url or "money_demand" in triggered_ids):
        scen_score["thanh_toan"] = max(scen_score["thanh_toan"], 0.40)

    has_acct = any(e["kind"] == "bank_account" for e in entities)
    if "combo" not in disabled and has_acct and ("money_demand" in triggered_ids or "friend_impersonation" in triggered_ids):
        signals.append({
            "id": "acct_transfer",
            "kind": "text",
            "label": "Yêu cầu chuyển tiền trực tiếp đến một số tài khoản cụ thể",
            "weight": 30,
            "category": None,
        })

    # 4. Mô hình học máy nội dung (PhoBERT ưu tiên, dự phòng TF-IDF+SVM baseline)
    engine_parts = ["rules-v2"]
    if use_ml:
        mp = predict_phobert(text)
        if mp is not None:
            engine_parts.append("phobert")
            if mp >= 0.50 and not legit_notice:
                signals.append({
                    "id": "phobert",
                    "kind": "model",
                    "label": f"Mô hình PhoBERT nhận diện ngữ nghĩa giống tin lừa đảo ({mp:.0%})",
                    "weight": int(round(mp * 85)),
                    "category": None,
                })
        else:
            bp = predict_sms_baseline(text)
            if bp is not None:
                engine_parts.append("tfidf-svm")
                if bp >= 0.58 and not legit_notice:
                    signals.append({
                        "id": "sms_baseline",
                        "kind": "model",
                        "label": f"Mô hình học máy SMS đánh giá nội dung có nguy cơ lừa đảo ({bp:.0%})",
                        "weight": int(round(bp * 72)),
                        "category": None,
                    })

    if use_ml and get_engine_status().get("url_ml"):
        engine_parts.append("url-ml")
    engine = "+".join(engine_parts)

    # 5. Tổng hợp điểm rủi ro cuối cùng & phân rã 4 trụ cột tín hiệu (Bảng 6)
    sig_ps = [s["weight"] / 100.0 for s in signals if s["kind"] in ("text", "model")]
    if sig_ps and max(sig_ps) < 0.30:
        sig_ps = [p * 0.75 for p in sig_ps]  # Giảm cảnh báo nhầm khi chỉ có tín hiệu đơn lẻ yếu

    ent_ps = url_ps + id_ps
    strong = sum(1 for p in sig_ps if p >= 0.30) + sum(1 for p in ent_ps if p >= 0.30)
    overall = noisy_or(sig_ps + ent_ps)

    combo_bonus = 0
    if "combo" not in disabled and strong >= 3:
        overall = min(0.98, overall + 0.06)
        combo_bonus = 6
        signals.append({
            "id": "combo",
            "kind": "combo",
            "label": "Nhiều nhóm tín hiệu rủi ro cùng xuất hiện trong một tin nhắn",
            "weight": 6,
            "category": None,
        })

    if legit_notice and overall < 0.60:
        overall *= 0.4

    level = level_of(overall)
    score = int(round(overall * 100))
    signals.sort(key=lambda s: -s["weight"])

    pillars = {
        "content": int(round(noisy_or(sig_ps) * 100)) if sig_ps else 0,
        "url": int(round(noisy_or(url_ps) * 100)) if url_ps else 0,
        "identity": int(round(noisy_or(id_ps) * 100)) if id_ps else 0,
        "combo": min(100, combo_bonus + (25 if has_acct and "acct_transfer" in {s["id"] for s in signals} else 0) + (20 if strong >= 2 else 0)),
    }

    scenarios = sorted(
        (
            {
                "key": k,
                "name": SCENARIOS[k],
                "bca_group": BCA_SEVEN_GROUPS.get(k, ""),
                "score": int(round(v * 100)),
            }
            for k, v in scen_score.items()
            if v >= 0.30 or (v >= 0.20 and level != "low")
        ),
        key=lambda s: -s["score"],
    )
    top_scenario = scenarios[0] if scenarios and level != "low" else None

    # 6. Lời khuyên hành động & danh bạ khẩn cấp
    advice: list[str] = []
    if level == "low" and not signals:
        advice = [
            "Chưa thấy dấu hiệu lừa đảo rõ ràng, nhưng điều đó không đồng nghĩa an toàn tuyệt đối.",
            "Nếu người gửi yêu cầu chuyển tiền, cài tệp .apk, cung cấp OTP hay bấm link lạ, hãy dừng lại và xác minh qua kênh chính thức.",
        ]
    else:
        if top_scenario:
            advice.append(ADVICE_BY_SCENARIO[top_scenario["key"]])
        if level == "high":
            advice = [
                "Không bấm link, không cài file .apk, không gọi lại số trong tin, không chuyển tiền và tuyệt đối không đọc mã OTP / mật khẩu / CVV / CCCD."
            ] + advice
            advice.append("Chặn người gửi và dùng nút “Báo cáo lừa đảo” bên dưới để cảnh báo cộng đồng.")
            advice.append("Nếu đã lỡ chuyển tiền hoặc lộ OTP: gọi ngay đường dây nóng 24/7 của ngân hàng để khóa tài khoản/thẻ, lưu bằng chứng và trình báo công an gần nhất.")
        elif level == "medium":
            advice = [
                "Chưa nên làm theo yêu cầu trong tin. Hãy tự tìm số điện thoại hoặc mở ứng dụng chính thức để kiểm chứng."
            ] + advice
            advice.append("Trao đổi với người thân trước khi phản hồi; không cung cấp OTP, mật khẩu hay ảnh chụp giấy tờ cá nhân.")
        else:
            advice.append("Có một vài chi tiết cần lưu ý — vẫn nên kiểm tra kỹ nguồn gửi trước khi thao tác.")

    hotlines = detect_relevant_hotlines(deobf, is_urgent=(level == "high"))

    # 7. Câu tóm tắt tiếng Việt dễ hiểu
    labels = [s["label"].replace(" (phát hiện qua viết tắt / lách ký tự)", "") for s in signals if s["kind"] in ("text", "model")][:3]
    if level == "low" and legit_notice:
        summary = "Rủi ro THẤP: giống tin thông báo mã OTP thật, có nhắc không chia sẻ mã. Tuyệt đối không đưa mã này cho bất kỳ ai."
    elif level == "low" and not signals:
        summary = "Rủi ro THẤP: chưa thấy dấu hiệu lừa đảo rõ ràng trong nội dung."
    else:
        head = f"Rủi ro {LEVEL_LABEL[level].upper()}"
        bits = [l[0].lower() + l[1:] for l in labels]
        ent_bad = [e for e in entities if e["score"] >= 60 and e["kind"] in ("url", "phone", "email")]
        if ent_bad:
            bits.append("có định danh đáng ngờ (" + ", ".join(e["kind_label"].lower() for e in ent_bad[:2]) + ")")
        summary = f"{head}: " + ("; ".join(bits) if bits else "một số dấu hiệu đáng chú ý") + "."

    seen_h, uniq_h = set(), []
    for h in highlights:
        if h["text"] not in seen_h:
            seen_h.add(h["text"])
            uniq_h.append(h)

    return {
        "status": "ok",
        "engine": engine,
        "message": summary,
        "summary": summary,
        "cleaned_text": text,
        "ocr_fixes": ocr_fixes,
        "text_length": len(text),
        "label": "lua_dao" if level == "high" else "nghi_ngo" if level == "medium" else "binh_thuong",
        "risk_level": level,
        "risk_label": LEVEL_LABEL[level],
        "score": score,
        "pillars": pillars,
        "scenario": top_scenario,
        "scenarios": scenarios,
        "signals": signals,
        "highlights": uniq_h,
        "entities": entities,
        "advice": advice,
        "hotlines": hotlines,
        "disclaimer": DISCLAIMER,
    }


def predict_batch(items: list[str], lookup: Optional[Lookup] = None) -> list[dict]:
    """Phân tích hàng loạt nhiều tin nhắn / đường link (phục vụ kiểm tra nhanh hoặc đánh giá tập mẫu)."""
    return [predict_text(item, lookup=lookup) for item in items if item and item.strip()]
