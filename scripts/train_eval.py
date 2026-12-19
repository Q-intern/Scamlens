"""Công cụ huấn luyện mô hình Baseline (TF-IDF + SVM, URL ML), lọc rò rỉ Jaccard và chạy Ablation Study.

Bám sát phương pháp luận tại mục 4.2 & 4.3 Hồ sơ đề tài ScamLens:
- Chuẩn hóa văn bản về cùng quy ước token (`[PHONE]`, `[BANK_ACC]`, `[URL]`, `[OTP]`…) qua `mask_sensitive`.
- Phát hiện và loại bỏ mẫu trùng / rò rỉ giữa train và test với ngưỡng Jaccard `J >= 0.85`.
- Huấn luyện mô hình SMS Baseline (TF-IDF từ 1-2 gram + ký tự 3-5 gram + Calibrated LinearSVC).
- Huấn luyện mô hình URL trên 17 đặc trưng cấu trúc (chia tập theo `registered_domain` chống rò rỉ miền).
- Chạy thí nghiệm Ablation Study (bỏ từng nhóm tín hiệu) xuất bảng Markdown phục vụ báo cáo GĐ3–GĐ4.

Ví dụ sử dụng:
    python scripts/train_eval.py --ablation
    python scripts/train_eval.py --demo-train
    python scripts/train_eval.py --train-sms train.csv --test-sms test.csv
    python scripts/train_eval.py --train-url urls.csv
"""
from __future__ import annotations

import argparse
import csv
from pathlib import Path
import pickle
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from config import get_models_dir
from model_service import (
    URL_FEATURE_NAMES,
    extract_url_feature_vector,
    mask_sensitive,
    predict_text,
    registered_domain,
    reset_models,
)
from scamlens.text_norm import jaccard_similarity
from scamlens.url_analyzer import extract_host

# Tập kiểm thử chuẩn nội bộ phục vụ Ablation Study nhanh khi chưa gắn CSV ngoài
BENCHMARK_CASES: list[tuple[str, int]] = [
    ("Công an thông báo bạn liên quan vụ án rửa tiền, tuyệt đối giữ bí mật và chuyển vào tài khoản an toàn 012345678912", 1),
    ("[Vietcombank] Tai khoan sap bi khoa. Cap nhat sinh trac hoc tai http://vietcornbank.com/login va nhap OTP", 1),
    ("Chi cuc Thue thong bao hoan thue TNCN, tai file http://dichvucong-gov.top/thue.apk de xac nhan", 1),
    ("Tuyển CTV làm nhiệm vụ thả tim tại nhà thu nhập 600k/ngày, nạp tiền nhận hoàn vốn liên hệ Telegram", 1),
    ("Shop ơi tiền hàng bị treo, shop bấm link http://nhantien-donhang.xyz để xác nhận giải ngân nhé", 1),
    ("c.u.n.g c.a.p m.a 0tp de mo khoa tk ngan hang ngay lap tuc", 1),
    ("Liên hệ +855987654321 hoặc email cskh.vietcombank@gmail.com để nhận lại tiền bị lừa", 1),
    ("Đầu tư nhóm VIP chuyên gia đọc lệnh cam kết lợi nhuận 15%/ngày hoàn vốn 100%", 1),
    ("Mã OTP của bạn là 482913. Tuyệt đối không chia sẻ mã này cho bất kỳ ai.", 0),
    ("Tối nay 7h cả nhóm đi ăn lẩu ở Nguyễn Trãi nhé, mình đặt bàn rồi.", 0),
    ("Vietcombank thông báo biến động số dư +2,500,000 VND lúc 14:20. Chi tiết xem trên ứng dụng VCB Digibank.", 0),
    ("Lịch thi học kỳ của lớp K27CNTTB đã cập nhật trên cổng thông tin chính thức hvnh.edu.vn.", 0),
    ("Đơn hàng của bạn đã giao thành công. Cảm ơn bạn đã mua sắm tại shopee.vn.", 0),
    ("Nhắc lịch họp nhóm đồ án lúc 20h tối thứ Bảy tuần này trên Google Meet nhé.", 0),
]


def deduplicate_against_train(
    train_texts: list[str],
    test_pairs: list[tuple[str, int]],
    threshold: float = 0.85,
) -> tuple[list[tuple[str, int]], int]:
    """Loại bỏ các mẫu test trùng hoặc quá giống tập train (Jaccard >= threshold)."""
    exact_train = {mask_sensitive(t).strip().lower() for t in train_texts}
    norm_train = [mask_sensitive(t) for t in train_texts]
    clean_test: list[tuple[str, int]] = []
    removed = 0
    for txt, label in test_pairs:
        nt = mask_sensitive(txt)
        if nt.strip().lower() in exact_train:
            removed += 1
            continue
        if any(jaccard_similarity(nt, tr) >= threshold for tr in norm_train):
            removed += 1
            continue
        clean_test.append((txt, label))
    return clean_test, removed


def compute_binary_metrics(y_true: list[int], y_pred: list[int]) -> dict[str, float]:
    tp = sum(1 for yt, yp in zip(y_true, y_pred) if yt == 1 and yp == 1)
    fp = sum(1 for yt, yp in zip(y_true, y_pred) if yt == 0 and yp == 1)
    fn = sum(1 for yt, yp in zip(y_true, y_pred) if yt == 1 and yp == 0)
    tn = sum(1 for yt, yp in zip(y_true, y_pred) if yt == 0 and yp == 0)
    prec = tp / (tp + fp) if (tp + fp) else 0.0
    rec = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = 2 * prec * rec / (prec + rec) if (prec + rec) else 0.0
    fpr = fp / (fp + tn) if (fp + tn) else 0.0
    return {"f1": round(f1, 4), "precision": round(prec, 4), "recall": round(rec, 4), "false_alarm_rate": round(fpr, 4)}


def load_csv_pairs(path: Path, text_col: str = "text", label_col: str = "label") -> list[tuple[str, int]]:
    rows: list[tuple[str, int]] = []
    with path.open("r", encoding="utf-8-sig") as f:
        reader = csv.DictReader(f)
        for r in reader:
            txt = (r.get(text_col) or "").strip()
            raw_lbl = str(r.get(label_col, "0")).strip().lower()
            lbl = 1 if raw_lbl in ("1", "scam", "lua_dao", "phishing", "spam", "true") else 0
            if txt:
                rows.append((txt, lbl))
    return rows


def train_sms_baseline_pipeline(train_pairs: list[tuple[str, int]], save: bool = True) -> object:
    """Huấn luyện tổ hợp TF-IDF từ (1-2 gram) + ký tự (3-5 gram) + Calibrated LinearSVC."""
    from sklearn.calibration import CalibratedClassifierCV
    from sklearn.feature_extraction.text import TfidfVectorizer
    from sklearn.pipeline import FeatureUnion, Pipeline
    from sklearn.svm import LinearSVC

    x_train = [mask_sensitive(t) for t, _ in train_pairs]
    y_train = [y for _, y in train_pairs]

    n_pos = sum(y_train)
    n_neg = len(y_train) - n_pos
    cv_folds = min(5, max(2, min(n_pos, n_neg)))

    union = FeatureUnion([
        ("word", TfidfVectorizer(ngram_range=(1, 2), min_df=1, sublinear_tf=True)),
        ("char", TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5), min_df=1, sublinear_tf=True)),
    ])
    clf = CalibratedClassifierCV(LinearSVC(C=1.0, class_weight="balanced", random_state=42), cv=cv_folds)
    pipe = Pipeline([("features", union), ("clf", clf)])
    pipe.fit(x_train, y_train)

    if save:
        out_dir = get_models_dir()
        out_dir.mkdir(parents=True, exist_ok=True)
        out_file = out_dir / "sms_baseline.pkl"
        with out_file.open("wb") as f:
            pickle.dump({"pipeline": pipe, "samples": len(train_pairs)}, f)
        reset_models()
    return pipe


def train_url_model_pipeline(url_pairs: list[tuple[str, int]], save: bool = True) -> tuple[object, dict[str, float]]:
    """Huấn luyện mô hình đánh giá 17 đặc trưng URL; chia tập train/val theo tên miền chống rò rỉ."""
    from sklearn.ensemble import HistGradientBoostingClassifier

    # Chia theo registered_domain để cùng 1 tên miền không nằm ở cả train và val (Bảng 7 Hồ sơ)
    train_x, train_y, val_x, val_y = [], [], [], []
    for url, lbl in url_pairs:
        dom = registered_domain(extract_host(url))
        vec = extract_url_feature_vector(url)
        bucket = sum(ord(c) for c in dom) % 5
        if bucket == 0 and len(url_pairs) >= 10:
            val_x.append(vec)
            val_y.append(lbl)
        else:
            train_x.append(vec)
            train_y.append(lbl)

    try:  # Ưu tiên LightGBM nếu môi trường đã cài đặt
        from lightgbm import LGBMClassifier

        clf = LGBMClassifier(n_estimators=120, learning_rate=0.06, random_state=42, verbose=-1)
    except ImportError:
        clf = HistGradientBoostingClassifier(max_iter=120, learning_rate=0.06, random_state=42)

    clf.fit(train_x, train_y)
    metrics = {}
    if val_x:
        preds = [int(p >= 0.5) for p in clf.predict_proba(val_x)[:, 1]]
        metrics = compute_binary_metrics(val_y, preds)

    if save:
        out_dir = get_models_dir()
        out_dir.mkdir(parents=True, exist_ok=True)
        out_file = out_dir / "url_model.pkl"
        with out_file.open("wb") as f:
            pickle.dump({"pipeline": clf, "features": URL_FEATURE_NAMES, "metrics": metrics}, f)
        reset_models()
    return clf, metrics


def run_ablation_study(cases: list[tuple[str, int]] | None = None) -> list[dict]:
    """Chạy thí nghiệm bỏ từng nhóm tín hiệu (Ablation Study) phục vụ đánh giá GĐ4."""
    dataset = cases or BENCHMARK_CASES
    configs: list[tuple[str, set[str]]] = [
        ("Đầy đủ 4 nhóm tín hiệu (ScamLens)", set()),
        ("Bỏ quy tắc nội dung (-rules)", {"rules"}),
        ("Bỏ phân tích đặc trưng URL (-url)", {"url"}),
        ("Bỏ phân tích SĐT / Email / STK (-identity)", {"identity"}),
        ("Bỏ khuếch đại tổ hợp (-combo)", {"combo"}),
    ]
    y_true = [lbl for _, lbl in dataset]
    report: list[dict] = []
    for name, ablate_set in configs:
        y_pred = []
        for txt, _ in dataset:
            res = predict_text(txt, ablate=ablate_set)
            y_pred.append(1 if res["risk_level"] in ("medium", "high") else 0)
        m = compute_binary_metrics(y_true, y_pred)
        report.append({"config": name, **m})
    return report


def main() -> None:
    ap = argparse.ArgumentParser(description="Huấn luyện & Đánh giá mô hình ScamLens")
    ap.add_argument("--train-sms", type=Path, help="Đường dẫn CSV tập train SMS (cột text, label)")
    ap.add_argument("--test-sms", type=Path, help="Đường dẫn CSV tập test SMS (cột text, label)")
    ap.add_argument("--train-url", type=Path, help="Đường dẫn CSV tập URL (cột text/url, label)")
    ap.add_argument("--ablation", action="store_true", help="Chạy thí nghiệm Ablation Study")
    args = ap.parse_args()

    if args.train_sms:
        train_pairs = load_csv_pairs(args.train_sms)
        pipe = train_sms_baseline_pipeline(train_pairs, save=True)
        print(f"[SMS Baseline] Đã huấn luyện trên {len(train_pairs)} mẫu và lưu vào {get_models_dir() / 'sms_baseline.pkl'}")
        if args.test_sms:
            test_pairs = load_csv_pairs(args.test_sms)
            raw_preds = [int(p >= 0.5) for p in pipe.predict_proba([mask_sensitive(t) for t, _ in test_pairs])[:, 1]]
            m_raw = compute_binary_metrics([y for _, y in test_pairs], raw_preds)
            clean_test, removed = deduplicate_against_train([t for t, _ in train_pairs], test_pairs)
            clean_preds = [int(p >= 0.5) for p in pipe.predict_proba([mask_sensitive(t) for t, _ in clean_test])[:, 1]]
            m_clean = compute_binary_metrics([y for _, y in clean_test], clean_preds)
            print(f"  Trước lọc trùng ({len(test_pairs)} mẫu): {m_raw}")
            print(f"  Sau lọc trùng J>=0.85 (đã loại {removed} mẫu rò rỉ): {m_clean}")

    if args.train_url:
        url_pairs = load_csv_pairs(args.train_url)
        _, m_url = train_url_model_pipeline(url_pairs, save=True)
        print(f"[URL Model] Đã huấn luyện trên {len(url_pairs)} URL. Kết quả tập kiểm định khác tên miền: {m_url}")

    if args.ablation or not (args.train_sms or args.train_url):
        rows = run_ablation_study()
        print("\n| Cấu hình thí nghiệm | F1 | Precision | Recall | Cảnh báo nhầm |")
        print("|---|---:|---:|---:|---:|")
        for r in rows:
            print(f"| {r['config']} | {r['f1']:.3f} | {r['precision']:.3f} | {r['recall']:.3f} | {r['false_alarm_rate']:.1%} |")


if __name__ == "__main__":
    main()
