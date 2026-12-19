"""Bộ nạp mô hình học máy (ML Adapters) theo cơ chế lười (lazy-load) và chịu lỗi an toàn.

Hỗ trợ 3 mô hình độc lập theo Hồ sơ đề tài:
1. `phobert`: Mô hình ngôn ngữ PhoBERT fine-tune (`scam_model/`).
2. `sms_baseline`: Mô hình baseline TF-IDF (từ + ký tự) + SVM/Calibrated (`data/models/sms_baseline.pkl`).
3. `url_model`: Mô hình LightGBM / GradientBoosting đánh giá 17 đặc trưng URL (`data/models/url_model.pkl`).

Nếu bất kỳ mô hình nào chưa được huấn luyện hoặc gặp lỗi thư viện, hệ thống tự động bỏ qua
mà không bao giờ làm gián đoạn API.
"""
from __future__ import annotations

import pickle
from typing import Optional

from config import get_models_dir, get_phobert_dir
from scamlens.entity_analyzer import mask_sensitive
from scamlens.url_analyzer import extract_url_feature_vector

_state: dict = {
    "phobert": {"tried": False, "ok": False, "tok": None, "model": None},
    "baseline": {"mtime": None, "ok": False, "model": None},
    "url": {"mtime": None, "ok": False, "model": None},
}


def reset_models() -> None:
    """Đặt lại trạng thái cache để nạp lại mô hình mới sau khi huấn luyện."""
    _state["phobert"] = {"tried": False, "ok": False, "tok": None, "model": None}
    _state["baseline"] = {"mtime": None, "ok": False, "model": None}
    _state["url"] = {"mtime": None, "ok": False, "model": None}


def _load_phobert() -> bool:
    st = _state["phobert"]
    if st["tried"]:
        return st["ok"]
    st["tried"] = True
    model_dir = get_phobert_dir()
    if not model_dir.exists():
        return False
    try:  # pragma: no cover - chỉ kích hoạt khi có thư mục scam_model/
        import torch  # noqa: F401
        from transformers import AutoModelForSequenceClassification, AutoTokenizer

        st["tok"] = AutoTokenizer.from_pretrained(model_dir, local_files_only=True)
        m = AutoModelForSequenceClassification.from_pretrained(model_dir, local_files_only=True)
        m.eval()
        st["model"] = m
        st["ok"] = True
    except Exception:
        st["ok"] = False
    return st["ok"]


def predict_phobert(text: str) -> Optional[float]:
    """Xác suất lừa đảo (0..1) từ PhoBERT, hoặc None nếu chưa gắn mô hình."""
    if not _load_phobert():
        return None
    try:  # pragma: no cover
        import torch

        st = _state["phobert"]
        norm_input = mask_sensitive(text)
        enc = st["tok"](norm_input, truncation=True, max_length=256, return_tensors="pt")
        with torch.no_grad():
            logits = st["model"](**enc).logits
        return float(torch.softmax(logits, dim=-1)[0][1])
    except Exception:
        return None


def _load_pickle_model(slot: str, filename: str) -> bool:
    path = get_models_dir() / filename
    st = _state[slot]
    if not path.exists():
        st["ok"] = False
        st["model"] = None
        st["mtime"] = None
        return False
    try:
        mtime = path.stat().st_mtime
        if st["mtime"] == mtime and st["ok"]:
            return True
        with path.open("rb") as f:
            obj = pickle.load(f)
        st["model"] = obj["pipeline"] if isinstance(obj, dict) and "pipeline" in obj else obj
        st["mtime"] = mtime
        st["ok"] = True
    except Exception:
        st["ok"] = False
        st["model"] = None
    return st["ok"]


def predict_sms_baseline(text: str) -> Optional[float]:
    """Xác suất lừa đảo (0..1) từ mô hình TF-IDF + SVM đã huấn luyện trên văn bản chuẩn hóa token."""
    if not _load_pickle_model("baseline", "sms_baseline.pkl"):
        return None
    try:
        model = _state["baseline"]["model"]
        standardized = mask_sensitive(text)
        if hasattr(model, "predict_proba"):
            return float(model.predict_proba([standardized])[0][1])
        return None
    except Exception:
        return None


def predict_url_ml(url: str) -> Optional[float]:
    """Xác suất độc hại (0..1) từ mô hình học máy trên 17 đặc trưng URL (LightGBM / GradientBoosting)."""
    if not _load_pickle_model("url", "url_model.pkl"):
        return None
    try:
        model = _state["url"]["model"]
        vec = extract_url_feature_vector(url)
        if hasattr(model, "predict_proba"):
            return float(model.predict_proba([vec])[0][1])
        return None
    except Exception:
        return None


def get_engine_status() -> dict[str, bool]:
    """Kiểm tra trạng thái sẵn sàng của các mô hình ML để hiển thị trên /api/meta và Admin."""
    return {
        "rules": True,
        "phobert": _load_phobert(),
        "sms_baseline": _load_pickle_model("baseline", "sms_baseline.pkl"),
        "url_ml": _load_pickle_model("url", "url_model.pkl"),
    }
