"""Cấu hình tập trung của ScamLens — đọc từ biến môi trường với giá trị mặc định an toàn.

Thiết kế theo hàm/thuộc tính động đối với đường dẫn dữ liệu để hỗ trợ đổi `SCAMLENS_DATA`
linh hoạt trong môi trường kiểm thử (pytest) cũng như khi triển khai container / AWS Lambda.
"""
from __future__ import annotations

import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
STATIC_DIR = BASE_DIR / "static"

APP_NAME = "ScamLens"
APP_VERSION = "2.0.0"

# Chính sách lưu trữ & công bố (bám sát mục 4.4 Hồ sơ đề tài & Luật BVDLCN 91/2025/QH15)
HISTORY_DAYS = int(os.getenv("SCAMLENS_HISTORY_DAYS", "90"))
PUBLISH_THRESHOLD = int(os.getenv("SCAMLENS_PUBLISH_THRESHOLD", "3"))
TOKEN_TTL_SECONDS = int(os.getenv("SCAMLENS_TOKEN_TTL", str(7 * 24 * 3600)))

# Giới hạn an toàn cho hệ thống & chống dò quét
MAX_TEXT_LENGTH = 10_000
RATE_LIMIT_MAX_KEYS = 10_000  # Giới hạn bộ nhớ chống tràn RAM khi bị quét từ nhiều IP


def get_data_dir() -> Path:
    """Trả về thư mục dữ liệu hiện hành (ưu tiên biến môi trường SCAMLENS_DATA)."""
    d = Path(os.getenv("SCAMLENS_DATA", BASE_DIR / "data"))
    d.mkdir(parents=True, exist_ok=True)
    return d


def get_models_dir() -> Path:
    """Thư mục chứa các mô hình học máy nhẹ (TF-IDF+SVM baseline, LightGBM/sklearn URL)."""
    env = os.getenv("SCAMLENS_MODELS_DIR")
    if env:
        return Path(env)
    return get_data_dir() / "models"


def get_phobert_dir() -> Path:
    """Thư mục chứa mô hình PhoBERT đã fine-tune."""
    env = os.getenv("SCAMLENS_PHOBERT_DIR")
    return Path(env) if env else (BASE_DIR / "scam_model")


def get_custom_rules_path() -> Path:
    """Tệp JSON quy tắc bổ sung nóng (cho phép cập nhật kịch bản mới không cần sửa code)."""
    env = os.getenv("SCAMLENS_CUSTOM_RULES")
    return Path(env) if env else (get_data_dir() / "custom_rules.json")
