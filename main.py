"""ScamLens — FastAPI backend + phục vụ giao diện web."""
from __future__ import annotations

from collections import defaultdict, deque
from contextlib import asynccontextmanager
import json
import logging
import os
from pathlib import Path
import secrets
import time
from typing import Literal, Optional

from fastapi import Body, Depends, FastAPI, HTTPException, Query, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, ConfigDict, Field

from config import APP_NAME, APP_VERSION, HISTORY_DAYS, RATE_LIMIT_MAX_KEYS, STATIC_DIR
import aws_sync
import db
import kb
from model_service import (
    BCA_SEVEN_GROUPS,
    EMAIL_RE,
    EMERGENCY_HOTLINES,
    SCENARIOS,
    canonical,
    clean_ocr_text,
    detect_kind,
    extract_entities,
    get_engine_status,
    lookup_identifier,
    mask_display,
    mask_sensitive,
    predict_batch,
    predict_text,
)
from security import hash_identifier, hash_password, make_token, read_token, verify_password

BASE_DIR = Path(__file__).resolve().parent

# Nhật ký vận hành an toàn quyền riêng tư: tuyệt đối KHÔNG ghi nội dung tin nhắn / định danh (Bảng 10)
logger = logging.getLogger("scamlens.audit")
if not logger.handlers:
    _handler = logging.StreamHandler()
    _handler.setFormatter(logging.Formatter("[%(asctime)s] %(levelname)s %(message)s"))
    logger.addHandler(_handler)
    logger.setLevel(logging.INFO)


@asynccontextmanager
async def lifespan(_: FastAPI):
    _startup()
    yield


def _startup():
    db.init()
    db.purge_old_history()
    with db.conn() as c:
        if not c.execute("SELECT 1 FROM users WHERE role='admin'").fetchone():
            email = os.getenv("ADMIN_EMAIL", "admin@scamlens.local").lower()
            pw = os.getenv("ADMIN_PASSWORD") or secrets.token_urlsafe(9)
            now_ts = db.now()
            c.execute(
                "INSERT OR IGNORE INTO users(email,name,pw_hash,pw_version,role,consent_at,created_at) VALUES(?,?,?,1,'admin',?,?)",
                (email, "Quản trị viên", hash_password(pw), now_ts, now_ts),
            )
            aws_sync.cognito_register(email, pw, "Quản trị viên", role="admin", ignore_exists=True)
            aws_sync.ddb_put_user({"email": email, "name": "Quản trị viên", "role": "admin", "save_history": 1, "allow_training": 0, "pw_version": 1, "created_at": now_ts})
            if not os.getenv("ADMIN_PASSWORD"):
                print(
                    f"\n[ScamLens] Tài khoản Admin được tạo:  {email}  /  {pw}\n"
                    "           (đặt ADMIN_EMAIL / ADMIN_PASSWORD để tự chọn)\n",
                    flush=True,
                )


app = FastAPI(title=APP_NAME, version=APP_VERSION, lifespan=lifespan)


@app.middleware("http")
async def security_and_privacy_middleware(request: Request, call_next):
    t0 = time.perf_counter()
    response = await call_next(request)
    # Bảo vệ trình duyệt chống clickjacking & MIME sniffing
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    response.headers.setdefault("Permissions-Policy", "camera=(), geolocation=()")
    if request.url.path.startswith("/api/"):
        ms = (time.perf_counter() - t0) * 1000
        # Chỉ ghi method, đường dẫn tĩnh, mã trạng thái & độ trễ — không ghi query/body nhạy cảm
        logger.info("%s %s -> %d (%.1fms)", request.method, request.url.path, response.status_code, ms)
    return response


# --------------------------------------------------------------------------- #
# Lỗi: luôn trả {"detail": "<tiếng Việt>"} để frontend hiển thị rõ ràng
# --------------------------------------------------------------------------- #
FIELD_VI = {
    "text": "Nội dung",
    "items": "Danh sách nội dung",
    "email": "Email",
    "password": "Mật khẩu",
    "current_password": "Mật khẩu hiện tại",
    "new_password": "Mật khẩu mới",
    "value": "Giá trị",
    "question": "Câu hỏi",
    "message": "Nội dung",
    "contact": "Thông tin liên hệ",
    "description": "Mô tả",
    "source_note": "Ghi chú nguồn",
}


@app.exception_handler(RequestValidationError)
async def _validation(_: Request, exc: RequestValidationError):
    msgs = []
    for e in exc.errors():
        field = str(e["loc"][-1]) if e.get("loc") else ""
        name = FIELD_VI.get(field, field or "Dữ liệu")
        t = e.get("type", "")
        if "too_short" in t or t == "missing" or "string_type" in t:
            msgs.append(f"{name} không được để trống hoặc quá ngắn.")
        elif "too_long" in t:
            msgs.append(f"{name} quá dài (tối đa {e.get('ctx', {}).get('max_length', '…')} ký tự).")
        else:
            msgs.append(f"{name} không hợp lệ.")
    return JSONResponse({"detail": " ".join(dict.fromkeys(msgs)) or "Dữ liệu không hợp lệ."}, status_code=422)


# --------------------------------------------------------------------------- #
# Giới hạn tốc độ có kiểm soát bộ nhớ (chống dò quét hàng loạt & chống rò RAM)
# --------------------------------------------------------------------------- #
_hits: dict[str, deque] = defaultdict(deque)


def _prune_rate_limiter(now_ts: float, max_window: int = 120) -> None:
    if len(_hits) <= RATE_LIMIT_MAX_KEYS:
        return
    stale = [k for k, q in _hits.items() if not q or q[-1] < now_ts - max_window]
    for k in stale:
        _hits.pop(k, None)
    if len(_hits) > RATE_LIMIT_MAX_KEYS:
        # Xóa bớt các khóa cũ nhất nếu vẫn vượt ngưỡng
        for k in list(_hits.keys())[: len(_hits) - RATE_LIMIT_MAX_KEYS]:
            _hits.pop(k, None)


def rate_limit(limit: int, window: int = 60):
    def dep(request: Request):
        ip = request.client.host if request.client else "?"
        key = f"{ip}:{request.url.path}"
        t = time.time()
        _prune_rate_limiter(t)
        q = _hits[key]
        while q and q[0] < t - window:
            q.popleft()
        if len(q) >= limit:
            raise HTTPException(429, "Bạn thao tác quá nhanh, vui lòng thử lại sau ít phút.")
        q.append(t)

    return dep


# --------------------------------------------------------------------------- #
# Xác thực & Quản lý tài khoản (C1 & Mục 4.4 Quyền chủ thể dữ liệu)
# --------------------------------------------------------------------------- #
def current_user(request: Request) -> Optional[dict]:
    h = request.headers.get("authorization", "")
    if not h.lower().startswith("bearer "):
        return None
    data = read_token(h[7:].strip())
    if not data:
        return None
    with db.conn() as c:
        row = c.execute("SELECT * FROM users WHERE id=?", (data["uid"],)).fetchone()
    if not row:
        return None
    user = dict(row)
    token_ver = data.get("ver")
    if token_ver is not None and token_ver != user.get("pw_version", 1):
        return None
    return user


def require_user(u=Depends(current_user)) -> dict:
    if not u:
        raise HTTPException(401, "Vui lòng đăng nhập để tiếp tục.")
    return u


def require_admin(u=Depends(require_user)) -> dict:
    if u["role"] != "admin":
        raise HTTPException(403, "Bạn không có quyền truy cập khu vực quản trị.")
    return u


def public_user(u: dict) -> dict:
    return {
        "id": u["id"],
        "email": u["email"],
        "name": u["name"],
        "role": u["role"],
        "save_history": bool(u["save_history"]),
        "allow_training": bool(u["allow_training"]),
        "consent_at": u.get("consent_at"),
        "created_at": u.get("created_at"),
    }


class Strict(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)


class RegisterIn(Strict):
    email: str = Field(min_length=5, max_length=120)
    password: str = Field(min_length=8, max_length=128)
    name: str = Field(default="", max_length=60)


class LoginIn(Strict):
    email: str = Field(min_length=3, max_length=120)
    password: str = Field(min_length=1, max_length=128)


class SettingsIn(Strict):
    save_history: Optional[bool] = None
    allow_training: Optional[bool] = None
    name: Optional[str] = Field(default=None, max_length=60)


class ChangePasswordIn(Strict):
    current_password: str = Field(min_length=1, max_length=128)
    new_password: str = Field(min_length=8, max_length=128)


@app.post("/api/auth/register", dependencies=[Depends(rate_limit(10))])
def register(data: RegisterIn):
    email = data.email.lower()
    if not EMAIL_RE.fullmatch(email):
        raise HTTPException(422, "Email không hợp lệ.")
    display_name = data.name or email.split("@")[0]
    now_ts = db.now()
    with db.conn() as c:
        if c.execute("SELECT 1 FROM users WHERE email=?", (email,)).fetchone():
            raise HTTPException(409, "Email này đã được đăng ký.")
    ok, err_msg = aws_sync.cognito_register(email, data.password, display_name, role="user")
    if not ok:
        status_code = 409 if "đã được đăng ký" in (err_msg or "") else 422
        raise HTTPException(status_code, err_msg or "Không tạo được tài khoản.")
    with db.conn() as c:
        cur = c.execute(
            "INSERT INTO users(email,name,pw_hash,pw_version,consent_at,created_at) VALUES(?,?,?,1,?,?)",
            (email, display_name, hash_password(data.password), now_ts, now_ts),
        )
        uid = cur.lastrowid
        row = c.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
    u = dict(row)
    aws_sync.ddb_put_user(u)
    return {"token": make_token(uid, u["role"], u.get("pw_version", 1)), "user": public_user(u)}


@app.post("/api/auth/login", dependencies=[Depends(rate_limit(15))])
def login(data: LoginIn):
    email = data.email.lower()
    with db.conn() as c:
        row = c.execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()
    if not row:
        # Khôi phục người dùng từ Amazon Cognito nếu Lambda vừa cold-start
        cog_u = aws_sync.cognito_verify_login(email, data.password)
        if not cog_u:
            raise HTTPException(401, "Email hoặc mật khẩu không đúng.")
        now_ts = db.now()
        with db.conn() as c:
            cur = c.execute(
                "INSERT OR IGNORE INTO users(email,name,pw_hash,pw_version,role,consent_at,created_at) VALUES(?,?,?,1,?,?,?)",
                (email, cog_u["name"], hash_password(data.password), cog_u["role"], now_ts, now_ts),
            )
            row = c.execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()
        if row:
            aws_sync.ddb_put_user(dict(row))
    elif not verify_password(data.password, row["pw_hash"]):
        # Kiểm tra lại với Cognito trường hợp mật khẩu mới đổi từ phiên Lambda khác
        cog_u = aws_sync.cognito_verify_login(email, data.password)
        if not cog_u:
            raise HTTPException(401, "Email hoặc mật khẩu không đúng.")
        with db.conn() as c:
            c.execute("UPDATE users SET pw_hash=? WHERE id=?", (hash_password(data.password), row["id"]))
            row = c.execute("SELECT * FROM users WHERE id=?", (row["id"],)).fetchone()
    u = dict(row)
    return {"token": make_token(u["id"], u["role"], u.get("pw_version", 1)), "user": public_user(u)}


@app.get("/api/auth/me")
def me(u=Depends(require_user)):
    return public_user(u)


@app.patch("/api/auth/me")
def update_me(data: SettingsIn, u=Depends(require_user)):
    sets, vals = [], []
    for col in ("save_history", "allow_training"):
        v = getattr(data, col)
        if v is not None:
            sets.append(f"{col}=?")
            vals.append(int(v))
    if data.allow_training:
        sets.append("consent_at=?")
        vals.append(db.now())
    if data.name is not None:
        sets.append("name=?")
        vals.append(data.name)
    if sets:
        with db.conn() as c:
            c.execute(f"UPDATE users SET {', '.join(sets)} WHERE id=?", (*vals, u["id"]))
    with db.conn() as c:
        row = c.execute("SELECT * FROM users WHERE id=?", (u["id"],)).fetchone()
    u_new = dict(row)
    if data.name is not None:
        aws_sync.cognito_update_name(u_new["email"], data.name)
    aws_sync.ddb_put_user(u_new)
    return public_user(u_new)


@app.post("/api/auth/password", dependencies=[Depends(rate_limit(8))])
def change_password(data: ChangePasswordIn, u=Depends(require_user)):
    if not verify_password(data.current_password, u["pw_hash"]):
        raise HTTPException(401, "Mật khẩu hiện tại không đúng.")
    if data.current_password == data.new_password:
        raise HTTPException(422, "Mật khẩu mới cần khác mật khẩu hiện tại.")
    ok, err_msg = aws_sync.cognito_change_password(u["email"], data.new_password)
    if not ok:
        raise HTTPException(422, err_msg or "Không đổi được mật khẩu.")
    new_ver = int(u.get("pw_version") or 1) + 1
    with db.conn() as c:
        c.execute(
            "UPDATE users SET pw_hash=?, pw_version=? WHERE id=?",
            (hash_password(data.new_password), new_ver, u["id"]),
        )
    aws_sync.ddb_put_user({**u, "pw_version": new_ver})
    return {
        "ok": True,
        "token": make_token(u["id"], u["role"], new_ver),
        "message": "Đã đổi mật khẩu và thu hồi các phiên đăng nhập cũ.",
    }


@app.get("/api/auth/export", dependencies=[Depends(rate_limit(10))])
def export_my_data(u=Depends(require_user)):
    """Quyền trích xuất dữ liệu cá nhân theo Luật BVDLCN 91/2025/QH15."""
    with db.conn() as c:
        analyses = [
            {
                "id": r["id"],
                "created_at": r["created_at"],
                "risk_level": r["risk_level"],
                "score": r["score"],
                "scenario": r["scenario"],
                "masked_text": r["masked_text"],
                "summary": r["summary"],
            }
            for r in c.execute(
                "SELECT id,created_at,risk_level,score,scenario,masked_text,summary FROM analyses WHERE user_id=? ORDER BY created_at DESC",
                (u["id"],),
            ).fetchall()
        ]
        reports = [
            dict(r)
            for r in c.execute(
                "SELECT id,kind,value_masked,category,description,status,created_at,reviewed_at FROM reports WHERE user_id=? ORDER BY created_at DESC",
                (u["id"],),
            ).fetchall()
        ]
    return {
        "exported_at": db.now(),
        "policy_note": "Dữ liệu nhạy cảm đã được che tự động trước khi lưu trữ trên ScamLens.",
        "user": public_user(u),
        "analyses": analyses,
        "reports": reports,
    }


@app.delete("/api/auth/me")
def delete_me(u=Depends(require_user)):
    if u["role"] == "admin":
        raise HTTPException(400, "Không thể xóa tài khoản Admin từ giao diện.")
    with db.conn() as c:
        c.execute("DELETE FROM users WHERE id=?", (u["id"],))
    aws_sync.cognito_delete_user(u["email"])
    aws_sync.ddb_delete_user(u["email"])
    return {"ok": True}


# --------------------------------------------------------------------------- #
# Phân tích nội dung, OCR & Tra cứu (C2, C3, C4)
# --------------------------------------------------------------------------- #
class TextInput(Strict):
    text: str = Field(min_length=1, max_length=10000)
    save: Optional[bool] = None  # None = theo cài đặt người dùng
    from_ocr: bool = False


class BatchInput(Strict):
    items: list[str] = Field(min_length=1, max_length=20)


class OcrCleanIn(Strict):
    text: str = Field(min_length=1, max_length=15000)


@app.get("/health")
def health():
    return {"status": "ok"}


@app.get("/api/meta")
def meta():
    return {
        "version": APP_VERSION,
        "scenarios": SCENARIOS,
        "bca_groups": BCA_SEVEN_GROUPS,
        "emergency_hotlines": list(EMERGENCY_HOTLINES.values()),
        "engines": get_engine_status(),
        "chat_suggestions": kb.SUGGESTIONS,
        "publish_threshold": db.PUBLISH_THRESHOLD,
        "history_days": db.HISTORY_DAYS,
    }


@app.post("/api/ocr/clean", dependencies=[Depends(rate_limit(40))])
def ocr_clean(data: OcrCleanIn):
    """Làm sạch nhiễu giao diện ảnh chụp màn hình OCR và xem trước thực thể nhạy cảm."""
    cleaned, fixes = clean_ocr_text(data.text)
    final_text = cleaned or data.text.strip()
    ents = [
        {"kind": e["kind"], "display": mask_display(e["kind"], e["raw"])}
        for e in extract_entities(final_text)
    ]
    return {
        "cleaned_text": final_text,
        "masked_preview": mask_sensitive(final_text),
        "fixes": fixes,
        "entities_detected": ents,
    }


@app.post("/api/analyses/text", dependencies=[Depends(rate_limit(40))])
def analyze_text(data: TextInput, u=Depends(current_user)):
    result = predict_text(data.text, lookup=db.community_lookup, from_ocr=data.from_ocr)
    result["saved_id"] = None
    want_save = data.save if data.save is not None else (bool(u["save_history"]) if u else False)
    if u and want_save:
        stored = {
            k: result[k]
            for k in (
                "engine",
                "summary",
                "risk_level",
                "risk_label",
                "score",
                "pillars",
                "scenario",
                "scenarios",
                "signals",
                "advice",
                "hotlines",
                "disclaimer",
            )
        }
        stored["signals"] = [{**s, "evidence": None} for s in result["signals"]]  # Không lưu trích dẫn nguyên bản
        stored["entities"] = [
            {k: e[k] for k in ("kind", "kind_label", "display", "score", "risk_level", "risk_label")}
            for e in result["entities"]
        ]
        analyzed_text = result.get("cleaned_text") or data.text
        now_ts = db.now()
        masked_txt = mask_sensitive(analyzed_text)[:600]
        scen_name = (result["scenario"] or {}).get("name")
        with db.conn() as c:
            cur = c.execute(
                "INSERT INTO analyses(user_id,created_at,risk_level,score,scenario,masked_text,summary,result_json) VALUES(?,?,?,?,?,?,?,?)",
                (
                    u["id"],
                    now_ts,
                    result["risk_level"],
                    result["score"],
                    scen_name,
                    masked_txt,
                    result["summary"],
                    json.dumps(stored, ensure_ascii=False),
                ),
            )
            result["saved_id"] = cur.lastrowid
        aws_sync.ddb_put_history(
            u["email"],
            now_ts,
            result["risk_level"],
            result["score"],
            scen_name or "",
            masked_txt,
            result["summary"],
            HISTORY_DAYS,
        )
    return result


@app.post("/api/analyses/batch", dependencies=[Depends(rate_limit(15))])
def analyze_batch(data: BatchInput):
    """Kiểm tra nhanh nhiều dòng tin nhắn / đường link cùng lúc (tối đa 20 mục)."""
    valid_items = [x.strip()[:5000] for x in data.items if x and x.strip()]
    if not valid_items:
        raise HTTPException(422, "Danh sách nội dung không được để trống.")
    results = predict_batch(valid_items, lookup=db.community_lookup)
    return {
        "count": len(results),
        "high_risk_count": sum(1 for r in results if r["risk_level"] == "high"),
        "items": results,
    }


class LookupIn(Strict):
    value: str = Field(min_length=3, max_length=500)
    kind: Literal["auto", "phone", "email", "url", "bank_account"] = "auto"


@app.post("/api/lookup", dependencies=[Depends(rate_limit(30))])
def lookup(data: LookupIn):
    kind = None if data.kind == "auto" else data.kind
    return lookup_identifier(data.value, kind, db.community_lookup)


# --------------------------------------------------------------------------- #
# Lịch sử kiểm tra (C6)
# --------------------------------------------------------------------------- #
@app.get("/api/history")
def history(
    risk_level: Optional[str] = Query(default=None),
    q: Optional[str] = Query(default=None, max_length=100),
    u=Depends(require_user),
):
    db.purge_old_history()
    clauses = ["user_id=?"]
    params: list = [u["id"]]
    if risk_level in ("low", "medium", "high"):
        clauses.append("risk_level=?")
        params.append(risk_level)
    if q and q.strip():
        like = f"%{q.strip()}%"
        clauses.append("(masked_text LIKE ? OR summary LIKE ? OR COALESCE(scenario,'') LIKE ?)")
        params.extend([like, like, like])

    where_sql = " AND ".join(clauses)
    with db.conn() as c:
        rows = c.execute(
            f"SELECT * FROM analyses WHERE {where_sql} ORDER BY created_at DESC LIMIT 200",
            tuple(params),
        ).fetchall()
    return {
        "items": [
            {
                "id": r["id"],
                "created_at": r["created_at"],
                "risk_level": r["risk_level"],
                "score": r["score"],
                "scenario": r["scenario"],
                "masked_text": r["masked_text"],
                "summary": r["summary"],
                "result": json.loads(r["result_json"] or "{}"),
            }
            for r in rows
        ]
    }


@app.delete("/api/history/{item_id}")
def delete_history_item(item_id: int, u=Depends(require_user)):
    with db.conn() as c:
        cur = c.execute("DELETE FROM analyses WHERE id=? AND user_id=?", (item_id, u["id"]))
    if not cur.rowcount:
        raise HTTPException(404, "Không tìm thấy mục này.")
    return {"ok": True}


@app.delete("/api/history")
def clear_history(u=Depends(require_user)):
    with db.conn() as c:
        c.execute("DELETE FROM analyses WHERE user_id=?", (u["id"],))
    return {"ok": True}


# --------------------------------------------------------------------------- #
# Báo cáo lừa đảo & Khiếu nại (C5 & Mục 4.4)
# --------------------------------------------------------------------------- #
class ReportIn(Strict):
    value: str = Field(min_length=3, max_length=500)
    kind: Literal["auto", "phone", "email", "url", "bank_account"] = "auto"
    category: str = Field(default="khac", max_length=30)
    description: str = Field(default="", max_length=500)
    consent: bool = False


@app.post("/api/reports", dependencies=[Depends(rate_limit(10))])
def create_report(data: ReportIn, u=Depends(require_user)):
    if not data.consent:
        raise HTTPException(422, "Bạn cần đồng ý để ScamLens lưu và xét duyệt báo cáo này.")
    kind = detect_kind(data.value) if data.kind == "auto" else data.kind
    value = canonical(kind, data.value.strip())
    if not value or (kind == "url" and "." not in value):
        raise HTTPException(422, "Không nhận dạng được giá trị cần báo cáo.")
    cat = data.category if data.category in SCENARIOS else "khac"
    masked = mask_display(kind, value)
    now_ts = db.now()
    with db.conn() as c:
        try:
            cur = c.execute(
                "INSERT INTO reports(user_id,kind,value_hash,value_masked,category,description,created_at) VALUES(?,?,?,?,?,?,?)",
                (u["id"], kind, hash_identifier(kind, value), masked, cat, mask_sensitive(data.description), now_ts),
            )
        except Exception:
            raise HTTPException(409, "Bạn đã báo cáo giá trị này rồi.")
    aws_sync.ddb_put_report(f"{u['id']}-{cur.lastrowid}-{now_ts}", u["email"], kind, masked, cat, "pending", now_ts)
    return {"id": cur.lastrowid, "status": "pending", "kind": kind, "masked": masked}


@app.get("/api/reports/mine")
def my_reports(u=Depends(require_user)):
    with db.conn() as c:
        rows = c.execute(
            "SELECT id,kind,value_masked,category,status,reviewer_note,created_at,reviewed_at FROM reports WHERE user_id=? ORDER BY created_at DESC LIMIT 100",
            (u["id"],),
        ).fetchall()
    return {"items": [dict(r) for r in rows]}


class ComplaintIn(Strict):
    contact: str = Field(min_length=3, max_length=120)
    value: str = Field(default="", max_length=500)
    message: str = Field(min_length=10, max_length=1000)


@app.post("/api/complaints", dependencies=[Depends(rate_limit(5))])
def complaint(data: ComplaintIn):
    kind = detect_kind(data.value) if data.value else None
    val = canonical(kind, data.value) if kind else ""
    h = hash_identifier(kind, val) if (kind and val) else None
    masked = mask_display(kind, val) if (kind and val) else None
    with db.conn() as c:
        cur = c.execute(
            "INSERT INTO complaints(contact,kind,value_hash,value_masked,message,created_at) VALUES(?,?,?,?,?,?)",
            (data.contact, kind, h, masked, mask_sensitive(data.message), db.now()),
        )
    return {"id": cur.lastrowid, "message": "Đã ghi nhận khiếu nại. Chúng tôi sẽ xử lý trong 7 ngày."}


# --------------------------------------------------------------------------- #
# Hỏi đáp RAG tư vấn phòng chống lừa đảo (C7)
# --------------------------------------------------------------------------- #
class ChatIn(Strict):
    question: str = Field(min_length=2, max_length=1000)
    history: list[str] = Field(default_factory=list, max_length=6)


@app.post("/api/chat", dependencies=[Depends(rate_limit(30))])
def chat(data: ChatIn):
    return kb.answer(data.question, history=data.history, lookup=db.community_lookup)


# --------------------------------------------------------------------------- #
# Khu vực Quản trị (Admin Governance, Khiếu nại, Nguồn xác minh & Xuất huấn luyện)
# --------------------------------------------------------------------------- #
@app.get("/api/admin/stats")
def admin_stats(_=Depends(require_admin)):
    with db.conn() as c:
        q = lambda sql: c.execute(sql).fetchone()[0]
        risk_rows = c.execute(
            "SELECT risk_level, COUNT(*) n FROM analyses WHERE risk_level IS NOT NULL GROUP BY risk_level"
        ).fetchall()
        scen_rows = c.execute(
            "SELECT scenario, COUNT(*) n FROM analyses WHERE scenario IS NOT NULL AND scenario != '' GROUP BY scenario ORDER BY n DESC LIMIT 5"
        ).fetchall()
        risk_map = {"high": 0, "medium": 0, "low": 0}
        for r in risk_rows:
            if r["risk_level"] in risk_map:
                risk_map[r["risk_level"]] = r["n"]
        return {
            "users": q("SELECT COUNT(*) FROM users WHERE role='user'"),
            "opt_in_users": q("SELECT COUNT(*) FROM users WHERE role='user' AND allow_training=1"),
            "analyses": q("SELECT COUNT(*) FROM analyses"),
            "opt_in_analyses": q(
                "SELECT COUNT(*) FROM analyses a JOIN users u ON u.id=a.user_id WHERE u.allow_training=1"
            ),
            "reports_pending": q("SELECT COUNT(*) FROM reports WHERE status='pending'"),
            "reports_approved": q("SELECT COUNT(*) FROM reports WHERE status='approved'"),
            "complaints_open": q("SELECT COUNT(*) FROM complaints WHERE status='open'"),
            "verified_blacklist": q("SELECT COUNT(*) FROM verified_list WHERE list_type='blacklist'"),
            "suppressed_count": q("SELECT COUNT(*) FROM verified_list WHERE list_type='suppress'"),
            "risk_breakdown": risk_map,
            "top_scenarios": [{"scenario": r["scenario"], "count": r["n"]} for r in scen_rows],
            "engines": get_engine_status(),
        }


@app.get("/api/admin/reports")
def admin_reports(
    status: str = "pending",
    kind: Optional[str] = None,
    q: Optional[str] = Query(default=None, max_length=100),
    _=Depends(require_admin),
):
    if status not in ("pending", "approved", "rejected"):
        raise HTTPException(422, "Trạng thái không hợp lệ.")
    clauses = ["r.status=?"]
    params: list = [status]
    if kind in ("phone", "email", "url", "bank_account"):
        clauses.append("r.kind=?")
        params.append(kind)
    if q and q.strip():
        like = f"%{q.strip()}%"
        clauses.append("(r.value_masked LIKE ? OR COALESCE(r.description,'') LIKE ?)")
        params.extend([like, like])

    where_sql = " AND ".join(clauses)
    with db.conn() as c:
        rows = c.execute(
            f"""SELECT r.id,r.kind,r.value_masked,r.category,r.description,r.status,r.reviewer_note,r.created_at,r.reviewed_at,
                      (SELECT COUNT(DISTINCT user_id) FROM reports x WHERE x.value_hash=r.value_hash AND x.status='approved') AS approved_count,
                      (SELECT COUNT(DISTINCT user_id) FROM reports x WHERE x.value_hash=r.value_hash) AS total_count,
                      EXISTS(SELECT 1 FROM verified_list v WHERE v.value_hash=r.value_hash AND v.list_type='suppress') AS is_suppressed
               FROM reports r WHERE {where_sql} ORDER BY r.created_at DESC LIMIT 200""",
            tuple(params),
        ).fetchall()
    return {"items": [dict(r) for r in rows], "threshold": db.PUBLISH_THRESHOLD}


class ReviewIn(Strict):
    decision: Literal["approve", "reject", "revoke"]
    note: str = Field(default="", max_length=300)


@app.post("/api/admin/reports/{rid}/review")
def admin_review(rid: int, data: ReviewIn, _=Depends(require_admin)):
    status = "approved" if data.decision == "approve" else "rejected"
    with db.conn() as c:
        cur = c.execute(
            "UPDATE reports SET status=?, reviewer_note=?, reviewed_at=? WHERE id=?",
            (status, mask_sensitive(data.note), db.now(), rid),
        )
    if not cur.rowcount:
        raise HTTPException(404, "Không tìm thấy báo cáo.")
    return {"ok": True, "status": status}


@app.get("/api/admin/complaints")
def admin_complaints(_=Depends(require_admin)):
    with db.conn() as c:
        rows = c.execute(
            "SELECT * FROM complaints ORDER BY status='open' DESC, created_at DESC LIMIT 200"
        ).fetchall()
    keys = (
        "id",
        "contact",
        "kind",
        "value_masked",
        "message",
        "status",
        "resolution",
        "resolution_note",
        "created_at",
        "resolved_at",
    )
    return {"items": [{k: r[k] for k in keys} for r in rows]}


class ResolveComplaintIn(Strict):
    action: Literal["dismiss", "suppress"] = "dismiss"
    note: str = Field(default="", max_length=300)


@app.post("/api/admin/complaints/{cid}/resolve")
def admin_resolve(
    cid: int,
    data: Optional[ResolveComplaintIn] = Body(default=None),
    _=Depends(require_admin),
):
    """Xử lý khiếu nại: có thể giữ nguyên (`dismiss`) hoặc gỡ cảnh báo định danh bị báo nhầm (`suppress`)."""
    action = data.action if data else "dismiss"
    note = mask_sensitive(data.note) if (data and data.note) else ""
    now_ts = db.now()

    with db.conn() as c:
        row = c.execute("SELECT * FROM complaints WHERE id=?", (cid,)).fetchone()
        if not row:
            raise HTTPException(404, "Không tìm thấy khiếu nại.")

        suppressed = False
        if action == "suppress" and row["value_hash"] and row["kind"]:
            c.execute(
                """INSERT INTO verified_list(kind,value_hash,value_masked,list_type,category,source_note,created_at)
                   VALUES(?,?,?,'suppress','khac',?,?)
                   ON CONFLICT(value_hash) DO UPDATE SET list_type='suppress', source_note=excluded.source_note, created_at=excluded.created_at""",
                (
                    row["kind"],
                    row["value_hash"],
                    row["value_masked"] or "***",
                    note or f"Gỡ cảnh báo theo khiếu nại #{cid}",
                    now_ts,
                ),
            )
            suppressed = True

        c.execute(
            "UPDATE complaints SET status='resolved', resolution=?, resolution_note=?, resolved_at=? WHERE id=?",
            (action, note, now_ts, cid),
        )
    return {"ok": True, "action": action, "suppressed": suppressed}


class VerifiedIn(Strict):
    value: str = Field(min_length=3, max_length=500)
    kind: Literal["auto", "phone", "email", "url", "bank_account"] = "auto"
    list_type: Literal["blacklist", "suppress"] = "blacklist"
    category: str = Field(default="khac", max_length=30)
    source_note: str = Field(default="Nguồn cảnh báo công khai cơ quan chức năng", max_length=250)


@app.get("/api/admin/verified")
def admin_list_verified(list_type: Optional[str] = None, _=Depends(require_admin)):
    with db.conn() as c:
        if list_type in ("blacklist", "suppress"):
            rows = c.execute(
                "SELECT id,kind,value_masked,list_type,category,source_note,created_at FROM verified_list WHERE list_type=? ORDER BY created_at DESC LIMIT 300",
                (list_type,),
            ).fetchall()
        else:
            rows = c.execute(
                "SELECT id,kind,value_masked,list_type,category,source_note,created_at FROM verified_list ORDER BY created_at DESC LIMIT 300"
            ).fetchall()
    return {"items": [dict(r) for r in rows]}


@app.post("/api/admin/verified")
def admin_add_verified(data: VerifiedIn, _=Depends(require_admin)):
    """Thêm định danh cảnh báo chính thức (NCA / Bộ Công an) hoặc thêm vào danh sách tạm gỡ cảnh báo."""
    kind = detect_kind(data.value) if data.kind == "auto" else data.kind
    val = canonical(kind, data.value.strip())
    if not val or (kind == "url" and "." not in val):
        raise HTTPException(422, "Không nhận dạng được định danh.")
    h = hash_identifier(kind, val)
    masked = mask_display(kind, val)
    cat = data.category if data.category in SCENARIOS else "khac"
    now_ts = db.now()
    with db.conn() as c:
        c.execute(
            """INSERT INTO verified_list(kind,value_hash,value_masked,list_type,category,source_note,created_at)
               VALUES(?,?,?,?,?,?,?)
               ON CONFLICT(value_hash) DO UPDATE SET
                 list_type=excluded.list_type,
                 category=excluded.category,
                 source_note=excluded.source_note,
                 created_at=excluded.created_at""",
            (kind, h, masked, data.list_type, cat, mask_sensitive(data.source_note), now_ts),
        )
    aws_sync.ddb_put_verified(kind, h, masked, data.list_type, cat, mask_sensitive(data.source_note), now_ts)
    return {"ok": True, "kind": kind, "masked": masked, "list_type": data.list_type}


@app.delete("/api/admin/verified/{vid}")
def admin_delete_verified(vid: int, _=Depends(require_admin)):
    with db.conn() as c:
        cur = c.execute("DELETE FROM verified_list WHERE id=?", (vid,))
    if not cur.rowcount:
        raise HTTPException(404, "Không tìm thấy bản ghi.")
    return {"ok": True}


@app.get("/api/admin/export/training")
def admin_export_training(_=Depends(require_admin)):
    """Xuất dữ liệu huấn luyện lại mô hình: CHỈ lấy bản đã che PII từ người dùng tự bật opt-in (`allow_training=1`)."""
    with db.conn() as c:
        rows = c.execute(
            """SELECT a.created_at, a.risk_level, a.score, a.scenario, a.masked_text
               FROM analyses a JOIN users u ON u.id = a.user_id
               WHERE u.allow_training = 1 AND a.masked_text IS NOT NULL AND a.masked_text != ''
               ORDER BY a.created_at DESC LIMIT 5000"""
        ).fetchall()
    samples = [dict(r) for r in rows]
    return {
        "exported_at": db.now(),
        "count": len(samples),
        "privacy_guarantee": "Chỉ gồm mẫu từ tài khoản opt-in (allow_training=1) và đã thay toàn bộ định danh bằng token chuẩn ([PHONE], [BANK_ACC], [URL], [OTP]...).",
        "samples": samples,
    }


# --------------------------------------------------------------------------- #
# Giao diện tĩnh
# --------------------------------------------------------------------------- #
app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")


@app.get("/", include_in_schema=False)
def home():
    return FileResponse(STATIC_DIR / "index.html")
