import importlib, os, sys, tempfile
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
os.environ["SCAMLENS_DATA"] = tempfile.mkdtemp()
os.environ["ADMIN_PASSWORD"] = "Admin12345"
from fastapi.testclient import TestClient
import main
import pytest


@pytest.fixture(scope="module")
def client():
    with TestClient(main.app) as c:
        yield c


def reg(c, email):
    r = c.post("/api/auth/register", json={"email": email, "password": "matkhau123", "name": "T"})
    assert r.status_code == 200, r.text
    return {"Authorization": "Bearer " + r.json()["token"]}


def test_health_and_home(client):
    assert client.get("/health").json() == {"status": "ok"}
    assert "ScamLens" in client.get("/").text
    assert client.get("/static/app.js").status_code == 200


def test_analyze_high_and_errors(client):
    r = client.post("/api/analyses/text", json={"text": "Cong an thong bao ban lien quan vu an rua tien, khong duoc tiet lo, chuyen vao tai khoan an toan"})
    d = r.json()
    assert r.status_code == 200 and d["risk_level"] == "high" and d["scenario"]["key"] == "cong_an"
    # lỗi trả chuỗi tiếng Việt, không phải list
    for body in ({"text": ""}, {"text": "   "}, {}, {"text": "x" * 10001}):
        r = client.post("/api/analyses/text", json=body)
        assert r.status_code == 422 and isinstance(r.json()["detail"], str), body


def test_legit_not_flagged(client):
    d = client.post("/api/analyses/text", json={"text": "Mã OTP của bạn là 482913. Tuyệt đối không chia sẻ mã này cho bất kỳ ai."}).json()
    assert d["risk_level"] == "low"
    d = client.post("/api/analyses/text", json={"text": "Tối nay đi ăn lẩu nhé"}).json()
    assert d["risk_level"] == "low" and d["score"] == 0


def test_history_masks_and_deletes(client):
    h = reg(client, "a@x.vn")
    txt = "Vui long cung cap ma OTP 123456 va chuyen khoan vao STK 0123456789012 lien he 0912345678"
    r = client.post("/api/analyses/text", json={"text": txt}, headers=h).json()
    assert r["saved_id"]
    items = client.get("/api/history", headers=h).json()["items"]
    t = items[0]["masked_text"]
    assert "123456" not in t.replace("0123456789012", "") and "0912345678" not in t and "[OTP]" in t and "[PHONE]" in t
    assert client.delete(f"/api/history/{items[0]['id']}", headers=h).status_code == 200
    assert client.get("/api/history", headers=h).json()["items"] == []
    assert client.get("/api/history").status_code == 401


def test_anonymous_not_saved(client):
    r = client.post("/api/analyses/text", json={"text": "abc chuyen khoan phi 500k"}).json()
    assert r["saved_id"] is None


def test_report_threshold_flow(client):
    phone = "0987654321"
    admin = client.post("/api/auth/login", json={"email": "admin@scamlens.local", "password": "Admin12345"}).json()
    ah = {"Authorization": "Bearer " + admin["token"]}
    assert client.post("/api/reports", json={"value": phone, "consent": True}).status_code == 401
    hs = [reg(client, f"u{i}@x.vn") for i in range(3)]
    assert client.post("/api/reports", json={"value": phone}, headers=hs[0]).status_code == 422  # thiếu đồng ý
    ids = []
    for h in hs:
        r = client.post("/api/reports", json={"value": phone, "consent": True, "category": "cong_an"}, headers=h)
        assert r.status_code == 200, r.text
        ids.append(r.json()["id"])
    assert client.post("/api/reports", json={"value": phone, "consent": True}, headers=hs[0]).status_code == 409
    assert client.get("/api/admin/reports", headers=hs[0]).status_code == 403
    # chưa duyệt → chưa công bố
    assert client.post("/api/lookup", json={"value": phone}).json()["community"]["published"] is False
    for i in ids[:2]:
        client.post(f"/api/admin/reports/{i}/review", json={"decision": "approve"}, headers=ah)
    assert client.post("/api/lookup", json={"value": phone}).json()["community"]["published"] is False  # mới 2 < 3
    client.post(f"/api/admin/reports/{ids[2]}/review", json={"decision": "approve"}, headers=ah)
    d = client.post("/api/lookup", json={"value": "098 765 4321"}).json()
    assert d["community"]["published"] and d["community"]["count"] == 3 and d["risk_level"] == "high"
    # trong tin nhắn cũng được đối chiếu
    m = client.post("/api/analyses/text", json={"text": f"Lien he {phone} de nhan viec"}).json()
    assert any(e.get("community", {}).get("published") for e in m["entities"] if e["kind"] == "phone")
    # DB không lưu SĐT dạng rõ
    import db
    with db.conn() as c:
        assert not c.execute("SELECT 1 FROM reports WHERE value_hash LIKE ? OR value_masked=?", (f"%{phone}%", phone)).fetchone()


def test_lookup_kinds(client):
    d = client.post("/api/lookup", json={"value": "vietcornbank.com"}).json()
    assert d["kind"] == "url" and d["risk_level"] == "high"
    assert client.post("/api/lookup", json={"value": "vietcombank.com.vn"}).json()["risk_level"] == "low"
    assert client.post("/api/lookup", json={"value": "+85512345678"}).json()["kind"] == "phone"
    assert client.post("/api/lookup", json={"value": "cskh.bank@gmail.com"}).json()["risk_level"] == "medium"


def test_chat_and_complaint(client):
    d = client.post("/api/chat", json={"question": "Có người tự xưng công an gọi bảo tôi chuyển tiền thì làm sao?"}).json()
    assert d["matched"] and "công an" in d["answer"].lower()
    assert not client.post("/api/chat", json={"question": "thời tiết hôm nay"}).json()["matched"]
    assert client.post("/api/complaints", json={"contact": "a@b.vn", "message": "Số của tôi bị báo cáo nhầm"}).status_code == 200


def test_delete_account_cascades(client):
    h = reg(client, "del@x.vn")
    client.post("/api/analyses/text", json={"text": "chuyen khoan phi 500k"}, headers=h)
    assert client.delete("/api/auth/me", headers=h).status_code == 200
    assert client.get("/api/auth/me", headers=h).status_code == 401
