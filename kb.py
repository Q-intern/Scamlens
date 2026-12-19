"""Hỏi đáp phòng chống lừa đảo (C7): truy xuất BM25 nâng cao trên kho khuyến cáo chính thống,
kết hợp phân loại nhanh nếu người dùng dán trực tiếp tin nhắn nghi ngờ, hỗ trợ ngữ cảnh hội thoại,
danh bạ tổng đài khẩn cấp 24/7 và adapter mở rộng cho Amazon Bedrock.
"""
from __future__ import annotations

from collections import Counter
import json
import math
import os
import re
from typing import Callable, Optional

from model_service import detect_relevant_hotlines, predict_text
from scamlens.rules_catalog import EMERGENCY_HOTLINES
from scamlens.text_norm import deobfuscate, fold

SRC_GOV = "Tổng hợp khuyến cáo công khai của Bộ Công an"
SRC_NCA = "Tổng hợp khuyến cáo công khai của NCA / Cục An toàn thông tin"
SRC_BANK = "Tổng hợp khuyến cáo công khai của Ngân hàng Nhà nước & các ngân hàng thương mại"
SRC_LAW = "Luật Bảo vệ dữ liệu cá nhân 91/2025/QH15 & Nghị định 356/2025/NĐ-CP"

PASSAGES = [
    ("Không chia sẻ OTP, mật khẩu, mã PIN", SRC_BANK,
     "Ngân hàng và ví điện tử không bao giờ hỏi mã OTP, mật khẩu hay mã PIN qua tin nhắn, cuộc gọi hoặc Zalo. Ai yêu cầu bạn đọc hoặc nhập các mã này đều là dấu hiệu lừa đảo, kể cả khi họ tự xưng là nhân viên ngân hàng.",
     "otp mat khau ma pin ma xac thuc chia se ngan hang nhan vien"),
    ("Mạo danh công an, viện kiểm sát, tòa án", SRC_GOV,
     "Cơ quan công an, viện kiểm sát, tòa án không làm việc, không gửi lệnh bắt hay yêu cầu chuyển tiền qua điện thoại, Zalo hay tin nhắn. Không có cái gọi là “tài khoản an toàn” để kiểm tra tiền. Hãy cúp máy, không làm theo và đến trực tiếp trụ sở cơ quan công an gần nhất để xác minh.",
     "cong an canh sat vien kiem sat toa an lenh bat tai khoan an toan phong toa vu an rua tien khoi to"),
    ("Link lạ trong tin nhắn", SRC_NCA,
     "Không bấm vào link trong tin nhắn của người lạ hoặc tin tự xưng ngân hàng, nhà mạng, giao hàng. Hãy tự mở ứng dụng hoặc gõ địa chỉ website chính thức. Kiểm tra kỹ tên miền: kẻ lừa đảo thường thay ký tự giống nhau (rn thay m, số 0 thay chữ o) hoặc dùng đuôi miền lạ.",
     "link duong dan lien ket website ten mien sms brandname gia mao"),
    ("Việc làm nhẹ lương cao, nhiệm vụ online", SRC_GOV,
     "Công việc hợp pháp không yêu cầu bạn nạp tiền trước để nhận hoa hồng. Kịch bản thường gặp: cho nhận vài nhiệm vụ nhỏ có trả tiền thật để tạo lòng tin, sau đó yêu cầu nạp số tiền lớn hơn rồi chiếm đoạt. Hãy dừng ngay khi bị yêu cầu nạp tiền.",
     "viec lam them cong tac vien nhiem vu hoa hong nap tien tha tim like thu nhap online"),
    ("Đầu tư cam kết lợi nhuận cao", SRC_GOV,
     "Không có khoản đầu tư nào vừa cam kết lợi nhuận cao vừa không có rủi ro. Hãy cảnh giác với nhóm “chuyên gia” trên Zalo, Telegram, sàn tiền ảo, forex không rõ giấy phép và các hứa hẹn lãi theo ngày. Chỉ đầu tư qua đơn vị được cấp phép và không chuyển tiền cho người lạ.",
     "dau tu loi nhuan lai suat tien ao crypto forex san chung khoan cam ket nhom"),
    ("Lừa tình cảm, gửi quà vướng hải quan", SRC_GOV,
     "Người quen qua mạng nói gửi quà, tiền hoặc bưu kiện nhưng bị giữ ở hải quan và nhờ bạn đóng phí là kịch bản lừa quen thuộc. Không chuyển tiền cho người chưa gặp trực tiếp. Hãy chia sẻ với người thân để có thêm góc nhìn.",
     "tinh cam ket ban nuoc ngoai qua hai quan san bay phi gui qua bao hang yeu"),
    ("Giả danh nhà mạng, khóa SIM", SRC_NCA,
     "Tin nhắn hoặc cuộc gọi dọa khóa SIM, yêu cầu chuẩn hóa thuê bao qua link hoặc đọc mã là dấu hiệu lừa đảo. Hãy liên hệ tổng đài chính thức của nhà mạng (Viettel 18008098, VinaPhone 18001091, MobiFone 18001090) hoặc đến điểm giao dịch để kiểm tra.",
     "sim khoa thue bao nha mang viettel vinaphone mobifone chuan hoa dang ky lai"),
    ("Giả mạo giao hàng, bưu kiện", SRC_NCA,
     "Tin nhắn báo giao hàng thất bại, yêu cầu đóng phí lưu kho, hoàn tiền shipper hoặc cập nhật địa chỉ qua link lạ thường là giả. Hãy kiểm tra trạng thái đơn hàng trực tiếp trong ứng dụng mua sắm hoặc ứng dụng vận chuyển chính thức.",
     "giao hang buu kien kien hang van chuyen phi luu kho shopee don hang shipper"),
    ("Lỡ chuyển tiền cho kẻ lừa đảo", SRC_GOV,
     "Nếu đã chuyển tiền: gọi ngay tổng đài 24/7 của ngân hàng để yêu cầu tạm khóa tài khoản và tra soát giao dịch, lưu lại toàn bộ bằng chứng (ảnh chụp tin nhắn, số tài khoản người nhận, biên lai chuyển tiền) và trình báo Công an phường/xã gần nhất càng sớm càng tốt. Tuyệt đối không tin các tài khoản tự xưng “luật sư / cục an ninh mạng hỗ trợ lấy lại tiền” và đòi đóng phí.",
     "lo chuyen tien da chuyen mat tien lay lai bao cong an trinh bao khoa tai khoan ngan hang bang chung"),
    ("Lỡ cung cấp OTP hoặc mật khẩu", SRC_BANK,
     "Hãy đổi mật khẩu ngay lập tức, gọi hotline 24/7 của ngân hàng để khóa thẻ và khóa dịch vụ ngân hàng điện tử tạm thời, kiểm tra lịch sử giao dịch và hủy liên kết các ví điện tử lạ. Nếu đã nhập mật khẩu vào website giả, hãy đổi mật khẩu ở mọi tài khoản dùng chung mật khẩu đó.",
     "lo cung cap otp mat khau da doc ma lo thong tin doi mat khau khoa the"),
    ("Lỡ cài ứng dụng lạ (.apk) và điều khiển từ xa", SRC_NCA,
     "Không cài ứng dụng từ link lạ hoặc file .APK ngoài App Store / Google Play, không bật “Quyền trợ năng” (Accessibility) cho ứng dụng lạ và không dùng TeamViewer, UltraViewer, AnyDesk theo hướng dẫn của người lạ. Nếu đã lỡ cài file .APK độc hại: hãy ngắt Wi-Fi / 4G (bật Chế độ máy bay) ngay lập tức để cắt kết nối điều khiển từ xa, gọi ngân hàng khóa tài khoản bằng điện thoại khác rồi khôi phục cài đặt gốc.",
     "ung dung app apk cai dat teamviewer ultraviewer anydesk dieu khien tu xa chia se man hinh quyen tro nang lo cai"),
    ("Giả mạo VNeID, Dịch vụ công, Thuế điện tử, BHXH", SRC_GOV,
     "Cán bộ công an, cơ quan Thuế và Bảo hiểm xã hội không gọi điện yêu cầu người dân cài đặt ứng dụng VNeID, Thuế điện tử hay gộp sổ BHXH qua đường link gửi trên Zalo/SMS. Tên miền cơ quan nhà nước chính thức luôn có đuôi `.gov.vn` (ví dụ `dichvucong.gov.vn`).",
     "vneid dich vu cong dinh danh muc 2 thue dien tu hoan thue quyet toan thue bhxh bao hiem xa hoi bhyt gov vn"),
    ("Dịch vụ giả mạo “hỗ trợ thu hồi tiền bị lừa”", SRC_GOV,
     "Bộ Công an khẳng định không có bất kỳ tổ chức, “luật sư online” hay “chuyên viên an ninh mạng” nào nhận thu hồi tiền bị lừa qua Facebook, Zalo và thu phí hồ sơ / phí giải ngân trước. Đây là bẫy lừa đảo lần thứ hai nhắm vào tâm lý muốn gỡ vốn của nạn nhân.",
     "thu hoi tien lay lai tien bi lua luat su ho tro giai ngan tien treo lua lan 2"),
    ("Lừa nâng hạn mức, hủy phí thẻ tín dụng (mã CVV)", SRC_BANK,
     "Kẻ gian giả nhân viên ngân hàng mời nâng hạn mức hoặc miễn phí thường niên thẻ tín dụng, yêu cầu chụp 2 mặt thẻ (lộ 3 số bảo mật CVV/CVC ở mặt sau) rồi đọc OTP. Có số thẻ + CVV + OTP là kẻ gian rút sạch hạn mức thẻ ngay lập tức.",
     "the tin dung nang han muc phi thuong nien cvv cvc chup 2 mat the rut tien mat"),
    ("Cảnh báo cho người bán hàng online: Link nhận tiền giả", SRC_NCA,
     "Kẻ giả làm khách mua hàng gửi ảnh biên lai chuyển khoản giả kèm một đường link nói rằng “tiền đang treo, người bán phải bấm link và đăng nhập ngân hàng để nhận tiền”. Thực tế nhận tiền chuyển khoản không bao giờ cần bấm link hay nhập mật khẩu/OTP.",
     "ban hang online nguoi ban link nhan tien tien bi treo bien lai gia khach mua hang"),
    ("Đặt phòng khách sạn, vé máy bay, trại hè giả fanpage tích xanh", SRC_NCA,
     "Nhiều trang Facebook có dấu tích xanh bị mua lại hoặc đổi tên giả mạo resort, hãng vé máy bay, giải chạy bộ, trại hè quân đội/công an. Không chuyển cọc vào tài khoản cá nhân khi đặt dịch vụ của doanh nghiệp; hãy gọi số điện thoại trên website chính thức và kiểm tra mục “Tính minh bạch của trang”.",
     "dat phong khach san resort ve may bay du lich trai he tich xanh fanpage dat coc"),
    ("Giả mạo người thân nhờ chuyển tiền", SRC_GOV,
     "Tài khoản Facebook, Zalo của người quen có thể bị chiếm đoạt hoặc giả mạo để nhờ vay, chuyển tiền gấp. Hãy gọi điện thoại thông thường (qua sóng di động, không chỉ nhắn tin) để xác minh giọng nói và không chuyển tiền khi tên chủ tài khoản nhận khác tên người thân.",
     "nguoi than ban be vay tien facebook zalo bi hack gia mao nho chuyen khoan gap"),
    ("Cuộc gọi video giả mạo (deepfake)", SRC_NCA,
     "Hình ảnh và giọng nói có thể bị làm giả bằng AI (Deepfake), thường có đặc điểm cuộc gọi rất ngắn, hình mờ, giật lag rồi tắt máy bảo mất sóng. Hãy yêu cầu người gọi quay mặt sang trái/phải, đưa tay qua mặt hoặc cúp máy gọi lại vào số di động thật đã lưu.",
     "deepfake video gia mao giong noi khuon mat cuoc goi video ai"),
    ("Mua bán online an toàn", SRC_NCA,
     "Hạn chế đặt cọc hoặc chuyển khoản trước cho người bán lạ; ưu tiên nền tảng có bảo đảm giao dịch (COD được đồng kiểm). Xác minh số điện thoại, tài khoản và tên người bán trên ScamLens trước khi chuyển tiền.",
     "mua ban online dat coc nguoi ban link thanh toan chuyen khoan truoc gia re shop"),
    ("Mã QR lạ", SRC_NCA,
     "Chỉ quét mã QR từ nguồn tin cậy. Mã QR dán đè ở quán ăn hoặc gửi qua chat có thể dẫn tới website giả mạo đăng nhập hoặc cài mã độc. Khi quét VietQR thanh toán, luôn đọc kỹ tên chủ tài khoản nhận và số tiền trước khi xác nhận.",
     "qr ma qr quet thanh toan chuyen tien vietqr"),
    ("Bảo vệ người lớn tuổi", SRC_GOV,
     "Hãy dặn người lớn tuổi quy tắc “3 Không – 1 Gọi”: Không nghe dọa nạt qua điện thoại, Không bấm link lạ, Không tự ý chuyển tiền/đọc OTP – và Gọi ngay cho con cháu hoặc Công an khu vực trước mọi yêu cầu tài chính. Con cháu có thể bật chế độ Chữ to và Đọc giọng nói trên ScamLens cho ông bà.",
     "nguoi lon tuoi ong ba bo me cha me nguoi gia con chau bao ve"),
    ("Xác thực sinh trắc học, định danh giả", SRC_BANK,
     "Tin nhắn yêu cầu “xác thực sinh trắc học”, “cập nhật CCCD gắn chip” hoặc “kích hoạt tài khoản” qua đường link lạ đều là giả mạo. Việc cập nhật sinh trắc học chỉ thực hiện trực tiếp bên trong ứng dụng ngân hàng chính thức (bằng NFC) hoặc tại quầy giao dịch.",
     "sinh trac hoc xac thuc vneid dinh danh cap nhat kich hoat tai khoan nfc cccd"),
    ("Học phí, học bổng giả mạo", SRC_NCA,
     "Thông báo nhận học bổng, khảo sát sinh viên, hoàn học phí hoặc báo người thân cấp cứu tại trường yêu cầu chuyển khoản gấp vào tài khoản cá nhân là kịch bản lừa đảo phổ biến. Hãy gọi trực tiếp phòng đào tạo, cố vấn học tập hoặc giáo viên chủ nhiệm.",
     "hoc phi hoc bong truong dai hoc sinh vien phong dao tao nop tien cap cuu"),
    ("Cách xác minh số điện thoại, website", SRC_NCA,
     "Bạn có thể dán toàn bộ tin nhắn hoặc tra cứu định danh trên ScamLens, đồng thời đối chiếu với Cổng cảnh báo an toàn thông tin Việt Nam (canhbao.khonggianmang.vn) và Tín nhiệm mạng (tinnhiemmang.vn). Lưu ý: định danh mới tạo chưa có trong danh sách đen vẫn có thể là lừa đảo.",
     "kiem tra tra cuu xac minh so dien thoai website danh sach den ntrust canhbao tinnhiemmang"),
    ("Cách báo cáo lừa đảo", SRC_GOV,
     "Hãy lưu lại bằng chứng (ảnh chụp tin nhắn, đường link, số điện thoại, số tài khoản, biên lai), báo khóa giao dịch với ngân hàng nếu đã chuyển tiền, trình báo cơ quan công an gần nhất và gửi báo cáo ở mục “Báo cáo lừa đảo” của ScamLens để bảo vệ cộng đồng. Khẩn cấp gọi 113.",
     "bao cao to cao lua dao trinh bao 113 bang chung canh bao nguoi khac"),
    ("Trúng thưởng, nhận quà", SRC_GOV,
     "Chương trình khuyến mãi hợp pháp không yêu cầu đóng phí vận chuyển, phí hải quan, thuế thu nhập hay cung cấp mã OTP trước khi nhận giải. Tin báo trúng thưởng khi bạn không tham gia chương trình nào là dấu hiệu lừa đảo.",
     "trung thuong qua tang nhan thuong khuyen mai may man phan thuong phi nhan"),
    ("Quyền riêng tư & Khiếu nại khi số bị mạo danh", SRC_LAW,
     "Theo Luật Bảo vệ dữ liệu cá nhân 91/2025/QH15, ScamLens tự động che OTP, số thẻ, CCCD trước khi lưu và băm HMAC các định danh báo cáo. Nếu số điện thoại hoặc website của bạn bị kẻ gian mạo danh dẫn tới bị báo cáo nhầm, hãy gửi yêu cầu tại trang “Quyền riêng tư & Khiếu nại” để Admin kiểm tra và gỡ cảnh báo trong 7 ngày.",
     "quyen rieng tu du lieu ca nhan khieu nai bao cao nham go canh bao xoa du lieu luat 91"),
]

SUGGESTIONS = [
    "Có người tự xưng công an gọi bảo tôi chuyển tiền thì làm sao?",
    "Tôi lỡ đọc mã OTP hoặc cài file APK lạ, giờ làm gì gấp?",
    "Khách mua hàng gửi link bảo bấm vào để nhận tiền có lừa đảo không?",
    "Họ nhắn cập nhật VNeID / hoàn thuế qua link Zalo có thật không?",
    "Việc làm nhẹ lương cao yêu cầu nạp tiền có thật không?",
]

_STOP = set(
    "la va cua cho toi ban the nao nhu gi co khong thi duoc se da dang nay do nhung mot cac lam sao gio phai bi hom o dau tu xung bao nguoi".split()
)


def _tok(s: str) -> list[str]:
    norm = deobfuscate(s)
    uni = [t for t in re.findall(r"[a-z0-9]+", fold(norm)) if t not in _STOP and len(t) > 1]
    return uni + [a + "_" + b for a, b in zip(uni, uni[1:])]


_DOCS = [_tok(t + " " + b + " " + kw + " " + kw) for t, _, b, kw in PASSAGES]
_AVG = sum(len(d) for d in _DOCS) / len(_DOCS)
_DF = Counter(t for d in _DOCS for t in set(d))
_N = len(_DOCS)


def _score(q_weights: dict[str, float], doc: list[str]) -> float:
    tf = Counter(doc)
    s = 0.0
    for t, qw in q_weights.items():
        if t not in tf:
            continue
        idf = math.log(1 + (_N - _DF[t] + 0.5) / (_DF[t] + 0.5))
        s += qw * idf * tf[t] * 2.2 / (tf[t] + 1.2 * (0.25 + 0.75 * len(doc) / _AVG))
    return s


def _looks_like_pasted_message(question: str, triage: dict) -> bool:
    """Phát hiện trường hợp người dùng dán nguyên nội dung tin nhắn/link lừa đảo vào ô chat."""
    if triage["score"] >= 50:
        return True
    if triage["entities"] and any(e["score"] >= 35 for e in triage["entities"]):
        return True
    return False


def _maybe_bedrock_answer(question: str, retrieved_texts: list[str]) -> Optional[str]:
    """Hook mở rộng cho Amazon Bedrock (mục 6 Hồ sơ đề tài): chỉ kích hoạt khi cấu hình SCAMLENS_BEDROCK_MODEL."""
    model_id = os.getenv("SCAMLENS_BEDROCK_MODEL", "").strip()
    if not model_id:
        return None
    try:  # pragma: no cover - chỉ chạy trên AWS khi cấp quyền IAM Bedrock
        import boto3

        region = os.getenv("AWS_REGION", "ap-southeast-1")
        client = boto3.client("bedrock-runtime", region_name=region)
        context_block = "\n\n".join(retrieved_texts)
        prompt = (
            "Bạn là trợ lý tư vấn an toàn thông tin ScamLens. Chỉ dựa trên các khuyến cáo dưới đây, "
            "trả lời ngắn gọn, dễ hiểu bằng tiếng Việt và không suy diễn ngoài tài liệu:\n\n"
            f"Tài liệu:\n{context_block}\n\nCâu hỏi: {question}"
        )
        resp = client.converse(
            modelId=model_id,
            messages=[{"role": "user", "content": [{"text": prompt}]}],
            inferenceConfig={"maxTokens": 450, "temperature": 0.1},
        )
        return resp["output"]["message"]["content"][0]["text"].strip()
    except Exception:
        return None


def answer(
    question: str,
    history: Optional[list[str]] = None,
    lookup: Optional[Callable] = None,
) -> dict:
    # 1. Phân loại nhanh phòng trường hợp người dùng dán trực tiếp tin nhắn lừa đảo vào khung chat
    triage = predict_text(question, lookup=lookup)
    is_pasted = _looks_like_pasted_message(question, triage)

    # 2. Xây dựng tập token truy vấn (hỗ trợ mở rộng nhẹ từ lượt hỏi liền trước nếu câu hiện tại có liên quan)
    q_toks = _tok(question)
    q_weights: dict[str, float] = {t: 1.0 for t in set(q_toks)}

    if is_pasted and triage.get("scenario"):
        for t in _tok(triage["scenario"]["name"]):
            q_weights[t] = max(q_weights.get(t, 0.0), 0.75)

    base_ranked = sorted(((_score(q_weights, d), i) for i, d in enumerate(_DOCS)), reverse=True)
    # Chỉ kết hợp ngữ cảnh lượt trước nếu câu hỏi hiện tại đã có từ khóa thuộc miền an toàn thông tin (tránh nhiễu câu ngoài lề)
    if history and base_ranked and base_ranked[0][0] >= 1.8:
        prev_q = " ".join(history[-2:])
        for t in set(_tok(prev_q)):
            if t not in q_weights:
                q_weights[t] = 0.30

    ranked = sorted(((_score(q_weights, d), i) for i, d in enumerate(_DOCS)), reverse=True)
    top = [(s, i) for s, i in ranked[:2] if s >= 3.0]

    norm_q = deobfuscate(question)
    urgent_kw = bool(re.search(r"\b(lo chuyen|da chuyen|mat tien|lo doc|lo cung cap|lo cai|bi lua|khoa the)\b", norm_q))
    hotlines = detect_relevant_hotlines(norm_q, is_urgent=(urgent_kw or triage["risk_level"] == "high"))

    if not top and not is_pasted:
        return {
            "matched": False,
            "answer": "Mình chưa tìm thấy khuyến cáo phù hợp với câu hỏi này. Bạn thử mô tả cụ thể hơn (ví dụ: ai liên hệ, họ yêu cầu chuyển tiền, bấm link hay cài ứng dụng gì), hoặc dán nguyên nội dung tin nhắn vào mục “Kiểm tra nội dung” để ScamLens phân tích chi tiết.",
            "sources": [],
            "hotlines": hotlines,
            "inline_analysis": None,
            "suggestions": SUGGESTIONS,
        }

    parts: list[str] = []
    sources: list[dict] = []

    if is_pasted:
        parts.append(
            f"**Phát hiện nhanh ({triage['risk_label']} · {triage['score']}/100).** {triage['summary']}"
        )

    for k, (s, i) in enumerate(top):
        if k == 1 and s < 0.58 * top[0][0]:
            break
        title, src, body, _ = PASSAGES[i]
        parts.append(f"**{title}.** {body}")
        sources.append({"title": title, "source": src})

    synthesized = _maybe_bedrock_answer(question, parts) if top else None
    final_answer = synthesized or "\n\n".join(parts)

    inline_info = (
        {
            "risk_level": triage["risk_level"],
            "risk_label": triage["risk_label"],
            "score": triage["score"],
            "scenario": triage["scenario"],
            "summary": triage["summary"],
        }
        if is_pasted
        else None
    )

    return {
        "matched": True,
        "answer": final_answer,
        "sources": sources,
        "hotlines": hotlines,
        "inline_analysis": inline_info,
        "note": "Nội dung được trích từ kho khuyến cáo tổng hợp, hãy đối chiếu với thông báo chính thức của cơ quan chức năng.",
    }
