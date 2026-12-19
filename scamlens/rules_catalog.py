"""Danh mục kịch bản lừa đảo, quy tắc nhận diện, thương hiệu chính thức và đường dây nóng khẩn cấp.

Tách biệt hoàn toàn dữ liệu nghiệp vụ khỏi logic tính điểm để đội ngũ dễ bảo trì, bổ sung
quy tắc mới hoặc nạp thêm từ tệp JSON ngoài (`data/custom_rules.json`) mà không cần sửa mã nguồn.
"""
from __future__ import annotations

import json
import re
from typing import Optional

from config import get_custom_rules_path

# --------------------------------------------------------------------------- #
# Nhóm kịch bản (bám sát 7 nhóm thủ đoạn Bộ Công an thống kê + các biến thể 2025-2026)
# --------------------------------------------------------------------------- #

SCENARIOS: dict[str, str] = {
    "cong_an": "Mạo danh công an – viện kiểm sát – tòa án",
    "dich_vu_cong": "Mạo danh VNeID, Thuế, Dịch vụ công, BHXH",
    "ngan_hang": "Mạo danh ngân hàng / ví điện tử / thẻ tín dụng",
    "viec_lam": "Việc làm thêm, cộng tác viên, nhiệm vụ online",
    "trung_thuong": "Trúng thưởng, tặng quà, tri ân giả mạo",
    "dau_tu": "Đầu tư tài chính, tiền ảo, sàn ngoại hối giả mạo",
    "tinh_cam": "Lừa tình cảm, gửi quà quốc tế vướng hải quan",
    "thanh_toan": "Thanh toán dịch vụ (điện, nước, SIM, giao hàng, mua bán)",
    "giao_duc": "Mạo danh cơ sở giáo dục, học bổng, trại hè",
    "nguoi_quen": "Giả mạo người thân, bạn bè vay / nhờ chuyển tiền gấp",
}

# Đối chiếu về 7 nhóm thủ đoạn chính thức của Bộ Công an (mục 2 & 4.2 Hồ sơ đề tài)
BCA_SEVEN_GROUPS: dict[str, str] = {
    "cong_an": "Nhóm 1 (Bộ Công an): Mạo danh công an, viện kiểm sát, tòa án",
    "dich_vu_cong": "Nhóm 1 mở rộng (Bộ Công an): Mạo danh cơ quan quản lý nhà nước & dịch vụ công",
    "ngan_hang": "Nhóm 2 (Bộ Công an): Mạo danh tổ chức tài chính, ngân hàng, thanh toán",
    "thanh_toan": "Nhóm 2 (Bộ Công an): Lừa đảo thanh toán dịch vụ, viễn thông, thương mại điện tử",
    "viec_lam": "Nhóm 3 (Bộ Công an): Tuyển cộng tác viên, việc nhẹ lương cao, nhiệm vụ trực tuyến",
    "dau_tu": "Nhóm 4 (Bộ Công an): Đầu tư tài chính, tiền mã hóa, sàn giao dịch giả mạo",
    "tinh_cam": "Nhóm 5 (Bộ Công an): Lừa đảo tình cảm, kết bạn xuyên biên giới gửi quà",
    "giao_duc": "Nhóm 6 (Bộ Công an): Mạo danh cơ sở giáo dục, thông báo học phí / học bổng",
    "trung_thuong": "Nhóm 7 (Bộ Công an): Chiếm đoạt tài khoản, trúng thưởng giả & mạo danh người quen",
    "nguoi_quen": "Nhóm 7 (Bộ Công an): Chiếm đoạt mạng xã hội, Deepfake mạo danh người thân vay tiền",
}

ADVICE_BY_SCENARIO: dict[str, str] = {
    "cong_an": "Cơ quan công an, viện kiểm sát, tòa án không làm việc, không gửi lệnh bắt hay yêu cầu chuyển tiền vào “tài khoản an toàn” qua điện thoại, Zalo. Hãy cúp máy và đến trực tiếp công an phường/xã nơi cư trú để xác minh.",
    "dich_vu_cong": "Cổng Dịch vụ công, VNeID, Cơ quan Thuế và BHXH không gửi đường link lạ hay file cài đặt (.apk) qua Zalo/SMS. Chỉ cập nhật trên ứng dụng VNeID chính thức tải từ App Store / Google Play hoặc trực tiếp tại cơ quan nhà nước.",
    "ngan_hang": "Không bấm link trong tin nhắn, không chụp ảnh thẻ hay cung cấp mã OTP, CVV, mật khẩu. Tự mở ứng dụng ngân hàng chính thức hoặc gọi số hotline in ở mặt sau thẻ để kiểm tra.",
    "viec_lam": "Việc làm hợp pháp không bao giờ yêu cầu nạp tiền trước để làm nhiệm vụ hoặc nhận hoa hồng. Dừng ngay lập tức khi bị yêu cầu nạp tiền, dù trước đó đã được trả thử vài khoản nhỏ.",
    "trung_thuong": "Chương trình khuyến mãi hợp pháp không thu phí hồ sơ, phí vận chuyển hay thuế trước khi trao giải. Không cung cấp OTP hoặc bấm link nhận thưởng khi bạn không tham gia chương trình nào.",
    "dau_tu": "Không có kênh đầu tư hợp pháp nào cam kết lợi nhuận cao theo ngày/tuần mà không có rủi ro. Không nạp tiền vào sàn lạ và không tin lời hứa đóng thêm phí để “rút tiền bị treo”.",
    "tinh_cam": "Tuyệt đối không chuyển tiền phí hải quan, phí sân bay hay phí bảo lãnh cho người quen qua mạng chưa từng gặp mặt. Hãy trao đổi với người thân để cùng kiểm chứng.",
    "thanh_toan": "Tự mở ứng dụng chính thức của đơn vị điện lực, nhà mạng, sàn thương mại điện tử hoặc hãng vận chuyển để kiểm tra mã đơn / hóa đơn; người bán online tuyệt đối không bấm “link nhận tiền” do người mua lạ gửi.",
    "giao_duc": "Liên hệ trực tiếp giáo viên chủ nhiệm, phòng đào tạo hoặc phòng tài chính – kế toán qua số điện thoại công bố trên website chính thức của nhà trường trước khi chuyển khoản.",
    "nguoi_quen": "Tài khoản Facebook/Zalo của người thân rất có thể đã bị chiếm đoạt (hack) hoặc dùng Deepfake. Hãy gọi điện thoại di động thông thường (qua sóng nhà mạng) để xác nhận giọng nói trước khi chuyển bất kỳ khoản tiền nào.",
}

DISCLAIMER = "ScamLens chỉ hỗ trợ tham khảo, không thay thế kết luận của cơ quan chức năng."

# --------------------------------------------------------------------------- #
# Thương hiệu & tên miền chính thức tại Việt Nam
# --------------------------------------------------------------------------- #

BRANDS: dict[str, set[str]] = {
    "vietcombank": {"vietcombank.com.vn", "vietcombank.com"},
    "bidv": {"bidv.com.vn", "bidv.vn"},
    "techcombank": {"techcombank.com", "techcombank.com.vn"},
    "mbbank": {"mbbank.com.vn"},
    "vpbank": {"vpbank.com.vn"},
    "agribank": {"agribank.com.vn"},
    "vietinbank": {"vietinbank.vn", "vietinbank.com.vn"},
    "sacombank": {"sacombank.com", "sacombank.com.vn"},
    "tpbank": {"tpb.vn", "tpbank.com.vn"},
    "acb": {"acb.com.vn"},
    "hdbank": {"hdbank.com.vn"},
    "vib": {"vib.com.vn"},
    "shb": {"shb.com.vn"},
    "msb": {"msb.com.vn"},
    "ocb": {"ocb.com.vn"},
    "lpbank": {"lpbank.com.vn"},
    "seabank": {"seabank.com.vn"},
    "eximbank": {"eximbank.com.vn"},
    "momo": {"momo.vn"},
    "zalopay": {"zalopay.vn"},
    "vnpay": {"vnpay.vn"},
    "viettelmoney": {"viettelmoney.vn"},
    "shopee": {"shopee.vn", "shopee.com"},
    "lazada": {"lazada.vn"},
    "tiki": {"tiki.vn"},
    "tiktok": {"tiktok.com"},
    "viettel": {"viettel.vn", "viettel.com.vn", "viettelpost.vn", "viettelmoney.vn"},
    "vnpt": {"vnpt.vn", "vnpt.com.vn"},
    "mobifone": {"mobifone.vn"},
    "vinaphone": {"vinaphone.com.vn", "vinaphone.vn"},
    "ghn": {"ghn.vn"},
    "ghtk": {"ghtk.vn"},
    "vnpost": {"vnpost.vn"},
    "evn": {"evn.com.vn"},
    "vneid": {"vneid.gov.vn"},
    "dichvucong": {"dichvucong.gov.vn"},
    "thuedientu": {"thuedientu.gdt.gov.vn", "gdt.gov.vn"},
    "baohiemxahoi": {"baohiemxahoi.gov.vn"},
    "facebook": {"facebook.com", "fb.com", "fb.me", "messenger.com"},
    "zalo": {"zalo.me", "zalo.vn", "zaloapp.com"},
    "google": {"google.com", "google.com.vn"},
    "paypal": {"paypal.com"},
}

OFFICIAL_DOMAINS: set[str] = {d for ds in BRANDS.values() for d in ds}

# Đường dây nóng chính thức 24/7 (hiển thị ngay khi người dùng gặp tình huống khẩn cấp)
EMERGENCY_HOTLINES: dict[str, dict[str, str]] = {
    "police": {"name": "Cảnh sát phản ứng nhanh", "phone": "113", "note": "Trình báo khẩn cấp hoặc đến Công an phường/xã gần nhất"},
    "ncsc": {"name": "Cục An toàn thông tin (NCSC)", "phone": "canhbao.khonggianmang.vn", "note": "Cổng cảnh báo an toàn thông tin Việt Nam"},
    "vietcombank": {"name": "Vietcombank", "phone": "1900 545413", "note": "Khóa thẻ / tài khoản khẩn cấp 24/7"},
    "bidv": {"name": "BIDV", "phone": "1900 9247", "note": "Tổng đài chăm sóc khách hàng 24/7"},
    "techcombank": {"name": "Techcombank", "phone": "1800 588 822", "note": "Tổng đài miễn phí 24/7"},
    "vietinbank": {"name": "VietinBank", "phone": "1900 558 868", "note": "Tổng đài hỗ trợ khẩn cấp 24/7"},
    "agribank": {"name": "Agribank", "phone": "1900 558 818", "note": "Tổng đài hỗ trợ 24/7"},
    "mbbank": {"name": "MB Bank", "phone": "1900 545426", "note": "Tổng đài chăm sóc khách hàng 24/7"},
    "vpbank": {"name": "VPBank", "phone": "1900 545415", "note": "Tổng đài hỗ trợ 24/7"},
    "acb": {"name": "ACB", "phone": "1900 545486", "note": "Tổng đài chăm sóc khách hàng 24/7"},
    "sacombank": {"name": "Sacombank", "phone": "1800 5858 88", "note": "Tổng đài miễn phí 24/7"},
    "tpbank": {"name": "TPBank", "phone": "1900 5858 85", "note": "Tổng đài hỗ trợ 24/7"},
    "hdbank": {"name": "HDBank", "phone": "1900 6060", "note": "Tổng đài hỗ trợ 24/7"},
    "vib": {"name": "VIB", "phone": "1900 2200", "note": "Tổng đài hỗ trợ 24/7"},
    "momo": {"name": "Ví MoMo", "phone": "1900 5454 41", "note": "Báo khóa ví khẩn cấp"},
    "zalopay": {"name": "ZaloPay", "phone": "1900 5454 36", "note": "Tổng đài hỗ trợ ZaloPay"},
}

# --------------------------------------------------------------------------- #
# Quy tắc nhận diện nội dung (trên văn bản đã bỏ dấu)
# --------------------------------------------------------------------------- #

B = r"(?<![a-z0-9])"
E = r"(?![a-z0-9])"


def _rx(pattern: str) -> re.Pattern:
    return re.compile(pattern)


# Định dạng: (id, nhãn tiếng Việt giải thích, trọng số 0..1, mã kịch bản hoặc None, regex)
BASE_RULES: list[tuple[str, str, float, Optional[str], re.Pattern]] = [
    # --- Công an / viện kiểm sát / tòa án & dịch vụ lấy lại tiền giả
    ("authority", "Nhắc đến cơ quan công an / viện kiểm sát / tòa án", 0.30, "cong_an",
     _rx(B + r"(cong an|canh sat|vien kiem sat|toa an|co quan dieu tra|bo cong an|cuc an ninh mang|c06|a05)" + E)),
    ("legal_threat", "Đe dọa pháp lý (lệnh bắt, khởi tố, vụ án, rửa tiền)", 0.40, "cong_an",
     _rx(B + r"(lenh bat|lenh truy na|khoi to|vu an|rua tien|ma tuy|truy to|giay trieu tap|giay moi lam viec|ho so hinh su)" + E)),
    ("safe_account", "Yêu cầu chuyển tiền vào “tài khoản an toàn” / phong tỏa tài sản", 0.55, "cong_an",
     _rx(r"(tai khoan an toan|tai khoan tam giu|kiem tra tai khoan|xac minh tai san|phong toa tai (khoan|san)|dong bang tai (khoan|san))")),
    ("recovery_scam", "Mời chào dịch vụ “lấy lại tiền bị lừa / thu hồi vốn treo”", 0.50, "cong_an",
     _rx(r"((ho tro|dich vu|luat su|chuyen vien)[^.\n]{0,25}(lay lai tien|thu hoi (tien|von)|giai ngan tien treo))|(lay lai tien bi lua|thu hoi tien lua dao)")),

    # --- Dịch vụ công / VNeID / Thuế / BHXH (rất phổ biến 2025-2026)
    ("gov_service", "Mạo danh VNeID / Dịch vụ công / Cơ quan Thuế / BHXH", 0.34, "dich_vu_cong",
     _rx(B + r"(vneid|dinh danh muc 2|dich vu cong|cuc thue|chi cuc thue|quyet toan thue|hoan thue|thue dien tu|bao hiem xa hoi|gop so bhxh|tich hop bhyt)" + E)),
    ("gov_apk", "Dụ tải tệp cài đặt / cập nhật ứng dụng cơ quan nhà nước qua link", 0.52, "dich_vu_cong",
     _rx(r"(cap nhat|cai dat|tich hop|dong bo)[^.\n]{0,30}(vneid|dinh danh|dich vu cong|thue|bhxh|bao hiem)")),

    # --- Tín hiệu thao túng tâm lý & chiếm đoạt chung
    ("otp_request", "Yêu cầu cung cấp mã OTP / mật khẩu / mã PIN / CVV", 0.55, None,
     _rx(r"(cung cap|gui|doc|cho|nhap|chia se|xac nhan|phan hoi|chup)[^.\n]{0,28}(ma otp|otp|ma xac thuc|ma xac minh|mat khau|ma pin|cvv|cvc|2 mat the|mat truoc mat sau the|ma bao mat)")),
    ("secrecy", "Yêu cầu giữ bí mật, làm việc riêng, không báo cho ai", 0.50, None,
     _rx(r"(khong|dung|cam)( duoc)? (tiet lo|noi voi|cho ai biet|bao cho ai|bao voi ai|chia se voi ai)|giu bi mat|bi mat tuyet doi|o phong mot minh")),
    ("lock_threat", "Đe dọa khóa / đóng băng / cắt dịch vụ", 0.35, None,
     _rx(r"((khoa|dong bang|phong toa|tam ngung|cat|ngung|thu hoi)[^.\n]{0,25}(tai khoan|the |sim|thue bao|dien|nuoc|dich vu))|((sap|se|dang|da) bi (khoa|dong bang|phong toa|cat|tam ngung))")),
    ("urgency", "Thúc ép thời gian phải thực hiện ngay", 0.22, None,
     _rx(r"(khan cap|ngay lap tuc|ngay bay gio|trong vong \d{1,3} ?(phut|gio|h)" + E + r"|truoc \d{1,2} ?(h|gio)" + E + r"|han chot|het han|neu khong[^.\n]{0,25}(se|bi))")),
    ("money_demand", "Yêu cầu chuyển khoản / nộp phí / đặt cọc / giải ngân", 0.42, None,
     _rx(r"((chuyen khoan|nop|dong|thanh toan|nap|chuyen)[^.\n]{0,22}(phi|tien|coc|le phi|thue|\d+ ?(k|tr|trieu|nghin|ngan|dong|vnd|d)" + E + r"))|(phi (xac minh|hai quan|van chuyen|bao hiem|ho so|thu tuc|mo khoa|giai toa|giai ngan|rut tien))")),
    ("click_link", "Yêu cầu bấm link / quét mã QR để xác nhận", 0.22, None,
     _rx(r"(bam|nhan|truy cap|click|vao|quet|mo)[^.\n]{0,18}(link|duong dan|lien ket|ma qr|website|trang web|tai day|day de)")),
    ("remote_app", "Yêu cầu cài ứng dụng lạ (.apk) / phần mềm điều khiển từ xa", 0.55, None,
     _rx(r"((tai|cai dat|cai)[^.\n]{0,18}(ung dung|app|apk|phan mem|file))|\.apk" + E + r"|teamviewer|ultraviewer|anydesk|chia se man hinh|quyen tro nang")),
    ("move_chat", "Dẫn dụ chuyển sang Zalo / Telegram / WhatsApp riêng", 0.20, None,
     _rx(r"(lien he|ket ban|nhan tin|them|chat|vao nhom)[^.\n]{0,22}(zalo|telegram|whatsapp)")),

    # --- Ngân hàng / thẻ tín dụng
    ("bank_brand", "Nhắc đến tên ngân hàng / ví điện tử", 0.10, "ngan_hang",
     _rx(B + r"(vietcombank|vcb|bidv|techcombank|tcb|mb ?bank|vpbank|agribank|vietinbank|sacombank|tpbank|acb|hdbank|vib|shb|msb|ocb|lpbank|seabank|eximbank|momo|zalopay|vnpay|ngan hang)" + E)),
    ("bank_verify", "Yêu cầu cập nhật / xác thực tài khoản, sinh trắc học qua tin nhắn", 0.32, "ngan_hang",
     _rx(r"(cap nhat|xac thuc|xac minh|kich hoat|dang nhap lai|dong bo)[^.\n]{0,25}(tai khoan|thong tin|sinh trac|the |app|ung dung|danh tinh)")),
    ("credit_card_scam", "Mời nâng hạn mức / hủy phí thường niên / rút tiền mặt thẻ tín dụng", 0.40, "ngan_hang",
     _rx(r"(nang han muc|hoan phi thuong nien|mien phi thuong nien|rut tien mat the tin dung|dao han the tin dung)")),
    ("points_expire", "Thông báo điểm thưởng ngân hàng sắp hết hạn", 0.30, "ngan_hang",
     _rx(r"(diem thuong|quy doi diem|tich diem|diem tich luy)[^.\n]{0,30}(het han|doi|nhan)")),

    # --- Việc làm thêm / nhiệm vụ
    ("job", "Mời làm việc nhẹ lương cao / cộng tác viên / nhiệm vụ online", 0.25, "viec_lam",
     _rx(r"(viec lam (them|online|tai nha|nhe)|cong tac vien|nhiem vu|lam them tai nha|tuyen (dung )?(cong tac|mau nhi)|luong (cao|hap dan))")),
    ("job_income", "Hứa hẹn thu nhập / hoa hồng cao bất thường theo ngày / giờ", 0.38, "viec_lam",
     _rx(r"(thu nhap|hoa hong|luong)[^.\n]{0,20}\d+ ?(k|tr|trieu|nghin|ngan)|\d+ ?(k|tr|trieu|nghin|ngan)[^.\n]{0,15}(/ ?(ngay|gio)|moi (ngay|gio|nhiem vu))")),
    ("job_task", "Nhiệm vụ thả tim / chốt đơn ảo / nạp tiền nhận hoàn vốn", 0.38, "viec_lam",
     _rx(r"(tha tim|tang luot|danh gia 5|dat don|chot don|hoan (tien|von)|nap tien[^.\n]{0,18}(nhiem vu|don|nhan hoa hong))")),

    # --- Trúng thưởng
    ("prize", "Thông báo trúng thưởng / tặng quà tri ân bất ngờ", 0.42, "trung_thuong",
     _rx(r"(trung (thuong|giai)|chuc mung[^.\n]{0,30}(ban|quy khach|ban da)|nhan thuong|nhan qua|phan thuong|quay so may man|qua tang tri an|voucher mien phi)")),

    # --- Đầu tư
    ("invest", "Mời gọi đầu tư / tiền ảo / ngoại hối / nhóm VIP đọc lệnh", 0.28, "dau_tu",
     _rx(r"(dau tu|loi nhuan|sinh loi|tien ao|crypto|bitcoin|usdt|forex|san giao dich|chung khoan quoc te|co phieu noi bo|nhom vip|doc lenh|chuyen gia (tu van|dau tu)|lam giau)")),
    ("invest_promise", "Cam kết lợi nhuận khủng / bao lỗ / hoàn vốn 100%", 0.52, "dau_tu",
     _rx(r"(cam ket|bao dam|bao lo)[^.\n]{0,18}(loi nhuan|hoan von|lai|thu nhap|100%)|lai ?(suat)? ?\d{1,3} ?% ?(/|moi|\w{0,3}) ?(ngay|tuan|thang)|von it loi nhuan lon|x2 tai khoan|x3 tai khoan")),

    # --- Lừa tình cảm
    ("romance", "Kịch bản người quen nước ngoài gửi quà / tiền bị giữ ở hải quan", 0.42, "tinh_cam",
     _rx(r"((gui|chuyen) (qua|bao hang|kien hang|thung hang)[^.\n]{0,25}(viet nam|ve)|(hai quan|san bay)[^.\n]{0,30}(phi|giu|thue|phat)|ket ban[^.\n]{0,30}(nuoc ngoai|ky su|bac si|quan nhan)|(bi|dang) (giu|tam giu)[^.\n]{0,20}(san bay|hai quan))")),

    # --- Thanh toán dịch vụ & người bán hàng online
    ("billing", "Thông báo nợ hóa đơn điện/nước/cước hoặc giao hàng thất bại", 0.22, "thanh_toan",
     _rx(r"(hoa don (dien|nuoc|internet)|tien dien|no cuoc|cuoc (dien thoai|vien thong)|chuan hoa thue bao|buu kien|kien hang|giao hang that bai|phi (giao|luu kho)|dia chi (nhan|giao) (hang)?[^.\n]{0,10}(sai|khong))")),
    ("sim_lock", "Đe dọa khóa SIM / thu hồi số điện thoại trong vài giờ", 0.40, "thanh_toan",
     _rx(r"(thue bao|sim|so dien thoai)[^.\n]{0,30}(bi khoa|se bi khoa|het han|chuan hoa|dang ky lai|tam ngung|thu hoi)")),
    ("seller_payment_link", "Gửi link yêu cầu người bán xác nhận để “nhận tiền hàng”", 0.48, "thanh_toan",
     _rx(r"(vao link|bam link|xac nhan link)[^.\n]{0,30}(nhan tien|giai ngan tien hang|mo khoa don hang)|tien hang dang bi treo")),

    # --- Giáo dục
    ("edu", "Thông báo đóng học phí / nhận học bổng / đăng ký trại hè, cuộc thi", 0.22, "giao_duc",
     _rx(r"(hoc phi|hoc bong|tro cap sinh vien|phong dao tao|bo giao duc|ket qua thi|cong thong tin sinh vien|trai he (quan doi|quoc te|cong an)|du thi quoc te)")),

    # --- Giả mạo người thân / bạn bè vay tiền gấp
    ("friend_impersonation", "Nhờ chuyển khoản hộ / vay tiền gấp hoặc báo tin cấp cứu", 0.36, "nguoi_quen",
     _rx(r"((chuyen khoan ho|ban ho|vay nong|cho vay gap|muon gap)[^.\n]{0,30}(tien|trieu|\d+ ?(k|tr)))|((dang|vua) (cap cuu|nhap vien|tai nan)[^.\n]{0,30}(chuyen|can gap|vien phi))")),
]

BENIGN_OTP = _rx(
    r"((tuyet doi )?(khong|dung|cam)[^.\n]{0,12}(chia se|cung cap|tiet lo|doc)[^.\n]{0,40}(otp|ma xac|ma pin|mat khau))"
    r"|((otp|ma xac thuc|mat khau)[^.\n]{0,50}(khong|tuyet doi)[^.\n]{0,12}(chia se|cung cap|tiet lo))"
)
OTP_NOTICE = _rx(r"(ma otp|otp)[^.\n]{0,15}la[^.\n]{0,5}\d{4,8}|(ma xac thuc|ma xac minh)[^.\n]{0,15}\d{4,8}")

# Cache nạp nóng tệp quy tắc tùy chỉnh data/custom_rules.json (nếu có)
_custom_cache: dict = {"mtime": None, "rules": []}


def get_active_rules() -> list[tuple[str, str, float, Optional[str], re.Pattern]]:
    """Trả về danh sách quy tắc gốc cộng với quy tắc tùy chỉnh từ JSON (tự nạp lại khi tệp thay đổi)."""
    path = get_custom_rules_path()
    if not path.exists():
        return BASE_RULES
    try:
        mtime = path.stat().st_mtime
        if _custom_cache["mtime"] != mtime:
            raw = json.loads(path.read_text(encoding="utf-8"))
            extra = []
            for item in raw.get("rules", []):
                rid = str(item["id"])
                label = str(item["label"])
                weight = max(0.05, min(0.95, float(item.get("weight", 0.35))))
                scen = item.get("category") if item.get("category") in SCENARIOS else None
                rx = re.compile(str(item["pattern"]))
                extra.append((rid, label, weight, scen, rx))
            _custom_cache["mtime"] = mtime
            _custom_cache["rules"] = extra
        return BASE_RULES + _custom_cache["rules"]
    except Exception:
        return BASE_RULES


def detect_relevant_hotlines(norm_text: str, is_urgent: bool = False) -> list[dict[str, str]]:
    """Tìm đường dây nóng chính thức phù hợp với ngân hàng / cơ quan được nhắc tới trong tin nhắn."""
    found: list[dict[str, str]] = []
    seen: set[str] = set()

    brand_aliases = {
        "vcb": "vietcombank",
        "vietcombank": "vietcombank",
        "bidv": "bidv",
        "tcb": "techcombank",
        "techcombank": "techcombank",
        "vietinbank": "vietinbank",
        "agribank": "agribank",
        "mbbank": "mbbank",
        "mb bank": "mbbank",
        "vpbank": "vpbank",
        "acb": "acb",
        "sacombank": "sacombank",
        "tpbank": "tpbank",
        "hdbank": "hdbank",
        "vib": "vib",
        "momo": "momo",
        "zalopay": "zalopay",
    }
    for alias, key in brand_aliases.items():
        if key not in seen and re.search(B + re.escape(alias) + E, norm_text):
            seen.add(key)
            found.append(EMERGENCY_HOTLINES[key])

    if is_urgent:
        found.append(EMERGENCY_HOTLINES["police"])
    return found[:4]
