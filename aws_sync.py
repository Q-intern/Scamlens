"""Tích hợp đồng bộ AWS (Amazon Cognito + Amazon DynamoDB) cho ScamLens.

Chỉ tự động kích hoạt khi có biến môi trường `COGNITO_USER_POOL_ID` hoặc `DDB_USERS_TABLE`
(môi trường chạy local / pytest không bị ảnh hưởng).
"""
from __future__ import annotations

import logging
import os
from typing import Any, Optional

logger = logging.getLogger("scamlens.aws")

AWS_REGION = os.getenv("AWS_REGION", "ap-southeast-2")
COGNITO_POOL_ID = os.getenv("COGNITO_USER_POOL_ID", "").strip()
COGNITO_CLIENT_ID = os.getenv("COGNITO_CLIENT_ID", "").strip()
DDB_USERS_TABLE = os.getenv("DDB_USERS_TABLE", "").strip()
DDB_HISTORY_TABLE = os.getenv("DDB_HISTORY_TABLE", "").strip()
DDB_REPORTS_TABLE = os.getenv("DDB_REPORTS_TABLE", "").strip()
DDB_ENTITIES_TABLE = os.getenv("DDB_ENTITIES_TABLE", "").strip()

_cognito_client = None
_ddb_resource = None


def cognito_enabled() -> bool:
    return bool(COGNITO_POOL_ID)


def ddb_enabled() -> bool:
    return bool(DDB_USERS_TABLE)


def _cognito():
    global _cognito_client
    if _cognito_client is None:
        import boto3
        _cognito_client = boto3.client("cognito-idp", region_name=AWS_REGION)
    return _cognito_client


def _ddb():
    global _ddb_resource
    if _ddb_resource is None:
        import boto3
        _ddb_resource = boto3.resource("dynamodb", region_name=AWS_REGION)
    return _ddb_resource


# --------------------------------------------------------------------------- #
# Amazon Cognito
# --------------------------------------------------------------------------- #
def cognito_register(email: str, password: str, name: str, role: str = "user", ignore_exists: bool = False) -> tuple[bool, Optional[str]]:
    """Tạo tài khoản trong Amazon Cognito User Pool, đặt mật khẩu vĩnh viễn và gán nhóm User/Admin.

    Trả về (ok, error_message_vi).
    """
    if not cognito_enabled():
        return True, None
    from botocore.exceptions import ClientError

    client = _cognito()
    email_l = email.lower()
    group = "Admin" if role == "admin" else "User"
    try:
        client.admin_create_user(
            UserPoolId=COGNITO_POOL_ID,
            Username=email_l,
            UserAttributes=[
                {"Name": "email", "Value": email_l},
                {"Name": "email_verified", "Value": "true"},
                {"Name": "name", "Value": (name or email_l.split("@")[0])[:60]},
            ],
            MessageAction="SUPPRESS",
        )
    except ClientError as e:
        code = e.response["Error"]["Code"]
        if code == "UsernameExistsException":
            if ignore_exists:
                return True, None
            return False, "Email này đã được đăng ký trên Amazon Cognito."
        logger.warning("Cognito admin_create_user error (%s): %s", code, e)
        return False, f"Không tạo được tài khoản trên Cognito ({code})."

    try:
        client.admin_set_user_password(
            UserPoolId=COGNITO_POOL_ID,
            Username=email_l,
            Password=password,
            Permanent=True,
        )
    except ClientError as e:
        code = e.response["Error"]["Code"]
        # Rollback user vừa tạo nếu mật khẩu không đạt chuẩn chính sách Cognito
        try:
            client.admin_delete_user(UserPoolId=COGNITO_POOL_ID, Username=email_l)
        except Exception:
            pass
        if code == "InvalidPasswordException":
            return False, "Mật khẩu cần tối thiểu 8 ký tự, gồm ít nhất 1 chữ hoa, 1 chữ thường và 1 chữ số."
        logger.warning("Cognito admin_set_user_password error (%s): %s", code, e)
        return False, f"Mật khẩu chưa đạt yêu cầu bảo mật ({code})."

    try:
        client.admin_add_user_to_group(
            UserPoolId=COGNITO_POOL_ID,
            Username=email_l,
            GroupName=group,
        )
    except Exception as e:
        logger.warning("Cognito admin_add_user_to_group error: %s", e)

    return True, None


def cognito_verify_login(email: str, password: str) -> Optional[dict[str, Any]]:
    """Xác thực đăng nhập trực tiếp với Cognito (dùng để khôi phục phiên sau Lambda cold-start)."""
    if not (cognito_enabled() and COGNITO_CLIENT_ID):
        return None
    from botocore.exceptions import ClientError

    client = _cognito()
    email_l = email.lower()
    try:
        client.admin_initiate_auth(
            UserPoolId=COGNITO_POOL_ID,
            ClientId=COGNITO_CLIENT_ID,
            AuthFlow="ADMIN_USER_PASSWORD_AUTH",
            AuthParameters={"USERNAME": email_l, "PASSWORD": password},
        )
        u_info = client.admin_get_user(UserPoolId=COGNITO_POOL_ID, Username=email_l)
        attrs = {a["Name"]: a["Value"] for a in u_info.get("UserAttributes", [])}
        groups = [
            g["GroupName"]
            for g in client.admin_list_groups_for_user(UserPoolId=COGNITO_POOL_ID, Username=email_l).get("Groups", [])
        ]
        role = "admin" if "Admin" in groups else "user"
        return {"email": email_l, "name": attrs.get("name", email_l.split("@")[0]), "role": role}
    except ClientError as e:
        logger.info("Cognito login verify failed for user: %s", e.response["Error"]["Code"])
        return None
    except Exception as e:
        logger.warning("Cognito verify unexpected error: %s", e)
        return None


def cognito_update_name(email: str, name: str) -> None:
    if not cognito_enabled():
        return
    try:
        _cognito().admin_update_user_attributes(
            UserPoolId=COGNITO_POOL_ID,
            Username=email.lower(),
            UserAttributes=[{"Name": "name", "Value": name[:60]}],
        )
    except Exception as e:
        logger.warning("Cognito update_name error: %s", e)


def cognito_change_password(email: str, new_password: str) -> tuple[bool, Optional[str]]:
    if not cognito_enabled():
        return True, None
    from botocore.exceptions import ClientError

    try:
        _cognito().admin_set_user_password(
            UserPoolId=COGNITO_POOL_ID,
            Username=email.lower(),
            Password=new_password,
            Permanent=True,
        )
        return True, None
    except ClientError as e:
        code = e.response["Error"]["Code"]
        if code == "InvalidPasswordException":
            return False, "Mật khẩu mới cần tối thiểu 8 ký tự, gồm chữ hoa, chữ thường và chữ số."
        logger.warning("Cognito change_password error: %s", e)
        return False, f"Không đổi được mật khẩu trên Cognito ({code})."


def cognito_delete_user(email: str) -> None:
    if not cognito_enabled():
        return
    try:
        _cognito().admin_delete_user(UserPoolId=COGNITO_POOL_ID, Username=email.lower())
    except Exception as e:
        logger.warning("Cognito delete_user error: %s", e)


# --------------------------------------------------------------------------- #
# Amazon DynamoDB
# --------------------------------------------------------------------------- #
def ddb_put_user(u: dict[str, Any]) -> None:
    if not DDB_USERS_TABLE:
        return
    try:
        _ddb().Table(DDB_USERS_TABLE).put_item(
            Item={
                "email": u["email"].lower(),
                "name": u.get("name", ""),
                "role": u.get("role", "user"),
                "save_history": bool(u.get("save_history", 1)),
                "allow_training": bool(u.get("allow_training", 0)),
                "pw_version": int(u.get("pw_version", 1)),
                "created_at": int(u.get("created_at", 0)),
            }
        )
    except Exception as e:
        logger.warning("DynamoDB put_user error: %s", e)


def ddb_delete_user(email: str) -> None:
    if not DDB_USERS_TABLE:
        return
    try:
        _ddb().Table(DDB_USERS_TABLE).delete_item(Key={"email": email.lower()})
    except Exception as e:
        logger.warning("DynamoDB delete_user error: %s", e)


def ddb_put_history(user_email: str, created_at: int, risk_level: str, score: int, scenario: str, masked_text: str, summary: str, history_days: int = 90) -> None:
    if not DDB_HISTORY_TABLE:
        return
    try:
        _ddb().Table(DDB_HISTORY_TABLE).put_item(
            Item={
                "user_id": user_email.lower(),
                "created_at": str(created_at),
                "expires_at": int(created_at) + int(history_days) * 86400,
                "risk_level": risk_level or "low",
                "score": int(score or 0),
                "scenario": scenario or "",
                "masked_text": (masked_text or "")[:600],
                "summary": (summary or "")[:400],
            }
        )
    except Exception as e:
        logger.warning("DynamoDB put_history error: %s", e)


def ddb_put_report(report_id: str, user_email: str, kind: str, value_masked: str, category: str, status: str, created_at: int, reviewer_note: str = "") -> None:
    if not DDB_REPORTS_TABLE:
        return
    try:
        _ddb().Table(DDB_REPORTS_TABLE).put_item(
            Item={
                "report_id": str(report_id),
                "user_email": user_email.lower(),
                "kind": kind,
                "value_masked": value_masked,
                "category": category or "khac",
                "status": status or "pending",
                "created_at": str(created_at),
                "reviewer_note": reviewer_note or "",
            }
        )
    except Exception as e:
        logger.warning("DynamoDB put_report error: %s", e)


def ddb_put_verified(kind: str, value_hash: str, value_masked: str, list_type: str, category: str, source_note: str, created_at: int) -> None:
    if not DDB_ENTITIES_TABLE:
        return
    try:
        _ddb().Table(DDB_ENTITIES_TABLE).put_item(
            Item={
                "entity_key": f"{kind}:{value_hash}",
                "kind": kind,
                "value_masked": value_masked,
                "list_type": list_type,
                "category": category or "khac",
                "source_note": source_note or "",
                "created_at": int(created_at),
            }
        )
    except Exception as e:
        logger.warning("DynamoDB put_verified error: %s", e)
