"""DeepSuki-QSign 请求契约的校验与字段映射。

这一层是纯函数，不碰网络也不碰状态，方便单独测试。
校验口径对齐 DeepSuki-QSign 的 `qsign/qsign_server.py`，错误信息保持英文短语，
因为上游客户端只把它们当标签用。
"""

from __future__ import annotations

import re
from typing import Any, Mapping

SAFE_CMD_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,192}\Z")
HEX32_RE = re.compile(r"^[0-9a-fA-F]{32}\Z")
QIMEI_RE = re.compile(r"^[A-Za-z0-9_-]{0,64}\Z")
HEX_RE = re.compile(r"^[0-9a-fA-F]*\Z")

MAX_UIN = 0xFFFFFFFFFFFFFFFF
MAX_SEQ = 0xFFFFFFFF


class ProtocolError(ValueError):
    """请求不符合 DeepSuki-QSign 契约。"""


def validate_cmd(raw: Any) -> str:
    if not isinstance(raw, str) or not SAFE_CMD_RE.match(raw):
        raise ProtocolError("invalid cmd")
    return raw


def validate_seq(raw: Any) -> int:
    if isinstance(raw, bool) or not isinstance(raw, int):
        raise ProtocolError("invalid seq")
    return raw & MAX_SEQ


def validate_hex(raw: Any, *, allow_empty: bool = True) -> str:
    if raw is None:
        raw = ""
    if not isinstance(raw, str) or len(raw) % 2 != 0 or not HEX_RE.match(raw):
        raise ProtocolError("invalid hex")
    if not allow_empty and not raw:
        raise ProtocolError("empty hex")
    return raw.lower()


def validate_uin(raw: Any) -> str:
    uin = "0" if raw is None or raw == "" else str(raw)
    if not uin.isascii() or not uin.isdecimal() or len(uin) > 20 or int(uin) > MAX_UIN:
        raise ProtocolError("invalid uin")
    return uin


def validate_machine_id(raw: Any) -> str:
    if raw is None or raw == "":
        return ""
    if not isinstance(raw, str) or not HEX32_RE.match(raw):
        raise ProtocolError("invalid machine_id")
    return raw.lower()


def validate_qimei(raw: Any) -> str:
    if raw is None:
        return ""
    if not isinstance(raw, str) or not QIMEI_RE.match(raw):
        raise ProtocolError("invalid qimei")
    return raw


def parse_sign_request(body: Mapping[str, Any]) -> dict[str, Any]:
    """把 DeepSuki 的 /sign 请求体收成内部结构。

    machine_id 与 qimei 只做校验，不参与转发也不留存 —— 私有部署下
    签名是无状态的，这两个字段在 QsigNT 侧没有对应位置。
    """
    if not isinstance(body, Mapping):
        raise ProtocolError("expected json object")
    if "cmd" not in body:
        raise ProtocolError("missing cmd")
    if "seq" not in body:
        raise ProtocolError("missing seq")
    return {
        "cmd": validate_cmd(body.get("cmd")),
        "seq": validate_seq(body.get("seq")),
        "src": validate_hex(body.get("src", "")),
        "uin": validate_uin(body.get("uin", "0")),
        "machine_id": validate_machine_id(body.get("machine_id", "")),
        "qimei": validate_qimei(body.get("qimei", "")),
    }


def to_upstream_payload(parsed: Mapping[str, Any]) -> dict[str, Any]:
    """映射到 QsigNT 的 /api/sign/sec-sign 请求体。"""
    return {
        "uin": parsed["uin"],
        "command": parsed["cmd"],
        "seq": parsed["seq"],
        "body": parsed["src"],
    }


def from_upstream_response(body: Any) -> dict[str, Any]:
    """把 QsigNT 的 {code,message,value{sec_*}} 折成 DeepSuki 的 {value{sign,token,extra}}。"""
    if not isinstance(body, Mapping):
        raise ProtocolError("upstream returned invalid JSON")
    code = body.get("code", 0)
    if code not in (0, None):
        message = body.get("message") or "upstream rejected the request"
        raise ProtocolError(str(message))
    value = body.get("value")
    if not isinstance(value, Mapping):
        raise ProtocolError("upstream response missing value")

    def pick(key: str) -> str:
        raw = value.get(key, "")
        if not isinstance(raw, str):
            raise ProtocolError(f"upstream field {key} is not a string")
        return raw.lower()

    sign = pick("sec_sign")
    token = pick("sec_token")
    extra = pick("sec_extra")
    if not sign and not token and not extra:
        raise ProtocolError("empty sign payload")
    return {"value": {"sign": sign, "token": token, "extra": extra}, "channel_requests": []}
