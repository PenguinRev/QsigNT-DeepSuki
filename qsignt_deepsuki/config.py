"""运行期配置，全部来自环境变量，不落盘、不持久化任何设备信息。"""

from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Mapping

DEFAULT_UPSTREAM = "http://127.0.0.1:8080"
DEFAULT_TIMEOUT = 10.0
MAX_BODY_BYTES = 4 * 1024 * 1024
MAX_TOKEN_LEN = 512

SIGN_PATH = "/api/sign/sec-sign"
HEALTH_PATH = "/health"


def _printable_token(raw: str, name: str) -> str:
    """与 DeepSuki-QSign 同口径：可打印 ASCII、无空格、长度不超过 512。"""
    if not raw:
        return ""
    if len(raw) > MAX_TOKEN_LEN or any(ord(ch) < 0x21 or ord(ch) > 0x7E for ch in raw):
        raise ValueError(f"{name} 必须是长度不超过 {MAX_TOKEN_LEN} 的可打印 ASCII，且不含空格")
    return raw


def normalize_upstream(raw: str) -> str:
    """接受基址或完整签名端点，统一收敛成基址。"""
    url = (raw or DEFAULT_UPSTREAM).strip()
    if not url:
        url = DEFAULT_UPSTREAM
    if not url.startswith(("http://", "https://")):
        raise ValueError("QSIGNT_UPSTREAM_URL 必须以 http:// 或 https:// 开头")
    url = url.rstrip("/")
    if url.endswith(SIGN_PATH):
        url = url[: -len(SIGN_PATH)].rstrip("/")
    return url


@dataclass(frozen=True)
class Settings:
    upstream_url: str = DEFAULT_UPSTREAM
    upstream_token: str = ""
    bridge_token: str = ""
    timeout: float = DEFAULT_TIMEOUT
    max_body_bytes: int = MAX_BODY_BYTES

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> "Settings":
        env = os.environ if env is None else env
        bridge = env.get("QSIGNT_BRIDGE_TOKEN") or env.get("DEEPSUKI_QSIGN_API_TOKEN") or ""
        upstream_token = env.get("QSIGNT_UPSTREAM_TOKEN") or ""
        raw_timeout = env.get("QSIGNT_UPSTREAM_TIMEOUT") or ""
        try:
            timeout = float(raw_timeout) if raw_timeout else DEFAULT_TIMEOUT
        except ValueError as exc:
            raise ValueError("QSIGNT_UPSTREAM_TIMEOUT 必须是数字") from exc
        if timeout <= 0:
            raise ValueError("QSIGNT_UPSTREAM_TIMEOUT 必须大于 0")
        return cls(
            upstream_url=normalize_upstream(env.get("QSIGNT_UPSTREAM_URL", "")),
            upstream_token=_printable_token(upstream_token, "QSIGNT_UPSTREAM_TOKEN"),
            bridge_token=_printable_token(bridge, "QSIGNT_BRIDGE_TOKEN"),
            timeout=timeout,
        )
