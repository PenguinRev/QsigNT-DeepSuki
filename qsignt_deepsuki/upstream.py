"""到 QsigNT 的上游调用。"""

from __future__ import annotations

from typing import Any

import httpx

from .config import HEALTH_PATH, SIGN_PATH, Settings
from .protocol import ProtocolError, from_upstream_response


class UpstreamError(RuntimeError):
    """上游不可达、返回异常状态或响应结构不对。"""


def _headers(settings: Settings) -> dict[str, str]:
    if settings.upstream_token:
        return {"Authorization": f"Bearer {settings.upstream_token}"}
    return {}


async def request_sign(
    client: httpx.AsyncClient, settings: Settings, payload: dict[str, Any]
) -> dict[str, Any]:
    url = settings.upstream_url + SIGN_PATH
    try:
        response = await client.post(url, json=payload, headers=_headers(settings))
    except httpx.HTTPError as exc:
        raise UpstreamError(f"upstream unreachable: {exc.__class__.__name__}") from exc

    if response.status_code != 200:
        raise UpstreamError(f"upstream HTTP {response.status_code}")
    try:
        body = response.json()
    except ValueError as exc:
        raise UpstreamError("upstream returned invalid JSON") from exc
    try:
        return from_upstream_response(body)
    except ProtocolError as exc:
        raise UpstreamError(str(exc)) from exc


async def probe(client: httpx.AsyncClient, settings: Settings) -> dict[str, Any]:
    """探测上游 /health，用于 /healthz。"""
    url = settings.upstream_url + HEALTH_PATH
    try:
        response = await client.get(url, headers=_headers(settings))
    except httpx.HTTPError as exc:
        return {"ok": False, "error": f"upstream unreachable: {exc.__class__.__name__}"}
    if response.status_code != 200:
        return {"ok": False, "error": f"upstream HTTP {response.status_code}"}
    try:
        body = response.json()
    except ValueError:
        return {"ok": False, "error": "upstream returned invalid JSON"}
    if not isinstance(body, dict):
        return {"ok": False, "error": "upstream returned invalid JSON"}
    return {
        "ok": True,
        "version": body.get("version", ""),
        "calls": body.get("calls", 0),
    }
