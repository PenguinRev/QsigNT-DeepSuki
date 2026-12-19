"""FastAPI 应用：对外说 DeepSuki-QSign 的协议，对内转发给 QsigNT。"""

from __future__ import annotations

import hmac
import json
from contextlib import asynccontextmanager
from typing import Any

import httpx
from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from . import __version__
from .config import Settings
from .protocol import ProtocolError, parse_sign_request, to_upstream_payload
from .upstream import UpstreamError, probe, request_sign

ENGINE = "qsignt-bridge"
CHANNEL_ACTIONS = ("session", "complete", "poll", "close")


def create_app(
    settings: Settings | None = None,
    transport: httpx.AsyncBaseTransport | None = None,
) -> FastAPI:
    settings = settings or Settings.from_env()

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        app.state.client = httpx.AsyncClient(timeout=settings.timeout, transport=transport)
        try:
            yield
        finally:
            await app.state.client.aclose()

    app = FastAPI(
        title="QsigNT-DeepSuki",
        version=__version__,
        summary="DeepSuki-QSign 协议到 QsigNT 的桥接层",
        lifespan=lifespan,
    )
    app.state.settings = settings

    # FastAPI 的 HTTPException 继承自 Starlette 的，注册基类即可一并覆盖路由 404。
    @app.exception_handler(StarletteHTTPException)
    async def _http_error(_: Request, exc: StarletteHTTPException) -> JSONResponse:
        return JSONResponse(status_code=exc.status_code, content={"error": str(exc.detail)})

    async def authorize(request: Request) -> None:
        if not settings.bridge_token:
            return
        header = request.headers.get("authorization", "")
        expected = f"Bearer {settings.bridge_token}"
        if not hmac.compare_digest(header.encode("utf-8"), expected.encode("ascii")):
            raise HTTPException(401, "unauthorized")

    @app.get("/")
    async def index() -> dict[str, Any]:
        return {
            "engine": ENGINE,
            "version": __version__,
            "upstream": settings.upstream_url,
            "channel_supported": False,
        }

    @app.get("/healthz")
    async def healthz() -> JSONResponse:
        upstream = await probe(app.state.client, settings)
        payload = {
            "ok": bool(upstream.get("ok")),
            "engine": ENGINE,
            "channel_supported": False,
            "upstream": upstream,
        }
        return JSONResponse(status_code=200 if payload["ok"] else 503, content=payload)

    @app.post("/sign", dependencies=[Depends(authorize)])
    async def sign(request: Request) -> dict[str, Any]:
        raw = await request.body()
        if len(raw) > settings.max_body_bytes:
            raise HTTPException(413, "request body too large")
        try:
            body = json.loads(raw or b"{}")
        except json.JSONDecodeError as exc:
            raise HTTPException(400, f"bad request: {exc}") from exc
        try:
            parsed = parse_sign_request(body)
        except ProtocolError as exc:
            raise HTTPException(400, f"bad request: {exc}") from exc
        try:
            return await request_sign(app.state.client, settings, to_upstream_payload(parsed))
        except UpstreamError as exc:
            raise HTTPException(502, str(exc)) from exc

    @app.post("/channel/{action}", dependencies=[Depends(authorize)])
    async def channel(action: str) -> JSONResponse:
        # 安全通道需要原生组件的回调上下文，QsigNT 侧没有这个入口。
        # 返回 404 是 DeepSuki 客户端约定的“不支持”信号，它会打一条 warn 后继续登录。
        detail = "channel not supported" if action in CHANNEL_ACTIONS else "not found"
        return JSONResponse(status_code=404, content={"error": detail})

    return app


app = create_app()
