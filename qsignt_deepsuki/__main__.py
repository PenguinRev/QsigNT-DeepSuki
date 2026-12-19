"""命令行入口：python -m qsignt_deepsuki"""

from __future__ import annotations

import argparse
import os
import sys

from .config import Settings, normalize_upstream


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="qsignt-deepsuki",
        description="DeepSuki-QSign 协议到 QsigNT 的桥接层",
    )
    parser.add_argument("--host", default="127.0.0.1", help="监听地址，默认 127.0.0.1")
    parser.add_argument("--port", type=int, default=18080, help="监听端口，默认 18080")
    parser.add_argument("--upstream", default="", help="QsigNT 基址，默认取 QSIGNT_UPSTREAM_URL 或 http://127.0.0.1:8080")
    parser.add_argument("--token", default="", help="本服务要求的 Bearer Key，留空则不鉴权")
    parser.add_argument("--upstream-token", default="", help="访问 QsigNT 时携带的 Bearer Key")
    parser.add_argument("--timeout", type=float, default=0.0, help="上游超时秒数，默认 10")
    parser.add_argument("--log-level", default="info", help="uvicorn 日志级别，默认 info")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    env = dict(os.environ)
    try:
        if args.upstream:
            env["QSIGNT_UPSTREAM_URL"] = normalize_upstream(args.upstream)
        if args.token:
            env["QSIGNT_BRIDGE_TOKEN"] = args.token
        if args.upstream_token:
            env["QSIGNT_UPSTREAM_TOKEN"] = args.upstream_token
        if args.timeout:
            env["QSIGNT_UPSTREAM_TIMEOUT"] = str(args.timeout)
        Settings.from_env(env)
    except ValueError as exc:
        print(f"[!] {exc}", file=sys.stderr)
        return 2

    os.environ.update(
        {
            key: env[key]
            for key in (
                "QSIGNT_UPSTREAM_URL",
                "QSIGNT_BRIDGE_TOKEN",
                "QSIGNT_UPSTREAM_TOKEN",
                "QSIGNT_UPSTREAM_TIMEOUT",
            )
            if key in env
        }
    )

    import uvicorn

    uvicorn.run(
        "qsignt_deepsuki.app:app",
        host=args.host,
        port=args.port,
        log_level=args.log_level,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
