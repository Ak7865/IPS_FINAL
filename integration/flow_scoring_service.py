#!/usr/bin/env python3
"""Loopback-only adapter for the existing pure ML flow scorer."""

from __future__ import annotations

import importlib.util
import json
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any


ML_SERVER_FILE = Path("/app/integration/windows_ml_service/server.py")
MAX_BODY_BYTES = 2_000_000
SCORER_MODULE: Any | None = None
SCORER_LOAD_ERROR: str | None = None


def load_scorer() -> None:
    global SCORER_MODULE, SCORER_LOAD_ERROR
    try:
        server_dir = str(ML_SERVER_FILE.parent)
        if server_dir not in sys.path:
            sys.path.insert(0, server_dir)
        spec = importlib.util.spec_from_file_location("ips_existing_ml_runtime", ML_SERVER_FILE)
        if spec is None or spec.loader is None:
            raise RuntimeError("ml_runtime_import_unavailable")
        module = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = module
        spec.loader.exec_module(module)
        if not callable(getattr(module, "score_flow", None)):
            raise RuntimeError("ml_score_function_missing")
        SCORER_MODULE = module
    except Exception as exc:
        SCORER_LOAD_ERROR = type(exc).__name__
        print(f"ML scorer unavailable; scoring requests will fail closed ({SCORER_LOAD_ERROR}).", flush=True)


class ScoringHandler(BaseHTTPRequestHandler):
    def reply(self, status: int, payload: dict[str, Any]) -> None:
        body = json.dumps(payload, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        if self.path != "/healthz":
            self.reply(404, {"error": "not_found"})
            return
        ready = SCORER_MODULE is not None
        self.reply(200 if ready else 503, {
            "status": "ready" if ready else "unavailable",
            "error": SCORER_LOAD_ERROR,
            "model_version": getattr(SCORER_MODULE, "MODEL_VERSION", None),
            "feature_compatibility": getattr(SCORER_MODULE, "FEATURE_COMPATIBILITY", "NOT_VERIFIED"),
        })

    def do_POST(self) -> None:
        if self.path != "/api/v1/score-flow":
            self.reply(404, {"error": "not_found"})
            return
        if SCORER_MODULE is None:
            self.reply(503, {"error": SCORER_LOAD_ERROR or "scorer_unavailable"})
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self.reply(400, {"error": "invalid_content_length"})
            return
        if length <= 0 or length > MAX_BODY_BYTES:
            self.reply(413, {"error": "invalid_body_size"})
            return
        try:
            flow = json.loads(self.rfile.read(length).decode("utf-8"))
            if not isinstance(flow, dict):
                raise ValueError("flow_must_be_object")
            scores = SCORER_MODULE.score_flow(flow)
            self.reply(200, {
                "model_version": SCORER_MODULE.MODEL_VERSION,
                "scores": scores,
                "feature_compatibility": SCORER_MODULE.FEATURE_COMPATIBILITY,
            })
        except (UnicodeDecodeError, json.JSONDecodeError, TypeError, ValueError) as exc:
            self.reply(400, {"error": type(exc).__name__})
        except Exception as exc:
            self.reply(500, {"error": type(exc).__name__})

    def log_message(self, fmt: str, *args: Any) -> None:
        return


def main() -> None:
    load_scorer()
    server = ThreadingHTTPServer(("127.0.0.1", 8092), ScoringHandler)
    server.daemon_threads = True
    print("ML flow scorer listening on loopback port 8092", flush=True)
    try:
        server.serve_forever()
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
