"""
api/middleware.py

ASGI middleware that intercepts every inbound HTTP request, runs it through
the DetectionPipeline, logs the outcome, and either forwards the request
(Allow/Log), returns a CAPTCHA challenge stub, or blocks it outright --
before it ever reaches application route handlers.
"""

from __future__ import annotations

import json
from typing import Callable

from fastapi import Request, Response
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.types import ASGIApp

from ai_engine.feature_builder import RawRequest
from ai_engine.pipeline import DetectionPipeline, get_pipeline
from configs.config_loader import get_config
from storage.logger import RequestLogWriter, get_logger

logger = get_logger("sentinel.middleware")

# Paths that must never be intercepted (the WAF's own management surface,
# health checks, and static dashboard assets).
EXEMPT_PATH_PREFIXES = ("/health", "/api/v1/scan", "/api/v1/stats", "/api/v1/logs", "/api/v1/ip",
                         "/api/v1/model", "/docs", "/openapi.json", "/redoc")


def _extract_client_ip(request: Request) -> str:
    forwarded = request.headers.get("x-forwarded-for")
    if forwarded:
        return forwarded.split(",")[0].strip()
    return request.client.host if request.client else "0.0.0.0"


class SentinelMiddleware(BaseHTTPMiddleware):
    """Core WAF enforcement point."""

    def __init__(self, app: ASGIApp) -> None:
        super().__init__(app)
        cfg = get_config().data
        self.enforce_mode = cfg.app.enforce_mode
        self.pipeline: DetectionPipeline = get_pipeline()
        self.log_writer = RequestLogWriter()

    async def dispatch(self, request: Request, call_next: Callable) -> Response:
        path = request.url.path

        if any(path.startswith(p) for p in EXEMPT_PATH_PREFIXES):
            return await call_next(request)

        client_ip = _extract_client_ip(request)

        if self.pipeline.ip_tracker.is_blacklisted(client_ip):
            return self._deny_response(reason="ip_blacklisted", status_code=403)

        body_bytes = await request.body()
        body_text = body_bytes.decode("utf-8", errors="ignore") if body_bytes else ""

        raw_request = RawRequest(
            method=request.method,
            path=path,
            query_string=str(request.url.query or ""),
            headers=dict(request.headers),
            cookies=dict(request.cookies),
            body=body_text,
            client_ip=client_ip,
        )

        if self.pipeline.ip_tracker.is_whitelisted(client_ip):
            return await self._forward(request, call_next, body_bytes)

        outcome = self.pipeline.run(raw_request)
        result = outcome.to_dict()

        self.log_writer.write(
            client_ip=client_ip,
            method=request.method,
            path=path,
            query_string=raw_request.query_string,
            predicted_class=outcome.predicted_class,
            confidence=outcome.confidence,
            assessment_dict=result,
            triggered_rules=outcome.triggered_rules,
            severity=outcome.classification.severity,
        )

        decision = result["decision"]

        if not self.enforce_mode:
            # Observe-only mode: always forward, but decisions are still logged.
            return await self._forward(request, call_next, body_bytes)

        if decision == "block":
            return self._deny_response(reason="threat_score_block", status_code=403, outcome=result)

        if decision == "captcha":
            return self._challenge_response(outcome=result)

        # allow / log both forward the request
        return await self._forward(request, call_next, body_bytes)

    async def _forward(self, request: Request, call_next: Callable, body_bytes: bytes) -> Response:
        async def receive():
            return {"type": "http.request", "body": body_bytes, "more_body": False}

        request._receive = receive  # re-inject consumed body for downstream handlers
        return await call_next(request)

    def _deny_response(self, reason: str, status_code: int, outcome: dict | None = None) -> Response:
        payload = {"blocked": True, "reason": reason}
        if outcome:
            payload["assessment"] = outcome
        return Response(
            content=json.dumps(payload),
            status_code=status_code,
            media_type="application/json",
        )

    def _challenge_response(self, outcome: dict) -> Response:
        payload = {
            "challenge_required": True,
            "challenge_type": "captcha",
            "message": "Suspicious activity detected. Please complete verification to continue.",
            "assessment": outcome,
        }
        return Response(
            content=json.dumps(payload),
            status_code=429,
            media_type="application/json",
        )
