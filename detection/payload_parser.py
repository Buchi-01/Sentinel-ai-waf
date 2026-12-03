"""
detection/payload_parser.py

Parses structured request payloads -- JSON bodies, GraphQL operations, and
JWTs found in Authorization headers -- into a normalised inspection report.
This lets the rest of the pipeline reason about REST/GraphQL/JWT-specific
risk without every module reimplementing its own parsing logic.
"""

from __future__ import annotations

import base64
import binascii
import json
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from ai_engine.feature_builder import RawRequest


@dataclass
class PayloadInspectionReport:
    is_json: bool = False
    json_depth: int = 0
    json_key_count: int = 0
    is_graphql: bool = False
    graphql_operation: Optional[str] = None
    has_jwt: bool = False
    jwt_header: Optional[dict] = None
    jwt_payload: Optional[dict] = None
    jwt_alg_none_attack: bool = False
    parse_warnings: List[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "is_json": self.is_json,
            "json_depth": self.json_depth,
            "json_key_count": self.json_key_count,
            "is_graphql": self.is_graphql,
            "graphql_operation": self.graphql_operation,
            "has_jwt": self.has_jwt,
            "jwt_alg_none_attack": self.jwt_alg_none_attack,
            "parse_warnings": self.parse_warnings,
        }


def _json_depth(obj: Any, current: int = 1) -> int:
    if isinstance(obj, dict) and obj:
        return max(_json_depth(v, current + 1) for v in obj.values())
    if isinstance(obj, list) and obj:
        return max(_json_depth(v, current + 1) for v in obj)
    return current


def _count_keys(obj: Any) -> int:
    count = 0
    if isinstance(obj, dict):
        count += len(obj)
        for v in obj.values():
            count += _count_keys(v)
    elif isinstance(obj, list):
        for v in obj:
            count += _count_keys(v)
    return count


def _decode_jwt_segment(segment: str) -> Optional[dict]:
    padded = segment + "=" * (-len(segment) % 4)
    try:
        decoded = base64.urlsafe_b64decode(padded.encode("utf-8"))
        return json.loads(decoded.decode("utf-8", errors="ignore"))
    except (binascii.Error, ValueError, UnicodeDecodeError):
        return None


class PayloadParser:
    """Stateless parser: RawRequest -> PayloadInspectionReport."""

    def inspect(self, request: RawRequest) -> PayloadInspectionReport:
        report = PayloadInspectionReport()

        # --- JSON / GraphQL body inspection -------------------------------
        body = request.body.strip()
        if body:
            try:
                parsed = json.loads(body)
                report.is_json = True
                report.json_depth = _json_depth(parsed)
                report.json_key_count = _count_keys(parsed)

                if isinstance(parsed, dict) and ("query" in parsed or "mutation" in parsed):
                    report.is_graphql = True
                    gql_text = str(parsed.get("query", ""))
                    if "mutation" in gql_text.lower():
                        report.graphql_operation = "mutation"
                    elif "subscription" in gql_text.lower():
                        report.graphql_operation = "subscription"
                    else:
                        report.graphql_operation = "query"
            except (json.JSONDecodeError, TypeError):
                report.parse_warnings.append("body_not_valid_json")

        # --- JWT inspection (Authorization: Bearer <jwt>) -----------------
        auth_header = request.headers.get("Authorization", "") or request.headers.get("authorization", "")
        if auth_header.lower().startswith("bearer "):
            token = auth_header.split(" ", 1)[1].strip()
            parts = token.split(".")
            if len(parts) == 3:
                header = _decode_jwt_segment(parts[0])
                payload = _decode_jwt_segment(parts[1])
                if header is not None:
                    report.has_jwt = True
                    report.jwt_header = header
                    report.jwt_payload = payload
                    alg = str(header.get("alg", "")).lower()
                    if alg in ("none", ""):
                        report.jwt_alg_none_attack = True
                else:
                    report.parse_warnings.append("jwt_header_undecodable")
            else:
                report.parse_warnings.append("jwt_malformed_segments")

        return report
