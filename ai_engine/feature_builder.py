"""
ai_engine/feature_builder.py

Converts a raw HTTP request (method, path, query string, headers, cookies,
body) into a fixed-length numeric feature vector that the classifier can
consume. This is the single most important module in SentinelAI-WAF: every
detection decision downstream is only as good as the signal produced here.

Design notes
------------
* All features are cheap to compute (O(n) over the request text) so the
  extractor can run inline on every request without adding meaningful
  latency.
* Features are returned as an ordered dict so the ordering used at train
  time and at inference time is always guaranteed to match (enforced via
  FEATURE_ORDER + the feature_manifest.json written by the trainer).
* String/text is taken from method + path + query + a JSON-flattened body +
  a flattened header blob, so the same statistical features (entropy,
  symbol ratios, etc.) are computed consistently regardless of where in the
  request an attacker hides the payload.
"""

from __future__ import annotations

import base64
import math
import re
import string
from collections import Counter, OrderedDict
from dataclasses import dataclass, field
from typing import Any, Dict, List, Mapping, Optional
from urllib.parse import parse_qs, unquote_plus, urlsplit

# ---------------------------------------------------------------------------
# Keyword dictionaries used for density-style features. These are
# intentionally lightweight; heavier pattern matching lives in
# detection/heuristics.py. Here we only need *counts* to feed the model.
# ---------------------------------------------------------------------------

SQL_KEYWORDS = (
    "select", "union", "insert", "update", "delete", "drop", "sleep",
    "benchmark", "information_schema", "or 1=1", "' or '", "--", "xp_cmdshell",
    "waitfor", "cast(", "concat(", "having", "group_concat",
)

XSS_KEYWORDS = (
    "<script", "onerror=", "onload=", "javascript:", "<img", "<svg",
    "document.cookie", "alert(", "String.fromCharCode", "<iframe", "onmouseover=",
)

CMD_INJECTION_KEYWORDS = (
    ";", "&&", "|", "`", "$(", "wget ", "curl ", "nc -", "/bin/sh", "/bin/bash",
    "cmd.exe", "powershell",
)

PATH_TRAVERSAL_KEYWORDS = (
    "../", "..\\", "%2e%2e", "%252e", "etc/passwd", "boot.ini", "win.ini",
)

SUSPICIOUS_ENCODING_PATTERNS = (
    re.compile(r"%[0-9a-fA-F]{2}"),       # url-encoded byte
    re.compile(r"%25[0-9a-fA-F]{2}"),     # double url-encoded
    re.compile(r"\\x[0-9a-fA-F]{2}"),     # hex-escaped
    re.compile(r"&#x?[0-9a-fA-F]+;"),     # html entity encoding
)

BASE64_PATTERN = re.compile(r"^[A-Za-z0-9+/]{16,}={0,2}$")

FEATURE_ORDER: List[str] = [
    "url_length",
    "url_entropy",
    "shannon_entropy_full",
    "param_count",
    "header_count",
    "cookie_count",
    "payload_length",
    "digit_ratio",
    "uppercase_ratio",
    "special_symbol_ratio",
    "repeated_char_ratio",
    "unicode_ratio",
    "suspicious_encoding_hits",
    "base64_probability",
    "sql_keyword_density",
    "xss_keyword_density",
    "cmd_injection_hits",
    "path_traversal_hits",
    "method_risk_score",
    "content_type_risk",
    "keyword_density_total",
]


@dataclass
class RawRequest:
    """Normalised view of an inbound HTTP request used across the pipeline."""

    method: str
    path: str
    query_string: str = ""
    headers: Mapping[str, str] = field(default_factory=dict)
    cookies: Mapping[str, str] = field(default_factory=dict)
    body: str = ""
    client_ip: str = "0.0.0.0"

    @property
    def full_text(self) -> str:
        """Flattened representation used for text-statistics style features.
        Query string and body are URL-decoded first so percent-encoded
        attack payloads (e.g. %27 for ', %3D for =) can't sneak past
        keyword/regex detection just by being encoded."""
        header_blob = " ".join(f"{k}:{v}" for k, v in self.headers.items())
        cookie_blob = " ".join(f"{k}={v}" for k, v in self.cookies.items())
        decoded_query = unquote_plus(self.query_string)
        decoded_body = unquote_plus(self.body) if self.body else self.body
        return " ".join([self.path, decoded_query, decoded_body, header_blob, cookie_blob])


def _shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _ratio(numerator: int, denominator: int) -> float:
    return numerator / denominator if denominator else 0.0


def _repeated_char_ratio(text: str) -> float:
    """Fraction of characters that are an immediate repeat of the previous one.
    Attack payloads (e.g. padding for buffer probing, `AAAA...`) tend to spike
    this, while natural language / normal params stay low."""
    if len(text) < 2:
        return 0.0
    repeats = sum(1 for a, b in zip(text, text[1:]) if a == b)
    return repeats / (len(text) - 1)


def _unicode_ratio(text: str) -> float:
    if not text:
        return 0.0
    non_ascii = sum(1 for ch in text if ord(ch) > 127)
    return non_ascii / len(text)


def _base64_probability(text: str) -> float:
    """Scans whitespace-delimited tokens and returns the fraction that look
    like plausible base64 blobs. Cheap proxy for encoded-payload smuggling."""
    tokens = [t for t in re.split(r"[\s&=?]+", text) if len(t) >= 16]
    if not tokens:
        return 0.0
    hits = sum(1 for t in tokens if BASE64_PATTERN.match(t))
    return hits / len(tokens)


def _keyword_density(text_lower: str, keywords: tuple) -> float:
    if not text_lower:
        return 0.0
    hits = sum(text_lower.count(kw) for kw in keywords)
    # normalise by text length (per 100 chars) so long/short payloads are comparable
    return round((hits / max(len(text_lower), 1)) * 100, 6)


def _method_risk_score(method: str) -> float:
    risk_table = {
        "GET": 0.1, "POST": 0.3, "PUT": 0.5, "DELETE": 0.6,
        "PATCH": 0.4, "OPTIONS": 0.2, "HEAD": 0.1, "TRACE": 0.8, "CONNECT": 0.7,
    }
    return risk_table.get(method.upper(), 0.5)


def _content_type_risk(headers: Mapping[str, str]) -> float:
    content_type = ""
    for k, v in headers.items():
        if k.lower() == "content-type":
            content_type = v.lower()
            break
    if "multipart/form-data" in content_type:
        return 0.4
    if "application/json" in content_type:
        return 0.2
    if "x-www-form-urlencoded" in content_type:
        return 0.25
    if content_type == "":
        return 0.15
    return 0.5


class FeatureBuilder:
    """Stateless transformer: RawRequest -> OrderedDict[str, float]."""

    feature_names: List[str] = FEATURE_ORDER

    def extract(self, request: RawRequest) -> "OrderedDict[str, float]":
        full_text = request.full_text
        text_lower = full_text.lower()

        parsed_query = parse_qs(request.query_string) if request.query_string else {}
        param_count = sum(len(v) for v in parsed_query.values())

        suspicious_encoding_hits = sum(
            len(pattern.findall(full_text)) for pattern in SUSPICIOUS_ENCODING_PATTERNS
        )

        digits = sum(ch.isdigit() for ch in full_text)
        uppercase = sum(ch.isupper() for ch in full_text)
        special_symbols = sum(1 for ch in full_text if ch in string.punctuation)

        sql_density = _keyword_density(text_lower, SQL_KEYWORDS)
        xss_density = _keyword_density(text_lower, XSS_KEYWORDS)
        cmd_hits = sum(text_lower.count(kw) for kw in CMD_INJECTION_KEYWORDS)
        traversal_hits = sum(text_lower.count(kw) for kw in PATH_TRAVERSAL_KEYWORDS)

        features: "OrderedDict[str, float]" = OrderedDict()
        features["url_length"] = float(len(request.path) + len(request.query_string))
        features["url_entropy"] = _shannon_entropy(request.path + request.query_string)
        features["shannon_entropy_full"] = _shannon_entropy(full_text)
        features["param_count"] = float(param_count)
        features["header_count"] = float(len(request.headers))
        features["cookie_count"] = float(len(request.cookies))
        features["payload_length"] = float(len(request.body))
        features["digit_ratio"] = _ratio(digits, len(full_text))
        features["uppercase_ratio"] = _ratio(uppercase, len(full_text))
        features["special_symbol_ratio"] = _ratio(special_symbols, len(full_text))
        features["repeated_char_ratio"] = _repeated_char_ratio(full_text)
        features["unicode_ratio"] = _unicode_ratio(full_text)
        features["suspicious_encoding_hits"] = float(suspicious_encoding_hits)
        features["base64_probability"] = _base64_probability(full_text)
        features["sql_keyword_density"] = sql_density
        features["xss_keyword_density"] = xss_density
        features["cmd_injection_hits"] = float(cmd_hits)
        features["path_traversal_hits"] = float(traversal_hits)
        features["method_risk_score"] = _method_risk_score(request.method)
        features["content_type_risk"] = _content_type_risk(request.headers)
        features["keyword_density_total"] = round(sql_density + xss_density + cmd_hits + traversal_hits, 6)

        return features

    def to_vector(self, request: RawRequest) -> List[float]:
        feats = self.extract(request)
        return [feats[name] for name in self.feature_names]

    @staticmethod
    def from_http_components(
        method: str,
        url: str,
        headers: Optional[Mapping[str, str]] = None,
        cookies: Optional[Mapping[str, str]] = None,
        body: str = "",
        client_ip: str = "0.0.0.0",
    ) -> RawRequest:
        split = urlsplit(url)
        return RawRequest(
            method=method,
            path=split.path or "/",
            query_string=split.query or "",
            headers=dict(headers or {}),
            cookies=dict(cookies or {}),
            body=body or "",
            client_ip=client_ip,
        )
