#!/usr/bin/env python3
"""Paymos Buildkite CI plugin runner (zero external dependencies, Python 3.8+).

Supports three hardened CI/CD actions:
  - verify-webhook: Offline HMAC-SHA256 verification for Paymos webhooks.
  - check-time:     GET /v1/time agent clock-skew verification for HMAC signing.
  - sandbox-smoke:  Strict Sandbox-only (pk_test_*/sk_test_*) invoice smoke test.

Canonical specification:
  - Single API origin: https://api.paymos.io (Sandbox vs Live by key prefix)
  - Request signing:   {timestamp}\\n{METHOD}\\n{path}\\n{query}\\n{body_sha256_or_empty}
  - Auth headers:      Authorization: HMAC-SHA256 <key>:<base64>, X-Request-Timestamp
  - Webhook header:    X-Webhook-Signature: t=<unix>,v1=<64-lowercase-hex>
"""

from __future__ import annotations

import base64
from dataclasses import dataclass
from decimal import Decimal, InvalidOperation
import errno
import hashlib
import hmac
import http.client
import ipaddress
import json
import os
import random
import re
import secrets
import shutil
import socket
import ssl
import stat
import subprocess
import sys
import time
from typing import Any, Callable, Dict, List, Mapping, Optional, Pattern, Sequence, Set, Tuple
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlsplit
from urllib.request import (
    HTTPHandler,
    HTTPRedirectHandler,
    HTTPSHandler,
    ProxyHandler,
    Request,
    build_opener,
)

PLUGIN_NAME = "paymos-buildkite-plugin"
PLUGIN_VERSION = "1.0.0"
USER_AGENT = f"paymos-buildkite-plugin/{PLUGIN_VERSION}"

DEFAULT_API_BASE_URL = "https://api.paymos.io"
DEFAULT_TIMEOUT_SECONDS = 15
MIN_TIMEOUT_SECONDS = 1
MAX_TIMEOUT_SECONDS = 120

DEFAULT_TOLERANCE_SECONDS = 300
MIN_TOLERANCE_SECONDS = 0
MAX_TOLERANCE_SECONDS = 86400

DEFAULT_MAX_BODY_BYTES = 1048576  # 1 MiB
MIN_BODY_BYTES = 1
MAX_BODY_BYTES = 10485760  # 10 MiB

DEFAULT_MAX_CLOCK_SKEW_SECONDS = 60
MIN_CLOCK_SKEW_SECONDS = 0
MAX_CLOCK_SKEW_SECONDS = 3600

MAX_HTTP_RESPONSE_BYTES = 1048576  # 1 MiB
MAX_HTTP_RETRIES = 2
DEFAULT_RETRY_BASE_DELAY_SECONDS = 0.150
MAX_RETRY_AFTER_SECONDS = 10.0

MAX_SIGNATURE_HEADER_BYTES = 4096
MAX_SIGNATURE_SEGMENTS = 32
MAX_V1_SIGNATURES = 16
MAX_WEBHOOK_SECRETS = 16
MAX_JSON_DEPTH = 32
MAX_JSON_NODES = 10000

# 4 accepted stablecoins; XAUT is a gold-backed asset and tracked separately.
STABLECOINS: Tuple[str, ...] = ("USDT", "USDC", "USD1", "DAI")
GOLD_BACKED_ASSETS: Tuple[str, ...] = ("XAUT",)
ACCEPTED_CRYPTO_ASSETS: Tuple[str, ...] = STABLECOINS + GOLD_BACKED_ASSETS

# 13 mainnet networks supported for deposits (Tron is TRC20, never "tron").
DEPOSIT_NETWORKS: Tuple[str, ...] = (
    "TRC20",
    "ERC20",
    "BEP20",
    "POLYGON",
    "ARBITRUM",
    "OPTIMISM",
    "BASE",
    "TON",
    "AVAX",
    "SOL",
    "NEAR",
    "SUI",
    "PLASMA",
)

# 11 mainnet networks supported for withdrawals (NEAR and SUI are deposit-only).
WITHDRAWAL_NETWORKS: Tuple[str, ...] = (
    "TRC20",
    "ERC20",
    "BEP20",
    "POLYGON",
    "ARBITRUM",
    "OPTIMISM",
    "BASE",
    "TON",
    "AVAX",
    "SOL",
    "PLASMA",
)

# Exact 45 ISO-4217 fiat currencies supported for invoice pricing.
FIAT_CURRENCIES: Tuple[str, ...] = (
    "USD", "EUR", "GBP", "CHF", "CAD", "AUD", "NZD", "JPY", "PLN", "CZK",
    "DKK", "SEK", "NOK", "HUF", "RUB", "UAH", "GEL", "CNY", "HKD", "KRW",
    "INR", "IDR", "MYR", "PHP", "THB", "VND", "PKR", "SGD", "BRL", "MXN",
    "ARS", "CLP", "TRY", "AED", "ILS", "NGN", "ZAR", "BDT", "BHD", "BMD",
    "KWD", "LKR", "MMK", "SAR", "TWD",
)

SUPPORTED_CURRENCIES: Tuple[str, ...] = ACCEPTED_CRYPTO_ASSETS + FIAT_CURRENCIES

# 18 canonical Paymos webhook event types.
INVOICE_WEBHOOK_EVENTS: Tuple[str, ...] = (
    "invoice.awaiting_payment",
    "invoice.confirming",
    "invoice.underpaid_waiting",
    "invoice.paid",
    "invoice.paid_over",
    "invoice.underpaid",
    "invoice.expired",
    "invoice.cancelled",
    "invoice.paid_late",
)
WITHDRAWAL_WEBHOOK_EVENTS: Tuple[str, ...] = (
    "withdrawal.created",
    "withdrawal.processing",
    "withdrawal.completed",
    "withdrawal.failed",
    "withdrawal.cancelled",
    "withdrawal.completion_rewound",
)
PAYMENT_CHANNEL_WEBHOOK_EVENTS: Tuple[str, ...] = (
    "payment_channel.deposit.confirming",
    "payment_channel.deposit.reorged",
    "payment_channel.deposit.confirmed",
)
CANONICAL_WEBHOOK_EVENTS: Tuple[str, ...] = (
    INVOICE_WEBHOOK_EVENTS + WITHDRAWAL_WEBHOOK_EVENTS + PAYMENT_CHANNEL_WEBHOOK_EVENTS
)

SIMULATE_INVOICE_STAGES: Tuple[str, ...] = ("paid", "overpaid", "underpay", "cancel")

EXPECTED_SIMULATED_STATUSES: Mapping[str, Tuple[str, ...]] = {
    "paid": ("paid",),
    "overpaid": ("paid_over",),
    "underpay": ("underpaid_waiting", "underpaid"),
    "cancel": ("cancelled",),
}

ENV_PREFIX = "BUILDKITE_PLUGIN_PAYMOS_"

ALLOWED_PLUGIN_ENV_SUFFIXES: Set[str] = {
    "ACTION",
    "API_BASE_URL",
    "ALLOW_INSECURE_LOCALHOST",
    "TIMEOUT_SECONDS",
    "ANNOTATE",
    "ANNOTATION_CONTEXT",
    "JSON_OUTPUT",
    "PAYLOAD_FILE",
    "SIGNATURE_HEADER",
    "SIGNATURE_HEADER_ENV",
    "WEBHOOK_SECRET_ENV",
    "WEBHOOK_SECRET_PREVIOUS_ENV",
    "TOLERANCE_SECONDS",
    "IGNORE_TIMESTAMP",
    "MAX_BODY_BYTES",
    "EXPECTED_EVENT_TYPE",
    "REQUIRE_CANONICAL_EVENT_TYPE",
    "MAX_CLOCK_SKEW_SECONDS",
    "API_KEY_ENV",
    "API_SECRET_ENV",
    "PROJECT_ID",
    "PROJECT_ID_ENV",
    "AMOUNT",
    "CURRENCY",
    "TOKEN",
    "NETWORK",
    "EXTERNAL_ORDER_ID",
    "SIMULATE_PAYMENT",
    "SIMULATE_STAGE",
}

FORBIDDEN_PLAINTEXT_SECRET_SUFFIXES: Set[str] = {
    "API_KEY",
    "API_SECRET",
    "WEBHOOK_SECRET",
    "WEBHOOK_SECRET_PREVIOUS",
    "SECRET",
    "SECRETS",
    "PRIVATE_KEY",
}

PROTOTYPE_POLLUTION_KEYS: Set[str] = {"__proto__", "constructor", "prototype"}

_ENV_NAME_RE = re.compile(r"\A[A-Za-z_][A-Za-z0-9_]{0,127}\Z")
_CREDENTIAL_PREFIXES: Tuple[str, ...] = (
    "pk_live_",
    "pk_test_",
    "rk_live_",
    "rk_test_",
    "sk_live_",
    "sk_test_",
    "whsec_",
)
_UNIX_TS_RE = re.compile(r"\A[1-9][0-9]{0,18}\Z")
_LOWER_HEX_64_RE = re.compile(r"\A[0-9a-f]{64}\Z")
_FUTURE_VERSION_KEY_RE = re.compile(r"\Av(?:[2-9][0-9]*|1[0-9]+)\Z")
_LOWER_EVEN_HEX_RE = re.compile(r"\A(?:[0-9a-f]{2})+\Z")
_PROJECT_ID_RE = re.compile(r"\Aprj_[A-Za-z0-9_-]{1,64}\Z")
_INVOICE_ID_RE = re.compile(r"\Ainv_[A-Za-z0-9_-]{1,64}\Z")
_SAFE_ID_RE = re.compile(r"\A[A-Za-z0-9._:-]{1,128}\Z")
_ANNOTATION_CONTEXT_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._-]{0,63}\Z")
_AMOUNT_RE = re.compile(r"\A(?:0|[1-9][0-9]{0,14})(?:\.[0-9]{1,8})?\Z")
_HEX_4_RE = re.compile(r"\A[0-9A-Fa-f]{4}\Z")
_HEX_2_RE = re.compile(r"\A[0-9A-Fa-f]{2}\Z")

_ANSI_ESCAPE_RE = re.compile(
    r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[@-Z\\-_])"
)
_CTRL_SINGLELINE_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_CTRL_MULTILINE_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]")

_SECRET_PATTERNS: Tuple[Pattern[str], ...] = (
    re.compile(r"(?<![A-Za-z0-9_])(?:pk|rk|sk)_(?:live|test)_[^\s\"'`,;)}\]\\]{1,256}", re.I),
    re.compile(r"(?<![A-Za-z0-9_])whsec_[^\s\"'`,;)}\]\\]{1,256}", re.I),
    re.compile(r"HMAC-SHA256\s+[A-Za-z0-9._~+/-]+:[A-Za-z0-9+/=_-]{8,}", re.I),
    re.compile(r"(?i)\bX-Webhook-Signature\s*[:=]\s*[^\r\n\"']{1,512}"),
    re.compile(r"(?i)\bt=[1-9][0-9]{0,18}(?:,\s*v[1-9][0-9]*=[0-9a-f]{16,128})+"),
    re.compile(r"(?i)([?&](?:api_?key|api_?secret|webhook_?secret|secret|token|signature)=)[^&\s\"']+"),
)

_CGNAT_NET = ipaddress.IPv4Network("100.64.0.0/10")
_NAT64_NET = ipaddress.IPv6Network("64:ff9b::/96")
_NAT64_LOCAL_NET = ipaddress.IPv6Network("64:ff9b:1::/48")
_LOOPBACK_HOSTS: Set[str] = {"localhost", "127.0.0.1", "::1"}


class PluginError(Exception):
    """Base error with exit code and machine-readable code."""

    exit_code: int = 1
    code: str = "plugin_error"

    def __init__(self, message: str, *, code: Optional[str] = None, exit_code: Optional[int] = None):
        super().__init__(message)
        if code is not None:
            self.code = code
        if exit_code is not None:
            self.exit_code = exit_code


class ConfigurationError(PluginError):
    exit_code = 2
    code = "configuration_error"


class SecurityError(PluginError):
    exit_code = 1
    code = "security_error"


class SSRFBlockedError(SecurityError):
    code = "ssrf_blocked"


class RedirectBlockedError(SecurityError):
    code = "redirect_blocked"


class WebhookVerificationError(PluginError):
    exit_code = 1
    code = "webhook_verification_failed"


class PayloadValidationError(WebhookVerificationError):
    code = "payload_validation_failed"


class ClockSkewError(PluginError):
    exit_code = 1
    code = "clock_skew_exceeded"


class ApiRequestError(PluginError):
    exit_code = 1
    code = "api_request_failed"

    def __init__(self, message: str, *, status_code: Optional[int] = None, code: str = "api_request_failed"):
        super().__init__(message, code=code)
        self.status_code = status_code


@dataclass(frozen=True)
class ParsedWebhookHeader:
    timestamp: int
    timestamp_str: str
    signatures: Tuple[str, ...]


@dataclass(frozen=True)
class WebhookVerificationResult:
    event_id: str
    event_type: str
    version: int
    occurred_at: int
    timestamp: int
    skew_seconds: int
    signature_count: int
    matched_signature_index: int
    matched_secret_index: int
    body_bytes: int
    timestamp_checked: bool


@dataclass(frozen=True)
class HttpResponse:
    status: int
    body: bytes
    headers: Mapping[str, str]


TransportFn = Callable[
    [str, str, Mapping[str, str], Optional[bytes], float, bool],
    HttpResponse,
]


# ---------------------------------------------------------------------------
# Hardened secret redactor (span-mapping across \uXXXX, \/, %XX, and raw text)
# ---------------------------------------------------------------------------

def _build_decoded_span_view(text: str) -> Tuple[str, List[int], List[int]]:
    """Decode ASCII JSON unicode escapes (\\u00XX), JSON slashes (\\/), and
    percent-encoding (%XX) into a shadow view while preserving original index
    spans so obfuscated secrets are redacted cleanly without mangling benign text.
    """
    chars: List[str] = []
    starts: List[int] = []
    ends: List[int] = []
    n = len(text)
    i = 0
    while i < n:
        ch = text[i]
        if ch == "\\" and i + 1 < n and text[i + 1] == "/":
            chars.append("/")
            starts.append(i)
            ends.append(i + 2)
            i += 2
            continue
        if (
            ch == "\\"
            and i + 5 < n
            and text[i + 1] in ("u", "U")
            and _HEX_4_RE.match(text[i + 2 : i + 6])
        ):
            code = int(text[i + 2 : i + 6], 16)
            if 0x20 <= code <= 0x7E:
                chars.append(chr(code))
                starts.append(i)
                ends.append(i + 6)
                i += 6
                continue
        if ch == "%" and i + 2 < n and _HEX_2_RE.match(text[i + 1 : i + 3]):
            code = int(text[i + 1 : i + 3], 16)
            if 0x20 <= code <= 0x7E:
                chars.append(chr(code))
                starts.append(i)
                ends.append(i + 3)
                i += 3
                continue
        chars.append(ch)
        starts.append(i)
        ends.append(i + 1)
        i += 1
    return "".join(chars), starts, ends


def _merge_spans(spans: List[Tuple[int, int]]) -> List[Tuple[int, int]]:
    if not spans:
        return []
    spans_sorted = sorted(spans)
    merged: List[Tuple[int, int]] = [spans_sorted[0]]
    for start, end in spans_sorted[1:]:
        prev_start, prev_end = merged[-1]
        if start <= prev_end:
            merged[-1] = (prev_start, max(prev_end, end))
        else:
            merged.append((start, end))
    return merged


def redact_secrets(
    value: Any,
    extra_secrets: Sequence[str] = (),
    *,
    multiline: bool = False,
) -> str:
    """Scrub Paymos credentials, signatures, explicit secrets (including
    JSON-escaped / percent-encoded / base64 forms), ANSI sequences, and control
    characters from logs, errors, and Buildkite annotations.
    """
    text = "" if value is None else str(value)
    text = _ANSI_ESCAPE_RE.sub("", text)
    if multiline:
        text = text.replace("\r\n", "\n").replace("\r", "\n")
        text = _CTRL_MULTILINE_RE.sub("", text)
    else:
        text = _CTRL_SINGLELINE_RE.sub(" ", text)

    if not text:
        return ""

    decoded, starts, ends = _build_decoded_span_view(text)
    spans: List[Tuple[int, int]] = []

    # 1. Scrub explicit secrets (literal, decoded-view, URL-encoded, and base64).
    literals: List[str] = []
    for raw_secret in extra_secrets:
        if not isinstance(raw_secret, str) or len(raw_secret) < 4:
            continue
        literals.append(raw_secret)
        quoted = quote(raw_secret, safe="", errors="ignore")
        if quoted and quoted != raw_secret:
            literals.append(quoted)
        if len(raw_secret) >= 8:
            b64 = base64.b64encode(raw_secret.encode("utf-8", errors="ignore")).decode("ascii")
            if b64:
                literals.append(b64)

    for secret_lit in literals:
        # Search in both raw text and decoded shadow view.
        pos = 0
        while True:
            idx = text.find(secret_lit, pos)
            if idx == -1:
                break
            spans.append((idx, idx + len(secret_lit)))
            pos = idx + len(secret_lit)
        pos = 0
        while True:
            idx = decoded.find(secret_lit, pos)
            if idx == -1:
                break
            spans.append((starts[idx], ends[idx + len(secret_lit) - 1]))
            pos = idx + len(secret_lit)

    # 2. Scrub canonical credential and signature patterns on decoded view.
    for pattern in _SECRET_PATTERNS:
        for match in pattern.finditer(decoded):
            if match.lastindex and match.lastindex >= 1:
                m_start = match.end(1)
                m_end = match.end(0)
            else:
                m_start = match.start(0)
                m_end = match.end(0)
            if m_start < m_end:
                spans.append((starts[m_start], ends[m_end - 1]))

    if not spans:
        return text

    merged = _merge_spans(spans)
    out: List[str] = []
    cursor = 0
    for start, end in merged:
        if start > cursor:
            out.append(text[cursor:start])
        out.append("[REDACTED]")
        cursor = end
    if cursor < len(text):
        out.append(text[cursor:])
    return "".join(out)


def _redact_summary_value(value: Any, extra_secrets: Sequence[str] = ()) -> Any:
    """Recursively scrub all string values in a summary structure before JSON
    serialization or Markdown escaping so secrets containing escaping characters
    ('[', ']', '\"', '\\\\', '`', '|') are always redacted in raw form first.
    """
    if isinstance(value, str):
        return redact_secrets(value, extra_secrets)
    if isinstance(value, Mapping):
        return {
            (redact_secrets(k, extra_secrets) if isinstance(k, str) else k): _redact_summary_value(
                v, extra_secrets
            )
            for k, v in value.items()
        }
    if isinstance(value, list):
        return [_redact_summary_value(item, extra_secrets) for item in value]
    if isinstance(value, tuple):
        return tuple(_redact_summary_value(item, extra_secrets) for item in value)
    return value


# ---------------------------------------------------------------------------
# Canonical HMAC-SHA256 API signing (plugins/sdk-conformance/contract.json)
# ---------------------------------------------------------------------------

def encode_path_segment(value: str) -> str:
    return quote(str(value), safe="-._~")


def build_query(filters: Mapping[str, Any]) -> str:
    """Build RFC 3986 canonical query string with sorted keys and values."""
    parts: List[str] = []
    for key in sorted(filters):
        raw = filters[key]
        if raw is None:
            continue
        if isinstance(raw, (list, tuple)):
            values = sorted(raw, key=str)
            if not values:
                raise ConfigurationError(f"Query filter cannot be empty: {key}")
        else:
            values = [raw]
        for item in values:
            if isinstance(item, bool) or not isinstance(item, (str, int)) or str(item) == "":
                raise ConfigurationError(f"Invalid query filter value for: {key}")
            parts.append(f"{quote(key, safe='-._~')}={quote(str(item), safe='-._~')}")
    return "?" + "&".join(parts) if parts else ""


def string_to_sign(
    timestamp: Any,
    method: str,
    path: str,
    query: str = "",
    body: Any = "",
) -> str:
    """Build canonical Paymos API signing string:
    {timestamp}\\n{UPPER_METHOD}\\n{path}\\n{query}\\n{body_sha256_or_empty}

    Empty body hashes to empty string "", never sha256("") = e3b0c442...
    """
    if body is None or body == "" or body == b"":
        body_hash = ""
    elif isinstance(body, (bytes, bytearray)):
        body_hash = hashlib.sha256(bytes(body)).hexdigest()
    elif isinstance(body, str):
        body_hash = hashlib.sha256(body.encode("utf-8")).hexdigest()
    else:
        raise TypeError("Request body must be str, bytes, or None.")
    return f"{timestamp}\n{method.upper()}\n{path}\n{query}\n{body_hash}"


def sign_request_string(api_secret: str, canonical: str) -> str:
    digest = hmac.new(
        api_secret.encode("utf-8"),
        canonical.encode("utf-8"),
        hashlib.sha256,
    ).digest()
    return base64.b64encode(digest).decode("ascii")


def authorization_header(
    api_key: str,
    api_secret: str,
    timestamp: Any,
    method: str,
    path: str,
    query: str = "",
    body: Any = "",
) -> str:
    sig = sign_request_string(api_secret, string_to_sign(timestamp, method, path, query, body))
    return f"HMAC-SHA256 {api_key}:{sig}"


# ---------------------------------------------------------------------------
# Hardened JSON parser (anti-RecursionError, no dup keys, no proto pollution,
# no lone surrogates, no NaN/Infinity)
# ---------------------------------------------------------------------------

def _check_json_depth_iterative(text: str, max_depth: int = MAX_JSON_DEPTH) -> None:
    """Iterative structural bracket/brace nesting check before json.loads
    so deeply nested adversarial payloads never trigger Python RecursionError.
    """
    depth = 0
    in_string = False
    escaped = False
    for ch in text:
        if in_string:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_string = False
            continue
        if ch == '"':
            in_string = True
        elif ch == "{" or ch == "[":
            depth += 1
            if depth > max_depth:
                raise PayloadValidationError(
                    f"JSON nesting depth exceeds maximum allowed limit ({max_depth}).",
                    code="json_depth_exceeded",
                )
        elif ch == "}" or ch == "]":
            depth -= 1


def _contains_surrogate(value: str) -> bool:
    for ch in value:
        code = ord(ch)
        if 0xD800 <= code <= 0xDFFF:
            return True
    return False


def _reject_non_finite_json_constant(token: str) -> Any:
    raise PayloadValidationError(
        f"Non-standard JSON numeric constant rejected: {token}.",
        code="invalid_json",
    )


def parse_safe_json(
    raw_bytes: bytes,
    *,
    max_depth: int = MAX_JSON_DEPTH,
    max_nodes: int = MAX_JSON_NODES,
) -> Any:
    """Decode strict UTF-8 JSON with defense against deep nesting, duplicate keys,
    prototype-pollution keys, lone UTF-16 surrogates, non-finite numbers, and node floods.
    """
    if not isinstance(raw_bytes, (bytes, bytearray)):
        raise PayloadValidationError("JSON payload must be bytes.", code="invalid_payload")
    try:
        text = bytes(raw_bytes).decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise PayloadValidationError("Payload contains invalid UTF-8 bytes.", code="invalid_utf8") from exc

    if text.startswith("\ufeff"):
        raise PayloadValidationError("Payload must not start with a UTF-8 BOM.", code="invalid_json")

    _check_json_depth_iterative(text, max_depth=max_depth)

    node_counter = [0]

    def _safe_object_pairs(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
        obj: Dict[str, Any] = {}
        for key, val in pairs:
            node_counter[0] += 1
            if node_counter[0] > max_nodes:
                raise PayloadValidationError(
                    f"JSON structure exceeds maximum allowed nodes ({max_nodes}).",
                    code="json_too_complex",
                )
            if _contains_surrogate(key):
                raise PayloadValidationError(
                    "JSON key contains an unpaired UTF-16 surrogate.",
                    code="invalid_utf8",
                )
            if key in PROTOTYPE_POLLUTION_KEYS:
                raise PayloadValidationError(
                    f"Forbidden JSON key rejected: {key!r}.",
                    code="prototype_pollution_key",
                )
            if key in obj:
                raise PayloadValidationError(
                    f"Duplicate JSON object key rejected: {key!r}.",
                    code="duplicate_json_key",
                )
            obj[key] = val
        return obj

    try:
        parsed = json.loads(
            text,
            object_pairs_hook=_safe_object_pairs,
            parse_constant=_reject_non_finite_json_constant,
        )
    except PayloadValidationError:
        raise
    except (ValueError, RecursionError) as exc:
        raise PayloadValidationError("Payload is not valid JSON.", code="invalid_json") from exc

    # Iterative traversal for lone surrogates in string values & total node count.
    stack: List[Any] = [parsed]
    visited = 0
    while stack:
        current = stack.pop()
        visited += 1
        if visited > max_nodes:
            raise PayloadValidationError(
                f"JSON structure exceeds maximum allowed nodes ({max_nodes}).",
                code="json_too_complex",
            )
        if isinstance(current, str):
            if _contains_surrogate(current):
                raise PayloadValidationError(
                    "JSON string value contains an unpaired UTF-16 surrogate.",
                    code="invalid_utf8",
                )
        elif isinstance(current, dict):
            stack.extend(current.values())
        elif isinstance(current, list):
            stack.extend(current)

    return parsed


# ---------------------------------------------------------------------------
# Hardened offline webhook verification
# ---------------------------------------------------------------------------

def validate_webhook_secret(secret: str) -> str:
    if not isinstance(secret, str) or not secret:
        raise ConfigurationError("Webhook signing secret must not be empty.")
    if secret.strip() != secret:
        raise ConfigurationError(
            "Webhook signing secret must not contain leading or trailing whitespace."
        )
    for ch in secret:
        code = ord(ch)
        if code <= 0x1F or code == 0x7F or (0x80 <= code <= 0x9F) or (0xD800 <= code <= 0xDFFF):
            raise ConfigurationError("Webhook signing secret contains disallowed control characters.")
    lower = secret.lower()
    if lower in ("whsec_", "whsec_live_", "whsec_test_"):
        raise ConfigurationError("Webhook signing secret must include secret material after prefix.")
    for api_prefix in ("pk_live_", "pk_test_", "rk_live_", "rk_test_", "sk_live_", "sk_test_"):
        if lower.startswith(api_prefix):
            raise ConfigurationError(
                "Webhook signing secret must not be a Paymos API key or API secret."
            )
    return secret


def collect_webhook_secrets(
    primary_raw: str,
    previous_raw: Optional[str] = None,
) -> Tuple[str, ...]:
    """Parse comma-separated rotating webhook secrets from env vars fail-closed."""
    candidates: List[str] = []
    if not isinstance(primary_raw, str) or not primary_raw:
        raise ConfigurationError("Primary webhook signing secret environment variable is empty.")
    for item in primary_raw.split(","):
        candidates.append(validate_webhook_secret(item))
    if previous_raw is not None:
        if not isinstance(previous_raw, str) or not previous_raw:
            raise ConfigurationError("Previous webhook signing secret environment variable is empty.")
        for item in previous_raw.split(","):
            candidates.append(validate_webhook_secret(item))

    if len(candidates) > MAX_WEBHOOK_SECRETS:
        raise ConfigurationError(
            f"Too many webhook signing secrets configured (maximum {MAX_WEBHOOK_SECRETS})."
        )

    deduped: List[str] = []
    seen: Set[str] = set()
    for secret in candidates:
        if secret not in seen:
            seen.add(secret)
            deduped.append(secret)
    if not deduped:
        raise ConfigurationError("At least one webhook signing secret is required.")
    return tuple(deduped)


def parse_webhook_signature_header(header: str) -> ParsedWebhookHeader:
    """Strictly parse Paymos X-Webhook-Signature (`t=<unix>,v1=<64-lowercase-hex>`)."""
    if not isinstance(header, str) or not header or len(header) > MAX_SIGNATURE_HEADER_BYTES:
        raise WebhookVerificationError(
            "X-Webhook-Signature header is missing, empty, or exceeds length limit.",
            code="malformed_header",
        )
    for ch in header:
        code = ord(ch)
        if code < 0x20 or code >= 0x7F:
            raise WebhookVerificationError(
                "X-Webhook-Signature header contains disallowed control or non-ASCII characters.",
                code="malformed_header",
            )

    parts = header.split(",")
    if len(parts) > MAX_SIGNATURE_SEGMENTS:
        raise WebhookVerificationError(
            "X-Webhook-Signature header has too many segments.",
            code="malformed_header",
        )

    timestamp: Optional[int] = None
    timestamp_str = ""
    signatures: List[str] = []

    for raw_part in parts:
        part = raw_part.strip(" ")
        if not part:
            raise WebhookVerificationError(
                "X-Webhook-Signature header contains an empty segment.",
                code="malformed_header",
            )
        key, sep, val = part.partition("=")
        if not sep or not key or not val or " " in key or " " in val:
            raise WebhookVerificationError(
                "X-Webhook-Signature segment is malformed.",
                code="malformed_header",
            )

        if key == "t":
            if timestamp is not None:
                raise WebhookVerificationError(
                    "X-Webhook-Signature header contains duplicate timestamp (t=) entries.",
                    code="malformed_header",
                )
            if not _UNIX_TS_RE.match(val):
                raise WebhookVerificationError(
                    "X-Webhook-Signature timestamp (t=) must be a positive canonical Unix integer.",
                    code="malformed_header",
                )
            timestamp = int(val)
            timestamp_str = val
        elif key == "v1":
            if len(signatures) >= MAX_V1_SIGNATURES:
                raise WebhookVerificationError(
                    f"X-Webhook-Signature header exceeds {MAX_V1_SIGNATURES} v1 signatures.",
                    code="malformed_header",
                )
            if not _LOWER_HEX_64_RE.match(val):
                raise WebhookVerificationError(
                    "X-Webhook-Signature v1 digest must be exactly 64 lowercase hexadecimal characters.",
                    code="malformed_header",
                )
            signatures.append(val)
        else:
            # Forward-compatible future versions strictly formatted as v<2+>=<lowercase-even-hex>.
            if not (_FUTURE_VERSION_KEY_RE.match(key) and _LOWER_EVEN_HEX_RE.match(val)):
                raise WebhookVerificationError(
                    "X-Webhook-Signature header contains an unrecognized or malformed component.",
                    code="malformed_header",
                )

    if timestamp is None or not signatures:
        raise WebhookVerificationError(
            "X-Webhook-Signature header requires both t= and at least one v1= digest.",
            code="malformed_header",
        )

    return ParsedWebhookHeader(
        timestamp=timestamp,
        timestamp_str=timestamp_str,
        signatures=tuple(signatures),
    )


def sign_webhook_payload(secret: str, timestamp: int, raw_body: bytes) -> str:
    """Compute canonical Paymos webhook v1 hex digest over `{timestamp}.{raw_body}`."""
    validate_webhook_secret(secret)
    if isinstance(timestamp, bool) or not isinstance(timestamp, int) or timestamp <= 0:
        raise ValueError("Webhook timestamp must be a positive integer.")
    if not isinstance(raw_body, (bytes, bytearray)):
        raise TypeError("Webhook raw_body must be bytes.")
    prefix = f"{timestamp}.".encode("ascii")
    return hmac.new(secret.encode("utf-8"), prefix + bytes(raw_body), hashlib.sha256).hexdigest()


def read_bounded_regular_file(path: str, max_bytes: int) -> bytes:
    """Read raw payload bytes from a regular file using non-blocking, symlink-refusing
    fd-based opening + fstat() to eliminate stat-to-open TOCTOU and FIFO hangs.
    """
    if not isinstance(path, str) or not path.strip() or "\x00" in path:
        raise ConfigurationError("payload-file must be a non-empty file path without NUL bytes.")
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or not (MIN_BODY_BYTES <= max_bytes <= MAX_BODY_BYTES):
        raise ConfigurationError(
            f"max-body-bytes must be an integer between {MIN_BODY_BYTES} and {MAX_BODY_BYTES}."
        )

    o_nofollow = getattr(os, "O_NOFOLLOW", 0)
    if o_nofollow == 0:
        try:
            lst = os.lstat(path)
        except OSError as exc:
            raise WebhookVerificationError(
                f"Unable to access webhook payload file: {path}",
                code="payload_unreadable",
            ) from exc
        if stat.S_ISLNK(lst.st_mode):
            raise WebhookVerificationError(
                "payload-file must not be a symbolic link.",
                code="invalid_payload_file",
            )

    open_flags = (
        os.O_RDONLY
        | getattr(os, "O_NONBLOCK", 0)
        | o_nofollow
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_BINARY", 0)
    )
    try:
        fd = os.open(path, open_flags)
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.EISDIR, errno.EACCES):
            if exc.errno == errno.ELOOP:
                raise WebhookVerificationError(
                    "payload-file must not be a symbolic link.",
                    code="invalid_payload_file",
                ) from exc
            if exc.errno == errno.EISDIR or (os.path.isdir(path)):
                raise WebhookVerificationError(
                    "payload-file must reference a regular file (directories, symlinks, FIFOs, and devices are refused).",
                    code="invalid_payload_file",
                ) from exc
        raise WebhookVerificationError(
            f"Unable to access webhook payload file: {path}",
            code="payload_unreadable",
        ) from exc

    fd_owned = True
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise WebhookVerificationError(
                "payload-file must reference a regular file (directories, symlinks, FIFOs, and devices are refused).",
                code="invalid_payload_file",
            )
        if st.st_size > max_bytes:
            raise WebhookVerificationError(
                f"Webhook payload file ({st.st_size} bytes) exceeds max-body-bytes ({max_bytes}).",
                code="payload_too_large",
            )
        fd_owned = False
        with os.fdopen(fd, "rb") as handle:
            data = handle.read(max_bytes + 1)
    except WebhookVerificationError:
        raise
    except OSError as exc:
        raise WebhookVerificationError(
            f"Failed to read webhook payload file: {path}",
            code="payload_unreadable",
        ) from exc
    finally:
        if fd_owned:
            try:
                os.close(fd)
            except OSError:
                pass

    if len(data) > max_bytes:
        raise WebhookVerificationError(
            f"Webhook payload exceeds max-body-bytes ({max_bytes}).",
            code="payload_too_large",
        )
    if not data:
        raise WebhookVerificationError(
            "Webhook payload file is empty.",
            code="empty_payload",
        )
    return data


def verify_webhook_bytes(
    *,
    raw_body: bytes,
    signature_header: str,
    secrets_list: Sequence[str],
    tolerance_seconds: int = DEFAULT_TOLERANCE_SECONDS,
    ignore_timestamp: bool = False,
    max_body_bytes: int = DEFAULT_MAX_BODY_BYTES,
    expected_event_type: Optional[str] = None,
    require_canonical_event_type: bool = True,
    now_seconds: Optional[int] = None,
) -> WebhookVerificationResult:
    """Fail-closed offline Paymos webhook verifier."""
    if not isinstance(raw_body, (bytes, bytearray)):
        raise WebhookVerificationError("Webhook body must be bytes.", code="invalid_payload")
    raw_bytes = bytes(raw_body)
    if len(raw_bytes) == 0:
        raise WebhookVerificationError("Webhook body is empty.", code="empty_payload")
    if len(raw_bytes) > max_body_bytes:
        raise WebhookVerificationError(
            f"Webhook body ({len(raw_bytes)} bytes) exceeds max-body-bytes ({max_body_bytes}).",
            code="payload_too_large",
        )

    if not secrets_list:
        raise ConfigurationError("At least one webhook signing secret is required.")
    validated_secrets = [validate_webhook_secret(s) for s in secrets_list]
    if len(validated_secrets) > MAX_WEBHOOK_SECRETS:
        raise ConfigurationError(f"At most {MAX_WEBHOOK_SECRETS} webhook secrets are allowed.")

    if isinstance(tolerance_seconds, bool) or not isinstance(tolerance_seconds, int) or not (
        MIN_TOLERANCE_SECONDS <= tolerance_seconds <= MAX_TOLERANCE_SECONDS
    ):
        raise ConfigurationError(
            f"tolerance-seconds must be an integer between {MIN_TOLERANCE_SECONDS} and {MAX_TOLERANCE_SECONDS}."
        )

    parsed_header = parse_webhook_signature_header(signature_header)

    current = int(time.time()) if now_seconds is None else int(now_seconds)
    skew_seconds = abs(current - parsed_header.timestamp)
    if not ignore_timestamp and skew_seconds > tolerance_seconds:
        raise WebhookVerificationError(
            f"Webhook timestamp skew ({skew_seconds}s) exceeds tolerance ({tolerance_seconds}s).",
            code="timestamp_skew",
        )

    signed_payload = f"{parsed_header.timestamp_str}.".encode("ascii") + raw_bytes
    candidate_digests = [bytes.fromhex(sig_hex) for sig_hex in parsed_header.signatures]

    # Evaluate every (secret, v1_digest) pair in constant time without short-circuiting.
    matched_secret_index = -1
    matched_sig_index = -1
    for secret_idx, secret in enumerate(validated_secrets):
        expected_digest = hmac.new(secret.encode("utf-8"), signed_payload, hashlib.sha256).digest()
        for sig_idx, candidate_digest in enumerate(candidate_digests):
            if hmac.compare_digest(expected_digest, candidate_digest):
                if matched_sig_index == -1:
                    matched_secret_index = secret_idx
                    matched_sig_index = sig_idx

    if matched_sig_index == -1:
        raise WebhookVerificationError(
            "Webhook HMAC-SHA256 signature did not match payload bytes.",
            code="signature_mismatch",
        )

    # Signature verified — now strictly parse and validate the JSON envelope.
    payload = parse_safe_json(raw_bytes)
    if not isinstance(payload, dict):
        raise PayloadValidationError(
            "Webhook JSON root must be an object.",
            code="invalid_envelope",
        )

    event_id = payload.get("event_id")
    if not isinstance(event_id, str) or not _SAFE_ID_RE.match(event_id):
        raise PayloadValidationError(
            "Webhook envelope field 'event_id' must be a safe non-empty ASCII identifier.",
            code="invalid_envelope",
        )

    event_type = payload.get("event_type")
    if not isinstance(event_type, str) or not _SAFE_ID_RE.match(event_type):
        raise PayloadValidationError(
            "Webhook envelope field 'event_type' must be a safe non-empty ASCII identifier.",
            code="invalid_envelope",
        )

    if require_canonical_event_type and event_type not in CANONICAL_WEBHOOK_EVENTS:
        raise PayloadValidationError(
            f"Unrecognized Paymos webhook event_type: {event_type!r}.",
            code="unknown_event_type",
        )

    if expected_event_type is not None and event_type != expected_event_type:
        raise PayloadValidationError(
            f"Webhook event_type {event_type!r} did not match expected-event-type {expected_event_type!r}.",
            code="event_type_mismatch",
        )

    version = payload.get("version")
    if isinstance(version, bool) or not isinstance(version, int) or version < 1:
        raise PayloadValidationError(
            "Webhook envelope field 'version' must be a positive integer.",
            code="invalid_envelope",
        )

    occurred_at = payload.get("occurred_at")
    if isinstance(occurred_at, bool) or not isinstance(occurred_at, int) or occurred_at < 0:
        raise PayloadValidationError(
            "Webhook envelope field 'occurred_at' must be a non-negative Unix timestamp.",
            code="invalid_envelope",
        )

    data = payload.get("data")
    if not isinstance(data, dict):
        raise PayloadValidationError(
            "Webhook envelope field 'data' must be a JSON object.",
            code="invalid_envelope",
        )

    # Validate domain object identifier inside `data` for canonical event families.
    if event_type in INVOICE_WEBHOOK_EVENTS:
        inv_id = data.get("invoice_id")
        if not isinstance(inv_id, str) or not inv_id.strip():
            raise PayloadValidationError(
                "Invoice webhook data must contain a non-empty 'invoice_id'.",
                code="invalid_envelope",
            )
    elif event_type in WITHDRAWAL_WEBHOOK_EVENTS:
        wdr_id = data.get("withdrawal_id")
        if not isinstance(wdr_id, str) or not wdr_id.strip():
            raise PayloadValidationError(
                "Withdrawal webhook data must contain a non-empty 'withdrawal_id'.",
                code="invalid_envelope",
            )
    elif event_type in PAYMENT_CHANNEL_WEBHOOK_EVENTS:
        dep_id = data.get("id")
        if not isinstance(dep_id, str) or not dep_id.strip():
            raise PayloadValidationError(
                "Payment channel deposit webhook data must contain a non-empty 'id'.",
                code="invalid_envelope",
            )

    return WebhookVerificationResult(
        event_id=event_id,
        event_type=event_type,
        version=version,
        occurred_at=occurred_at,
        timestamp=parsed_header.timestamp,
        skew_seconds=skew_seconds,
        signature_count=len(parsed_header.signatures),
        matched_signature_index=matched_sig_index,
        matched_secret_index=matched_secret_index,
        body_bytes=len(raw_bytes),
        timestamp_checked=not ignore_timestamp,
    )


# ---------------------------------------------------------------------------
# Hardened HTTPS/HTTP transport (Anti-SSRF, TLS 1.2+, NoRedirect, Slowloris cap)
# ---------------------------------------------------------------------------

def validate_resolved_ip(raw_ip: str, *, allow_loopback: bool = False) -> None:
    """Reject private, link-local, metadata, CGNAT, NAT64, multicast, reserved,
    unspecified, and non-global IP addresses (and loopback unless explicitly enabled).
    """
    if "%" in raw_ip:
        raise SSRFBlockedError("Scoped/zone-ID IP addresses are blocked.")
    try:
        ip_obj: Any = ipaddress.ip_address(raw_ip)
    except ValueError as exc:
        raise SSRFBlockedError("Target resolved to an invalid IP address.") from exc

    if isinstance(ip_obj, ipaddress.IPv6Address):
        if ip_obj.sixtofour is not None or ip_obj.teredo is not None:
            raise SSRFBlockedError("Tunneled IPv6 addresses (6to4/Teredo) are blocked.")
        if ip_obj in _NAT64_NET or ip_obj in _NAT64_LOCAL_NET:
            raise SSRFBlockedError("NAT64 IPv6 addresses are blocked.")
        if ip_obj.ipv4_mapped is not None:
            ip_obj = ip_obj.ipv4_mapped

    if ip_obj.is_loopback:
        if allow_loopback:
            return
        raise SSRFBlockedError("Loopback addresses are blocked unless allow-insecure-localhost is enabled.")

    if (
        ip_obj.is_private
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
        or (isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.is_site_local)
        or (isinstance(ip_obj, ipaddress.IPv4Address) and ip_obj in _CGNAT_NET)
        or not ip_obj.is_global
    ):
        raise SSRFBlockedError("Target resolves to a private, link-local, or non-global IP address.")


def validate_base_url(
    raw_url: str,
    *,
    allow_insecure_localhost: bool = False,
    api_key: Optional[str] = None,
) -> str:
    """Validate Paymos API base URL strictly against scheme downgrade & SSRF."""
    if not isinstance(raw_url, str) or not raw_url or len(raw_url) > 2048:
        raise ConfigurationError("api-base-url must be a non-empty URL string.")
    if raw_url.strip() != raw_url or _CTRL_SINGLELINE_RE.search(raw_url) or any(ord(c) > 0x7E for c in raw_url):
        raise ConfigurationError("api-base-url contains whitespace, control, or non-ASCII characters.")

    if (
        api_key is not None
        and api_key.strip().lower().startswith(("pk_live_", "rk_live_", "sk_live_"))
        and allow_insecure_localhost
    ):
        raise SecurityError("allow-insecure-localhost is strictly forbidden with live API keys.")

    try:
        parsed = urlsplit(raw_url)
    except ValueError as exc:
        raise ConfigurationError("api-base-url is not a valid URL.") from exc
    scheme = parsed.scheme.lower()
    if scheme not in ("https", "http"):
        raise ConfigurationError("api-base-url must use https:// (or http:// loopback with allow-insecure-localhost).")
    if parsed.username is not None or parsed.password is not None:
        raise ConfigurationError("api-base-url must not embed userinfo credentials.")
    if parsed.query or parsed.fragment:
        raise ConfigurationError("api-base-url must be an origin without query string or fragment.")
    if parsed.path not in ("", "/"):
        raise ConfigurationError("api-base-url must be an origin without a path prefix (for example https://api.paymos.io).")

    try:
        port = parsed.port
    except ValueError as exc:
        raise ConfigurationError("api-base-url contains an invalid port.") from exc
    if port is not None and not (1 <= port <= 65535):
        raise ConfigurationError("api-base-url port must be between 1 and 65535.")

    host = (parsed.hostname or "").lower().rstrip(".")
    if not host:
        raise ConfigurationError("api-base-url must include a valid host.")

    is_loopback_host = host in _LOOPBACK_HOSTS
    if host.endswith(".localhost") or host.endswith(".local") or host.endswith(".internal"):
        raise SSRFBlockedError("Local/internal hostnames are blocked.")

    if scheme == "http":
        if not (allow_insecure_localhost and is_loopback_host):
            raise SSRFBlockedError(
                "Plain http:// api-base-url is blocked. Use https://api.paymos.io "
                "(or set allow-insecure-localhost: true strictly for local loopback mock servers)."
            )
    else:
        # HTTPS target validation: loopback is blocked unless explicitly enabled.
        if is_loopback_host and not allow_insecure_localhost:
            raise SSRFBlockedError("Loopback hostnames are blocked.")

    # Literal IP validation immediately before any network call.
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        validate_resolved_ip(host, allow_loopback=allow_insecure_localhost and is_loopback_host)

    return raw_url.rstrip("/")


class _NoRedirectHandler(HTTPRedirectHandler):
    """Refuse all 3xx redirects so signed Authorization headers never leave the validated origin."""

    def redirect_request(
        self,
        req: Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> Optional[Request]:
        raise RedirectBlockedError(
            f"HTTP {code} redirect refused to prevent credential forwarding or SSRF."
        )


def _connect_validated_socket(
    host: str,
    port: int,
    timeout: Optional[float],
    source_address: Optional[Tuple[str, int]],
    allow_loopback: bool,
) -> socket.socket:
    """Resolve DNS once, validate every returned IP, and connect directly to the validated sockaddr."""
    infos = socket.getaddrinfo(host, port, 0, socket.SOCK_STREAM)
    if not infos:
        raise SSRFBlockedError("Target host could not be resolved.")

    validated: List[Tuple[int, int, int, Tuple[Any, ...]]] = []
    for family, socktype, proto, _canon, sockaddr in infos:
        validate_resolved_ip(str(sockaddr[0]), allow_loopback=allow_loopback)
        validated.append((family, socktype, proto, sockaddr))

    last_err: Optional[OSError] = None
    for family, socktype, proto, sockaddr in validated:
        sock: Optional[socket.socket] = None
        try:
            sock = socket.socket(family, socktype, proto)
            if timeout is not None:
                sock.settimeout(timeout)
            if source_address is not None:
                sock.bind(source_address)
            sock.connect(sockaddr)
            return sock
        except OSError as exc:
            last_err = exc
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass
    if last_err is not None:
        raise last_err
    raise SSRFBlockedError("Failed to establish a validated connection.")


class _ValidatedHTTPConnection(http.client.HTTPConnection):
    def __init__(self, *args: Any, allow_loopback: bool = False, **kwargs: Any):
        super().__init__(*args, **kwargs)
        self._allow_loopback = allow_loopback

    def connect(self) -> None:
        self.sock = _connect_validated_socket(
            self.host,
            self.port,
            self.timeout,
            self.source_address,
            self._allow_loopback,
        )


class _ValidatedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, *args: Any, allow_loopback: bool = False, **kwargs: Any):
        super().__init__(*args, **kwargs)
        self._allow_loopback = allow_loopback

    def connect(self) -> None:
        raw_sock = _connect_validated_socket(
            self.host,
            self.port,
            self.timeout,
            self.source_address,
            self._allow_loopback,
        )
        try:
            self.sock = self._context.wrap_socket(raw_sock, server_hostname=self.host)
        except Exception:
            try:
                raw_sock.close()
            except OSError:
                pass
            raise


class _ValidatedHTTPHandler(HTTPHandler):
    def __init__(self, *, allow_loopback: bool = False):
        super().__init__()
        self._allow_loopback = allow_loopback

    def http_open(self, req: Request) -> Any:
        allow_loopback = self._allow_loopback

        def _factory(host: str, **kwargs: Any) -> _ValidatedHTTPConnection:
            return _ValidatedHTTPConnection(host, allow_loopback=allow_loopback, **kwargs)

        return self.do_open(_factory, req)


class _ValidatedHTTPSHandler(HTTPSHandler):
    def __init__(self, *, context: ssl.SSLContext, allow_loopback: bool = False):
        super().__init__(context=context)
        self._allow_loopback = allow_loopback

    def https_open(self, req: Request) -> Any:
        allow_loopback = self._allow_loopback

        def _factory(host: str, **kwargs: Any) -> _ValidatedHTTPSConnection:
            return _ValidatedHTTPSConnection(
                host,
                context=self._context,
                allow_loopback=allow_loopback,
                **kwargs,
            )

        return self.do_open(_factory, req)


def _create_tls_context() -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    return ctx


def _extract_stream_socket(stream: Any) -> Any:
    """Unwrap up to two `.fp` levels (covering both HTTPResponse and urllib HTTPError)
    to locate the underlying socket when accessible.
    """
    candidates = [stream]
    fp1 = getattr(stream, "fp", None)
    if fp1 is not None:
        candidates.append(fp1)
        fp2 = getattr(fp1, "fp", None)
        if fp2 is not None:
            candidates.append(fp2)
    for obj in candidates:
        sock = getattr(getattr(obj, "raw", None), "_sock", None)
        if sock is not None:
            return sock
    return None


def read_bounded_stream(
    stream: Any,
    *,
    max_bytes: int = MAX_HTTP_RESPONSE_BYTES,
    total_timeout: float = DEFAULT_TIMEOUT_SECONDS,
    content_length_header: Optional[str] = None,
) -> bytes:
    """Read HTTP response incrementally via read1() with hard byte and wall-clock caps."""
    if content_length_header is not None:
        cl_trimmed = content_length_header.strip()
        if cl_trimmed.isdigit() and int(cl_trimmed) > max_bytes:
            raise ApiRequestError(
                f"API response Content-Length exceeds maximum allowed limit ({max_bytes} bytes).",
                code="response_too_large",
            )

    deadline = time.monotonic() + max(1.0, float(total_timeout))
    fp1 = getattr(stream, "fp", None)
    fp2 = getattr(fp1, "fp", None) if fp1 is not None else None
    read_fn = (
        getattr(stream, "read1", None)
        or getattr(fp1, "read1", None)
        or getattr(fp2, "read1", None)
        or stream.read
    )
    raw_sock = _extract_stream_socket(stream)
    base_sock_timeout: Optional[float] = None
    if raw_sock is not None and hasattr(raw_sock, "gettimeout"):
        try:
            raw_t = raw_sock.gettimeout()
            if isinstance(raw_t, (int, float)) and raw_t > 0:
                base_sock_timeout = float(raw_t)
        except OSError:
            base_sock_timeout = None
    chunks: List[bytes] = []
    total = 0

    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise ApiRequestError(
                "API response exceeded total read timeout (slow response protection).",
                code="response_timeout",
            )
        if raw_sock is not None and hasattr(raw_sock, "settimeout"):
            target_timeout = (
                min(base_sock_timeout, remaining) if base_sock_timeout is not None else remaining
            )
            try:
                raw_sock.settimeout(max(0.05, target_timeout))
            except OSError:
                pass
        chunk = read_fn(16384)
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            raise ApiRequestError(
                f"API response exceeded maximum allowed size ({max_bytes} bytes).",
                code="response_too_large",
            )
        chunks.append(chunk)

    return b"".join(chunks)


def default_http_transport(
    method: str,
    url: str,
    headers: Mapping[str, str],
    body: Optional[bytes],
    timeout: float,
    allow_insecure_localhost: bool,
) -> HttpResponse:
    parsed_host = (urlsplit(url).hostname or "").lower().rstrip(".")
    allow_loopback_for_host = bool(allow_insecure_localhost and parsed_host in _LOOPBACK_HOSTS)
    tls_context = _create_tls_context()
    opener = build_opener(
        ProxyHandler({}),
        _NoRedirectHandler(),
        _ValidatedHTTPHandler(allow_loopback=allow_loopback_for_host),
        _ValidatedHTTPSHandler(context=tls_context, allow_loopback=allow_loopback_for_host),
    )
    req = Request(url, data=body, headers=dict(headers), method=method)
    total_timeout = max(float(timeout), float(timeout) * 1.5)
    try:
        with opener.open(req, timeout=timeout) as resp:
            resp_headers = {k: v for k, v in resp.headers.items()}
            data = read_bounded_stream(
                resp,
                max_bytes=MAX_HTTP_RESPONSE_BYTES,
                total_timeout=total_timeout,
                content_length_header=resp.headers.get("Content-Length"),
            )
            return HttpResponse(status=resp.status, body=data, headers=resp_headers)
    except HTTPError as err:
        try:
            err_headers = {k: v for k, v in err.headers.items()} if err.headers else {}
            if 300 <= err.code < 400:
                raise RedirectBlockedError(
                    f"HTTP {err.code} redirect refused to prevent credential forwarding or SSRF."
                ) from err
            data = read_bounded_stream(
                err,
                max_bytes=MAX_HTTP_RESPONSE_BYTES,
                total_timeout=total_timeout,
                content_length_header=err.headers.get("Content-Length") if err.headers else None,
            )
            return HttpResponse(status=err.code, body=data, headers=err_headers)
        finally:
            try:
                err.close()
            except Exception:
                pass
    except URLError as err:
        if isinstance(err.reason, SecurityError):
            raise err.reason
        raise


class PaymosHttpClient:
    """Minimal, hardened Paymos REST client matching sdk-conformance/contract.json."""

    def __init__(
        self,
        *,
        base_url: str = DEFAULT_API_BASE_URL,
        api_key: Optional[str] = None,
        api_secret: Optional[str] = None,
        allow_insecure_localhost: bool = False,
        timeout: float = DEFAULT_TIMEOUT_SECONDS,
        max_retries: int = MAX_HTTP_RETRIES,
        base_delay: float = DEFAULT_RETRY_BASE_DELAY_SECONDS,
        transport: TransportFn = default_http_transport,
        clock: Callable[[], float] = time.time,
        sleep: Callable[[float], None] = time.sleep,
    ):
        self.base_url = validate_base_url(
            base_url,
            allow_insecure_localhost=allow_insecure_localhost,
            api_key=api_key,
        )
        self.api_key = api_key
        self.api_secret = api_secret
        self.allow_insecure_localhost = allow_insecure_localhost
        self.timeout = float(timeout)
        self.max_retries = max_retries
        self.base_delay = base_delay
        self.transport = transport
        self.clock = clock
        self.sleep = sleep
        self._secrets: Tuple[str, ...] = tuple(
            s for s in (api_key, api_secret) if isinstance(s, str) and s
        )

    def request_json(
        self,
        method: str,
        path: str,
        *,
        payload: Optional[Mapping[str, Any]] = None,
        query: str = "",
        authenticated: bool = True,
    ) -> Any:
        upper_method = method.upper()
        if payload is None:
            body_text = ""
            body_bytes: Optional[bytes] = None
        else:
            body_text = json.dumps(payload, separators=(",", ":"), ensure_ascii=False)
            body_bytes = body_text.encode("utf-8")

        url = self.base_url + path + query

        for attempt in range(self.max_retries + 1):
            headers: Dict[str, str] = {
                "Accept": "application/json",
                "User-Agent": USER_AGENT,
            }
            if body_bytes is not None:
                headers["Content-Type"] = "application/json"

            if authenticated:
                if not self.api_key or not self.api_secret:
                    raise ConfigurationError("Authenticated Paymos API request requires api_key and api_secret.")
                timestamp = str(int(self.clock()))
                headers["Authorization"] = authorization_header(
                    self.api_key,
                    self.api_secret,
                    timestamp,
                    upper_method,
                    path,
                    query,
                    body_text,
                )
                headers["X-Request-Timestamp"] = timestamp

            try:
                response = self.transport(
                    upper_method,
                    url,
                    headers,
                    body_bytes,
                    self.timeout,
                    self.allow_insecure_localhost,
                )
            except SecurityError:
                raise
            except (OSError, URLError, http.client.HTTPException) as exc:
                if attempt < self.max_retries and upper_method in ("GET", "HEAD", "OPTIONS"):
                    self._wait(attempt, None)
                    continue
                detail = redact_secrets(f"Paymos API transport error: {type(exc).__name__}", self._secrets)
                raise ApiRequestError(detail, code="transport_error") from exc

            if 300 <= response.status < 400:
                raise RedirectBlockedError(
                    f"HTTP {response.status} redirect refused to prevent credential forwarding or SSRF."
                )

            if attempt < self.max_retries and (
                response.status == 429
                or (response.status >= 500 and upper_method in ("GET", "HEAD", "OPTIONS"))
            ):
                retry_after = self._header_ci(response.headers, "Retry-After")
                self._wait(attempt, retry_after)
                continue

            if not (200 <= response.status < 300):
                raise self._build_api_error(response)

            if not response.body:
                return {}
            try:
                return parse_safe_json(response.body)
            except PayloadValidationError as exc:
                raise ApiRequestError(
                    "Paymos API returned malformed or unsafe JSON.",
                    status_code=response.status,
                    code="invalid_api_json",
                ) from exc

        raise ApiRequestError("Paymos API request exhausted retries.", code="retry_exhausted")

    def _wait(self, attempt: int, retry_after: Optional[str]) -> None:
        delay = self.base_delay * (2**attempt) + random.uniform(0, self.base_delay)
        if retry_after and retry_after.strip().isdigit():
            delay = max(delay, min(float(retry_after.strip()), MAX_RETRY_AFTER_SECONDS))
        self.sleep(min(delay, MAX_RETRY_AFTER_SECONDS))

    @staticmethod
    def _header_ci(headers: Mapping[str, str], target: str) -> Optional[str]:
        target_lower = target.lower()
        for k, v in headers.items():
            if k.lower() == target_lower:
                return v
        return None

    def _build_api_error(self, response: HttpResponse) -> ApiRequestError:
        problem_code = f"http_{response.status}"
        summary = f"Paymos API returned HTTP {response.status}."
        if response.body:
            try:
                parsed = parse_safe_json(response.body)
                if isinstance(parsed, dict):
                    raw_code = parsed.get("code")
                    raw_detail = parsed.get("detail") or parsed.get("title")
                    if isinstance(raw_code, str) and raw_code.strip():
                        problem_code = redact_secrets(raw_code.strip(), self._secrets)[:64]
                    if isinstance(raw_detail, str) and raw_detail.strip():
                        safe_detail = redact_secrets(raw_detail.strip(), self._secrets)[:240]
                        summary = f"Paymos API returned HTTP {response.status} ({problem_code}): {safe_detail}"
            except PayloadValidationError:
                pass
        return ApiRequestError(summary, status_code=response.status, code=problem_code)


# ---------------------------------------------------------------------------
# Strict Sandbox-only credential guard
# ---------------------------------------------------------------------------

def validate_sandbox_credentials(api_key: str, api_secret: str) -> Tuple[str, str]:
    """Enforce strict Sandbox Payment credentials (pk_test_* + sk_test_*).
    Production keys (pk_live_*, sk_live_*) and Payout keys (rk_*) are strictly refused.
    """
    if not isinstance(api_key, str) or not api_key or api_key.strip() != api_key:
        raise ConfigurationError("Paymos Sandbox API key is missing or contains surrounding whitespace.")
    if not isinstance(api_secret, str) or not api_secret or api_secret.strip() != api_secret:
        raise ConfigurationError("Paymos Sandbox API secret is missing or contains surrounding whitespace.")
    if any(ord(ch) <= 0x20 or ord(ch) >= 0x7F for ch in api_key) or ":" in api_key:
        raise ConfigurationError(
            "Paymos Sandbox API key must contain only visible ASCII characters without spaces or ':'."
        )
    if any(ord(ch) <= 0x20 or ord(ch) >= 0x7F for ch in api_secret):
        raise ConfigurationError(
            "Paymos Sandbox API secret must contain only visible ASCII characters without spaces."
        )

    key_lower = api_key.lower()
    secret_lower = api_secret.lower()

    if key_lower.startswith("pk_live_"):
        raise SecurityError(
            "Production live API keys (pk_live_*) are strictly refused by sandbox-smoke. "
            "Provide a Sandbox Payment key (pk_test_*).",
            code="live_key_refused",
        )
    if key_lower.startswith(("rk_live_", "rk_test_")):
        raise SecurityError(
            "Payout keys (rk_*) are refused by sandbox-smoke. "
            "Provide a Sandbox Payment key (pk_test_*).",
            code="payout_key_refused",
        )
    if not api_key.startswith("pk_test_") or len(api_key) <= len("pk_test_"):
        raise SecurityError(
            "sandbox-smoke requires a valid Sandbox Payment key starting with 'pk_test_'.",
            code="invalid_sandbox_key",
        )

    if secret_lower.startswith("sk_live_"):
        raise SecurityError(
            "Production live API secrets (sk_live_*) are strictly refused by sandbox-smoke. "
            "Provide a Sandbox API secret (sk_test_*).",
            code="live_secret_refused",
        )
    if not api_secret.startswith("sk_test_") or len(api_secret) <= len("sk_test_"):
        raise SecurityError(
            "sandbox-smoke requires a valid Sandbox API secret starting with 'sk_test_'.",
            code="invalid_sandbox_secret",
        )

    return api_key, api_secret


# ---------------------------------------------------------------------------
# Actions: check-time & sandbox-smoke
# ---------------------------------------------------------------------------

def run_check_time(
    *,
    base_url: str,
    allow_insecure_localhost: bool,
    timeout_seconds: int,
    max_clock_skew_seconds: int,
    transport: TransportFn = default_http_transport,
    clock: Callable[[], float] = time.time,
    sleep: Callable[[float], None] = time.sleep,
) -> Dict[str, Any]:
    client = PaymosHttpClient(
        base_url=base_url,
        allow_insecure_localhost=allow_insecure_localhost,
        timeout=timeout_seconds,
        transport=transport,
        clock=clock,
        sleep=sleep,
    )

    before = clock()
    payload = client.request_json("GET", "/v1/time", authenticated=False)
    after = clock()

    if not isinstance(payload, dict):
        raise ApiRequestError("GET /v1/time returned a non-object JSON payload.", code="invalid_time_response")
    server_time = payload.get("server_time")
    if isinstance(server_time, bool) or not isinstance(server_time, int) or server_time <= 0:
        raise ApiRequestError(
            "GET /v1/time response did not include a positive integer 'server_time'.",
            code="invalid_time_response",
        )

    agent_time = int(round((before + after) / 2.0))
    skew_seconds = abs(agent_time - server_time)
    rtt_ms = max(0, int(round((after - before) * 1000.0)))

    result = {
        "ok": skew_seconds <= max_clock_skew_seconds,
        "action": "check-time",
        "server_time": server_time,
        "agent_time": agent_time,
        "skew_seconds": skew_seconds,
        "max_clock_skew_seconds": max_clock_skew_seconds,
        "rtt_ms": rtt_ms,
    }
    if skew_seconds > max_clock_skew_seconds:
        raise ClockSkewError(
            f"Buildkite agent clock skew ({skew_seconds}s) exceeds max-clock-skew-seconds "
            f"({max_clock_skew_seconds}s); server_time={server_time}, agent_time={agent_time}.",
            code="clock_skew_exceeded",
        )
    return result


def _validate_amount(amount: str) -> str:
    if not isinstance(amount, str) or not _AMOUNT_RE.match(amount):
        raise ConfigurationError("amount must be a positive decimal string (for example '10.00').")
    try:
        dec = Decimal(amount)
    except InvalidOperation as exc:
        raise ConfigurationError("amount is not a valid decimal number.") from exc
    if dec <= 0:
        raise ConfigurationError("amount must be greater than zero.")
    return amount


def _validate_currency(currency: str) -> str:
    if not isinstance(currency, str) or not currency.strip():
        raise ConfigurationError("currency must be a non-empty currency code.")
    upper = currency.strip().upper()
    if upper not in SUPPORTED_CURRENCIES:
        raise ConfigurationError(
            f"Unsupported currency {currency!r}. Use one of the 45 supported ISO-4217 fiat codes "
            "or 5 accepted crypto assets (USDT, USDC, USD1, DAI, XAUT)."
        )
    return upper


def _validate_token(token: Optional[str]) -> Optional[str]:
    if token is None:
        return None
    upper = token.strip().upper()
    if upper not in ACCEPTED_CRYPTO_ASSETS:
        raise ConfigurationError(
            f"Unsupported token {token!r}. Accepted crypto assets: {', '.join(ACCEPTED_CRYPTO_ASSETS)}."
        )
    return upper


def _validate_network(network: Optional[str]) -> Optional[str]:
    if network is None:
        return None
    upper = network.strip().upper()
    if upper == "TRON":
        raise ConfigurationError("Unsupported network 'tron'. Paymos uses canonical network code 'TRC20'.")
    if upper not in DEPOSIT_NETWORKS:
        raise ConfigurationError(
            f"Unsupported deposit network {network!r}. Supported deposit networks: {', '.join(DEPOSIT_NETWORKS)}."
        )
    return upper


def _validate_project_id(project_id: str) -> str:
    if not isinstance(project_id, str) or not _PROJECT_ID_RE.match(project_id):
        raise ConfigurationError("project-id must be a valid Paymos project identifier starting with 'prj_'.")
    return project_id


def _validate_external_order_id(external_order_id: Optional[str], env: Mapping[str, str], clock: Callable[[], float]) -> str:
    if external_order_id is not None:
        if (
            not isinstance(external_order_id, str)
            or not external_order_id.strip()
            or len(external_order_id) > 128
            or _CTRL_SINGLELINE_RE.search(external_order_id)
        ):
            raise ConfigurationError("external-order-id must be 1-128 printable characters.")
        if external_order_id.lower().startswith("wgt_"):
            raise ConfigurationError("external-order-id must not start with reserved prefix 'wgt_'.")
        return external_order_id
    build_num = re.sub(r"[^A-Za-z0-9_-]", "", env.get("BUILDKITE_BUILD_NUMBER", "local"))[:24] or "local"
    return f"bk-smoke-{build_num}-{int(clock())}-{secrets.token_hex(4)}"


_UNSAFE_URL_CHARS: Set[str] = set('()<>"\'\\`')


def _validate_safe_https_url(url: Any) -> Optional[str]:
    if not isinstance(url, str) or not url or len(url) > 2048:
        return None
    if any(ord(ch) <= 0x20 or ord(ch) >= 0x7F or ch in _UNSAFE_URL_CHARS for ch in url):
        return None
    try:
        parsed = urlsplit(url)
        port = parsed.port
    except ValueError:
        return None
    if parsed.scheme.lower() != "https" or not parsed.hostname:
        return None
    if parsed.username is not None or parsed.password is not None:
        return None
    if port is not None and not (1 <= port <= 65535):
        return None
    return url


def run_sandbox_smoke(
    *,
    api_key: str,
    api_secret: str,
    project_id: str,
    amount: str,
    currency: str,
    token: Optional[str],
    network: Optional[str],
    external_order_id: Optional[str],
    simulate_payment: bool,
    simulate_stage: str,
    base_url: str,
    allow_insecure_localhost: bool,
    timeout_seconds: int,
    env: Mapping[str, str],
    transport: TransportFn = default_http_transport,
    clock: Callable[[], float] = time.time,
    sleep: Callable[[float], None] = time.sleep,
) -> Dict[str, Any]:
    validated_key, validated_secret = validate_sandbox_credentials(api_key, api_secret)
    validated_project_id = _validate_project_id(project_id)
    validated_amount = _validate_amount(amount)
    validated_currency = _validate_currency(currency)
    validated_token = _validate_token(token)
    validated_network = _validate_network(network)
    if simulate_stage not in SIMULATE_INVOICE_STAGES:
        raise ConfigurationError(
            f"Unsupported simulate-stage {simulate_stage!r}. Allowed: {', '.join(SIMULATE_INVOICE_STAGES)}."
        )
    order_id = _validate_external_order_id(external_order_id, env, clock)

    client = PaymosHttpClient(
        base_url=base_url,
        api_key=validated_key,
        api_secret=validated_secret,
        allow_insecure_localhost=allow_insecure_localhost,
        timeout=timeout_seconds,
        transport=transport,
        clock=clock,
        sleep=sleep,
    )

    create_payload: Dict[str, Any] = {
        "project_id": validated_project_id,
        "amount": validated_amount,
        "currency": validated_currency,
        "external_order_id": order_id,
    }
    # Network on create is only valid when invoice currency is a crypto asset.
    if validated_currency in ACCEPTED_CRYPTO_ASSETS and validated_network is not None:
        create_payload["network"] = validated_network

    created = client.request_json("POST", "/v1/invoices", payload=create_payload)
    if not isinstance(created, dict):
        raise ApiRequestError("POST /v1/invoices returned a non-object response.", code="invalid_invoice_response")
    if created.get("is_test") is not True:
        raise SecurityError(
            "Refused API response: invoice did not report is_test=true (Sandbox safety invariant violated).",
            code="non_sandbox_invoice",
        )
    invoice_id = created.get("invoice_id")
    if not isinstance(invoice_id, str) or not _INVOICE_ID_RE.match(invoice_id):
        raise ApiRequestError("POST /v1/invoices did not return a valid 'inv_*' invoice_id.", code="invalid_invoice_response")

    current_invoice = created
    confirmed_token: Optional[str] = None
    confirmed_network: Optional[str] = None

    if simulate_payment:
        if simulate_stage != "cancel" and current_invoice.get("status") == "awaiting_client":
            confirmed_token = validated_token or (
                validated_currency if validated_currency in ACCEPTED_CRYPTO_ASSETS else "USDT"
            )
            default_network = "TRC20" if confirmed_token == "USDT" else "ERC20"
            confirmed_network = validated_network or default_network
            confirmed = client.request_json(
                "POST",
                f"/v1/invoices/{encode_path_segment(invoice_id)}/confirm-payment",
                payload={"currency": confirmed_token, "network": confirmed_network},
            )
            if not isinstance(confirmed, dict) or confirmed.get("is_test") is not True:
                raise SecurityError(
                    "Refused confirm-payment response: invoice did not report is_test=true.",
                    code="non_sandbox_invoice",
                )
            current_invoice = confirmed

        simulated = client.request_json(
            "POST",
            f"/v1/sandbox/invoices/{encode_path_segment(invoice_id)}/simulate-payment",
            payload={"stage": simulate_stage},
        )
        if not isinstance(simulated, dict) or simulated.get("is_test") is not True:
            raise SecurityError(
                "Refused simulate-payment response: invoice did not report is_test=true.",
                code="non_sandbox_invoice",
            )
        current_invoice = simulated

    fetched = client.request_json("GET", f"/v1/invoices/{encode_path_segment(invoice_id)}")
    if not isinstance(fetched, dict):
        raise ApiRequestError("GET /v1/invoices/{id} returned a non-object response.", code="invalid_invoice_response")
    if fetched.get("is_test") is not True:
        raise SecurityError(
            "Refused GET invoice response: invoice did not report is_test=true.",
            code="non_sandbox_invoice",
        )
    if fetched.get("invoice_id") != invoice_id:
        raise ApiRequestError("GET /v1/invoices/{id} returned a mismatched invoice_id.", code="invoice_id_mismatch")

    final_status = str(fetched.get("status", ""))
    if simulate_payment:
        expected_statuses = EXPECTED_SIMULATED_STATUSES[simulate_stage]
        if final_status not in expected_statuses:
            raise ApiRequestError(
                f"Simulated Sandbox invoice {invoice_id} ended in unexpected status {final_status!r} "
                f"(expected one of {', '.join(expected_statuses)}).",
                code="unexpected_invoice_status",
            )

    payment_obj = fetched.get("payment") if isinstance(fetched.get("payment"), dict) else {}
    safe_payment_url = _validate_safe_https_url(fetched.get("payment_url"))

    return {
        "ok": True,
        "action": "sandbox-smoke",
        "invoice_id": invoice_id,
        "project_id": validated_project_id,
        "external_order_id": order_id,
        "status": final_status,
        "is_final": bool(fetched.get("is_final", False)),
        "is_test": True,
        "amount": validated_amount,
        "currency": validated_currency,
        "payment_token": payment_obj.get("currency") or confirmed_token,
        "payment_network": payment_obj.get("network") or confirmed_network or validated_network,
        "payment_url": safe_payment_url,
        "simulated": simulate_payment,
        "simulate_stage": simulate_stage if simulate_payment else None,
    }


# ---------------------------------------------------------------------------
# Buildkite Markdown annotation (strictly scrubbed & Markdown-escaped)
# ---------------------------------------------------------------------------

def _escape_md_cell(value: Any) -> str:
    text = str(value) if value is not None else ""
    text = _CTRL_SINGLELINE_RE.sub(" ", text)
    text = (
        text.replace("\\", "\\\\")
        .replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
        .replace("`", "\\`")
        .replace("|", "\\|")
        .replace("[", "\\[")
        .replace("]", "\\]")
    )
    return text


def _format_md_code_span(value: Any) -> str:
    """Render a CommonMark §6.1 code span whose backtick fence is strictly longer
    than any contiguous backtick run inside the content (padded with spaces when
    starting or ending with a backtick), preventing code-span breakout.
    """
    text = str(value) if value is not None else ""
    text = _CTRL_SINGLELINE_RE.sub(" ", text)
    runs = re.findall(r"`+", text)
    fence_len = (max(len(run) for run in runs) + 1) if runs else 1
    fence = "`" * fence_len
    if not text:
        return f"{fence} {fence}"
    needs_pad = (
        text.startswith("`")
        or text.endswith("`")
        or (text.startswith(" ") and text.endswith(" ") and bool(text.strip()))
    )
    if needs_pad:
        return f"{fence} {text} {fence}"
    return f"{fence}{text}{fence}"


def format_annotation_markdown(summary: Mapping[str, Any], extra_secrets: Sequence[str] = ()) -> str:
    # Scrub raw secret values BEFORE Markdown escaping/formatting so secrets containing
    # Markdown/HTML metacharacters ('[', ']', '"', '\\', '`', '|') cannot evade redaction.
    safe_summary: Mapping[str, Any] = _redact_summary_value(summary, extra_secrets)
    action = str(safe_summary.get("action", "unknown"))
    ok = bool(safe_summary.get("ok", False))
    status_badge = "PASS" if ok else "FAIL"
    lines: List[str] = [f"### Paymos CI — {_format_md_code_span(action)} ({status_badge})", ""]

    if not ok:
        lines.append(f"- **Code:** {_format_md_code_span(safe_summary.get('code', 'error'))}")
        lines.append(f"- **Detail:** {_escape_md_cell(safe_summary.get('detail', 'Failed.'))}")
    elif action == "verify-webhook":
        lines.extend([
            f"- **Event ID:** {_format_md_code_span(safe_summary.get('event_id'))}",
            f"- **Event Type:** {_format_md_code_span(safe_summary.get('event_type'))}",
            f"- **Schema Version:** {_format_md_code_span(safe_summary.get('version'))}",
            f"- **Signature Timestamp:** {_format_md_code_span(safe_summary.get('timestamp'))} (skew {_format_md_code_span(str(safe_summary.get('skew_seconds')) + 's')})",
            f"- **Payload Size:** {_format_md_code_span(safe_summary.get('body_bytes'))} bytes",
        ])
    elif action == "check-time":
        lines.extend([
            f"- **Server Time:** {_format_md_code_span(safe_summary.get('server_time'))}",
            f"- **Agent Time:** {_format_md_code_span(safe_summary.get('agent_time'))}",
            f"- **Clock Skew:** {_format_md_code_span(str(safe_summary.get('skew_seconds')) + 's')} (max {_format_md_code_span(str(safe_summary.get('max_clock_skew_seconds')) + 's')})",
            f"- **RTT:** {_format_md_code_span(str(safe_summary.get('rtt_ms')) + 'ms')}",
        ])
    elif action == "sandbox-smoke":
        lines.extend([
            f"- **Invoice ID:** {_format_md_code_span(safe_summary.get('invoice_id'))} (Sandbox `is_test=true`)",
            f"- **Status:** {_format_md_code_span(safe_summary.get('status'))}",
            f"- **Amount:** {_format_md_code_span(str(safe_summary.get('amount')) + ' ' + str(safe_summary.get('currency')))}",
            f"- **Order ID:** {_format_md_code_span(safe_summary.get('external_order_id'))}",
        ])
        if safe_summary.get("payment_token") and safe_summary.get("payment_network"):
            lines.append(
                f"- **Payment Route:** {_format_md_code_span(safe_summary.get('payment_token'))} on {_format_md_code_span(safe_summary.get('payment_network'))}"
            )
        if safe_summary.get("simulated"):
            lines.append(f"- **Simulated Stage:** {_format_md_code_span(safe_summary.get('simulate_stage'))}")
        safe_url = _validate_safe_https_url(safe_summary.get("payment_url"))
        if safe_url:
            lines.append(f"- **Sandbox Checkout:** [Open invoice]({safe_url})")

    markdown = "\n".join(lines) + "\n"
    return redact_secrets(markdown, extra_secrets, multiline=True)


def emit_buildkite_annotation(
    markdown: str,
    *,
    context: str,
    style: str,
    extra_secrets: Sequence[str] = (),
    which_fn: Callable[[str], Optional[str]] = shutil.which,
    run_fn: Callable[..., Any] = subprocess.run,
) -> bool:
    if not _ANNOTATION_CONTEXT_RE.match(context):
        raise ConfigurationError(
            "annotation-context must be 1-64 ASCII characters (letters, digits, '.', '_', '-')."
        )
    if style not in ("success", "info", "warning", "error"):
        raise ConfigurationError("Invalid Buildkite annotation style.")

    agent_bin = which_fn("buildkite-agent")
    if not agent_bin:
        return False

    scrubbed = redact_secrets(markdown, extra_secrets, multiline=True)
    run_fn(
        [agent_bin, "annotate", "--style", style, f"--context={context}"],
        input=scrubbed,
        text=True,
        capture_output=True,
        timeout=15,
        check=False,
    )
    return True


# ---------------------------------------------------------------------------
# Environment configuration parser (BUILDKITE_PLUGIN_PAYMOS_*)
# ---------------------------------------------------------------------------

def validate_env_var_name(name: str, option_label: str) -> str:
    if not isinstance(name, str) or not name:
        raise ConfigurationError(f"{option_label} must specify a valid environment variable name.")
    lower = name.lower()
    if any(lower.startswith(prefix) for prefix in _CREDENTIAL_PREFIXES):
        raise ConfigurationError(
            f"{option_label} must be an environment variable NAME, never a raw Paymos credential."
        )
    if not _ENV_NAME_RE.match(name):
        raise ConfigurationError(
            f"{option_label} must be a valid POSIX environment variable name (A-Z, a-z, 0-9, _)."
        )
    return name


def _parse_bool(raw: Optional[str], default: bool, option_label: str) -> bool:
    if raw is None or raw == "":
        return default
    lower = raw.strip().lower()
    if lower in ("true", "1", "yes"):
        return True
    if lower in ("false", "0", "no"):
        return False
    raise ConfigurationError(f"{option_label} must be a boolean ('true' or 'false').")


def _parse_int(
    raw: Optional[str],
    default: int,
    minimum: int,
    maximum: int,
    option_label: str,
) -> int:
    if raw is None or raw == "":
        return default
    trimmed = raw.strip()
    if not re.match(r"\A-?[0-9]+\Z", trimmed):
        raise ConfigurationError(f"{option_label} must be an integer between {minimum} and {maximum}.")
    value = int(trimmed)
    if value < minimum or value > maximum:
        raise ConfigurationError(f"{option_label} must be between {minimum} and {maximum}.")
    return value


def _check_plugin_env_hygiene(env: Mapping[str, str]) -> None:
    for key in env:
        if not key.startswith(ENV_PREFIX):
            continue
        suffix = key[len(ENV_PREFIX) :]
        if suffix in FORBIDDEN_PLAINTEXT_SECRET_SUFFIXES:
            prop_name = suffix.lower().replace("_", "-")
            raise ConfigurationError(
                f"Plaintext secret option '{prop_name}' is forbidden in pipeline.yml. "
                "Pass an environment variable name via '*-env' options instead."
            )
        if suffix not in ALLOWED_PLUGIN_ENV_SUFFIXES:
            prop_name = suffix.lower().replace("_", "-")
            raise ConfigurationError(f"Unknown Paymos plugin configuration property: '{prop_name}'.")


def _get_opt(env: Mapping[str, str], suffix: str) -> Optional[str]:
    val = env.get(ENV_PREFIX + suffix)
    if val is None or val == "":
        return None
    return val


def execute_plugin(
    env: Mapping[str, str],
    *,
    transport: TransportFn = default_http_transport,
    clock: Callable[[], float] = time.time,
    sleep: Callable[[float], None] = time.sleep,
    which_fn: Callable[[str], Optional[str]] = shutil.which,
    run_fn: Callable[..., Any] = subprocess.run,
) -> Tuple[int, Dict[str, Any], List[str]]:
    """Run configured Paymos Buildkite action. Returns (exit_code, summary_dict, collected_secrets)."""
    collected_secrets: List[str] = []
    action = ""
    annotate = False
    annotation_context = "paymos-ci"

    try:
        _check_plugin_env_hygiene(env)

        action = (_get_opt(env, "ACTION") or "").strip()
        if action not in ("verify-webhook", "check-time", "sandbox-smoke"):
            raise ConfigurationError(
                "Plugin property 'action' is required and must be one of: "
                "verify-webhook, check-time, sandbox-smoke."
            )

        annotate = _parse_bool(_get_opt(env, "ANNOTATE"), False, "annotate")
        _parse_bool(_get_opt(env, "JSON_OUTPUT"), False, "json-output")
        annotation_context = (_get_opt(env, "ANNOTATION_CONTEXT") or "paymos-ci").strip()
        if not _ANNOTATION_CONTEXT_RE.match(annotation_context):
            raise ConfigurationError(
                "annotation-context must be 1-64 ASCII characters (letters, digits, '.', '_', '-')."
            )

        api_base_url = _get_opt(env, "API_BASE_URL") or DEFAULT_API_BASE_URL
        allow_insecure_localhost = _parse_bool(
            _get_opt(env, "ALLOW_INSECURE_LOCALHOST"),
            False,
            "allow-insecure-localhost",
        )
        timeout_seconds = _parse_int(
            _get_opt(env, "TIMEOUT_SECONDS"),
            DEFAULT_TIMEOUT_SECONDS,
            MIN_TIMEOUT_SECONDS,
            MAX_TIMEOUT_SECONDS,
            "timeout-seconds",
        )

        if action == "verify-webhook":
            payload_file = _get_opt(env, "PAYLOAD_FILE")
            if not payload_file:
                raise ConfigurationError("verify-webhook requires 'payload-file'.")

            sig_literal = _get_opt(env, "SIGNATURE_HEADER")
            sig_env_name = _get_opt(env, "SIGNATURE_HEADER_ENV")
            if sig_literal and sig_env_name:
                raise ConfigurationError(
                    "Specify either 'signature-header' or 'signature-header-env', not both."
                )
            if sig_env_name:
                validated_sig_env = validate_env_var_name(sig_env_name, "signature-header-env")
                sig_header = env.get(validated_sig_env, "")
                if not sig_header:
                    raise ConfigurationError(
                        f"Environment variable '{validated_sig_env}' referenced by signature-header-env is not set."
                    )
            elif sig_literal:
                sig_header = sig_literal
            else:
                raise ConfigurationError(
                    "verify-webhook requires 'signature-header' or 'signature-header-env'."
                )

            secret_env_name = validate_env_var_name(
                _get_opt(env, "WEBHOOK_SECRET_ENV") or "PAYMOS_WEBHOOK_SECRET",
                "webhook-secret-env",
            )
            primary_secret_raw = env.get(secret_env_name, "")
            if not primary_secret_raw:
                raise ConfigurationError(
                    f"Environment variable '{secret_env_name}' referenced by webhook-secret-env is not set."
                )

            prev_secret_raw: Optional[str] = None
            prev_secret_env_opt = _get_opt(env, "WEBHOOK_SECRET_PREVIOUS_ENV")
            if prev_secret_env_opt is not None:
                prev_env_name = validate_env_var_name(prev_secret_env_opt, "webhook-secret-previous-env")
                prev_secret_raw = env.get(prev_env_name, "")
                if not prev_secret_raw:
                    raise ConfigurationError(
                        f"Environment variable '{prev_env_name}' referenced by webhook-secret-previous-env is not set."
                    )

            secrets_tuple = collect_webhook_secrets(primary_secret_raw, prev_secret_raw)
            collected_secrets.extend(secrets_tuple)

            tolerance_seconds = _parse_int(
                _get_opt(env, "TOLERANCE_SECONDS"),
                DEFAULT_TOLERANCE_SECONDS,
                MIN_TOLERANCE_SECONDS,
                MAX_TOLERANCE_SECONDS,
                "tolerance-seconds",
            )
            ignore_timestamp = _parse_bool(_get_opt(env, "IGNORE_TIMESTAMP"), False, "ignore-timestamp")
            max_body_bytes = _parse_int(
                _get_opt(env, "MAX_BODY_BYTES"),
                DEFAULT_MAX_BODY_BYTES,
                MIN_BODY_BYTES,
                MAX_BODY_BYTES,
                "max-body-bytes",
            )
            expected_event_type = _get_opt(env, "EXPECTED_EVENT_TYPE")
            if expected_event_type is not None and expected_event_type not in CANONICAL_WEBHOOK_EVENTS:
                raise ConfigurationError(
                    f"expected-event-type must be one of the 18 canonical Paymos webhook events, got {expected_event_type!r}."
                )
            require_canonical = _parse_bool(
                _get_opt(env, "REQUIRE_CANONICAL_EVENT_TYPE"),
                True,
                "require-canonical-event-type",
            )

            raw_bytes = read_bounded_regular_file(payload_file, max_body_bytes)
            verified = verify_webhook_bytes(
                raw_body=raw_bytes,
                signature_header=sig_header,
                secrets_list=secrets_tuple,
                tolerance_seconds=tolerance_seconds,
                ignore_timestamp=ignore_timestamp,
                max_body_bytes=max_body_bytes,
                expected_event_type=expected_event_type,
                require_canonical_event_type=require_canonical,
                now_seconds=int(clock()),
            )
            summary: Dict[str, Any] = {
                "ok": True,
                "action": "verify-webhook",
                "event_id": verified.event_id,
                "event_type": verified.event_type,
                "version": verified.version,
                "occurred_at": verified.occurred_at,
                "timestamp": verified.timestamp,
                "skew_seconds": verified.skew_seconds,
                "signature_count": verified.signature_count,
                "matched_signature_index": verified.matched_signature_index,
                "matched_secret_index": verified.matched_secret_index,
                "body_bytes": verified.body_bytes,
                "timestamp_checked": verified.timestamp_checked,
            }

        elif action == "check-time":
            max_clock_skew = _parse_int(
                _get_opt(env, "MAX_CLOCK_SKEW_SECONDS"),
                DEFAULT_MAX_CLOCK_SKEW_SECONDS,
                MIN_CLOCK_SKEW_SECONDS,
                MAX_CLOCK_SKEW_SECONDS,
                "max-clock-skew-seconds",
            )
            summary = run_check_time(
                base_url=api_base_url,
                allow_insecure_localhost=allow_insecure_localhost,
                timeout_seconds=timeout_seconds,
                max_clock_skew_seconds=max_clock_skew,
                transport=transport,
                clock=clock,
                sleep=sleep,
            )

        else:  # sandbox-smoke
            api_key_env = validate_env_var_name(
                _get_opt(env, "API_KEY_ENV") or "PAYMOS_API_KEY",
                "api-key-env",
            )
            api_secret_env = validate_env_var_name(
                _get_opt(env, "API_SECRET_ENV") or "PAYMOS_API_SECRET",
                "api-secret-env",
            )
            api_key = env.get(api_key_env, "")
            api_secret = env.get(api_secret_env, "")
            if api_key:
                collected_secrets.append(api_key)
            if api_secret:
                collected_secrets.append(api_secret)
            if not api_key:
                raise ConfigurationError(
                    f"Environment variable '{api_key_env}' referenced by api-key-env is not set."
                )
            if not api_secret:
                raise ConfigurationError(
                    f"Environment variable '{api_secret_env}' referenced by api-secret-env is not set."
                )

            project_id_literal = _get_opt(env, "PROJECT_ID")
            if project_id_literal is not None:
                project_id = project_id_literal.strip()
            else:
                project_id_env = validate_env_var_name(
                    _get_opt(env, "PROJECT_ID_ENV") or "PAYMOS_PROJECT_ID",
                    "project-id-env",
                )
                project_id = env.get(project_id_env, "").strip()
                if not project_id:
                    raise ConfigurationError(
                        f"sandbox-smoke requires 'project-id' or environment variable '{project_id_env}'."
                    )

            amount = (_get_opt(env, "AMOUNT") or "10.00").strip()
            currency = (_get_opt(env, "CURRENCY") or "USD").strip()
            token = _get_opt(env, "TOKEN")
            network = _get_opt(env, "NETWORK")
            external_order_id = _get_opt(env, "EXTERNAL_ORDER_ID")
            simulate_payment = _parse_bool(_get_opt(env, "SIMULATE_PAYMENT"), False, "simulate-payment")
            simulate_stage = (_get_opt(env, "SIMULATE_STAGE") or "paid").strip().lower()

            summary = run_sandbox_smoke(
                api_key=api_key,
                api_secret=api_secret,
                project_id=project_id,
                amount=amount,
                currency=currency,
                token=token,
                network=network,
                external_order_id=external_order_id,
                simulate_payment=simulate_payment,
                simulate_stage=simulate_stage,
                base_url=api_base_url,
                allow_insecure_localhost=allow_insecure_localhost,
                timeout_seconds=timeout_seconds,
                env=env,
                transport=transport,
                clock=clock,
                sleep=sleep,
            )

        safe_summary = _redact_summary_value(summary, collected_secrets)
        if annotate:
            md = format_annotation_markdown(safe_summary, collected_secrets)
            emit_buildkite_annotation(
                md,
                context=annotation_context,
                style="success",
                extra_secrets=collected_secrets,
                which_fn=which_fn,
                run_fn=run_fn,
            )
        return 0, safe_summary, collected_secrets

    except PluginError as exc:
        safe_detail = redact_secrets(str(exc), collected_secrets)
        failure_summary: Dict[str, Any] = {
            "ok": False,
            "action": action or "unknown",
            "code": exc.code,
            "detail": safe_detail,
        }
        if annotate and _ANNOTATION_CONTEXT_RE.match(annotation_context):
            try:
                md = format_annotation_markdown(failure_summary, collected_secrets)
                emit_buildkite_annotation(
                    md,
                    context=annotation_context,
                    style="error",
                    extra_secrets=collected_secrets,
                    which_fn=which_fn,
                    run_fn=run_fn,
                )
            except Exception:
                pass
        return exc.exit_code, failure_summary, collected_secrets
    except Exception as exc:  # pragma: no cover - defensive fail-closed catch-all
        safe_detail = redact_secrets(f"Unexpected plugin failure ({type(exc).__name__}).", collected_secrets)
        return 1, {
            "ok": False,
            "action": action or "unknown",
            "code": "internal_error",
            "detail": safe_detail,
        }, collected_secrets


def _format_human_summary(summary: Mapping[str, Any]) -> str:
    action = summary.get("action")
    if not summary.get("ok"):
        return f"[paymos] FAIL ({summary.get('code', 'error')}): {summary.get('detail', 'Failed.')}"
    if action == "verify-webhook":
        return (
            f"[paymos] PASS verify-webhook: event_id={summary['event_id']} "
            f"event_type={summary['event_type']} version={summary['version']} "
            f"timestamp={summary['timestamp']} skew={summary['skew_seconds']}s "
            f"bytes={summary['body_bytes']}"
        )
    if action == "check-time":
        return (
            f"[paymos] PASS check-time: server_time={summary['server_time']} "
            f"agent_time={summary['agent_time']} skew={summary['skew_seconds']}s "
            f"(max {summary['max_clock_skew_seconds']}s) rtt={summary['rtt_ms']}ms"
        )
    if action == "sandbox-smoke":
        route = ""
        if summary.get("payment_token") and summary.get("payment_network"):
            route = f" route={summary['payment_token']}/{summary['payment_network']}"
        sim = f" simulated={summary['simulate_stage']}" if summary.get("simulated") else ""
        return (
            f"[paymos] PASS sandbox-smoke: invoice_id={summary['invoice_id']} "
            f"status={summary['status']} is_test=true amount={summary['amount']} "
            f"{summary['currency']}{route}{sim}"
        )
    return f"[paymos] PASS {action}"


def main(
    argv: Optional[Sequence[str]] = None,
    env: Optional[Mapping[str, str]] = None,
    *,
    stdout: Any = None,
    stderr: Any = None,
    transport: TransportFn = default_http_transport,
    clock: Callable[[], float] = time.time,
    sleep: Callable[[float], None] = time.sleep,
    which_fn: Callable[[str], Optional[str]] = shutil.which,
    run_fn: Callable[..., Any] = subprocess.run,
) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    env_map = os.environ if env is None else env
    out_stream = sys.stdout if stdout is None else stdout
    err_stream = sys.stderr if stderr is None else stderr

    if args == ["--version"]:
        out_stream.write(f"{PLUGIN_NAME} {PLUGIN_VERSION}\n")
        return 0
    if args:
        err_stream.write(
            "[paymos] FAIL (configuration_error): Command-line arguments are not supported; "
            "configure the plugin via BUILDKITE_PLUGIN_PAYMOS_* environment variables.\n"
        )
        return 2

    json_output = False
    try:
        json_output = _parse_bool(_get_opt(env_map, "JSON_OUTPUT"), False, "json-output")
    except ConfigurationError:
        json_output = False

    exit_code, summary, collected_secrets = execute_plugin(
        env_map,
        transport=transport,
        clock=clock,
        sleep=sleep,
        which_fn=which_fn,
        run_fn=run_fn,
    )

    safe_summary = _redact_summary_value(summary, collected_secrets)
    if json_output:
        rendered = redact_secrets(
            json.dumps(safe_summary, separators=(",", ":"), sort_keys=True),
            collected_secrets,
        )
        target = out_stream if exit_code == 0 else err_stream
        target.write(rendered + "\n")
    else:
        rendered = redact_secrets(_format_human_summary(safe_summary), collected_secrets)
        target = out_stream if exit_code == 0 else err_stream
        target.write(rendered + "\n")

    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
