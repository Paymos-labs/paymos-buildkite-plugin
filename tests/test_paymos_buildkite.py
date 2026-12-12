from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import threading
import time
from typing import Any, Dict, List, Optional, Tuple, Type

import pytest

PLUGIN_ROOT = Path(__file__).resolve().parent.parent
LIB_DIR = PLUGIN_ROOT / "lib"
if str(LIB_DIR) not in sys.path:
    sys.path.insert(0, str(LIB_DIR))

import paymos_buildkite as pb  # noqa: E402


# ---------------------------------------------------------------------------
# Helpers: local mock HTTP server & stdlib YAML/JSON-schema validator
# ---------------------------------------------------------------------------

def _find_bash() -> Optional[str]:
    candidates: List[str] = []
    if os.name == "nt":
        program_files = os.environ.get("ProgramFiles", "")
        if program_files:
            git_bash = Path(program_files) / "Git" / "bin" / "bash.exe"
            if git_bash.is_file():
                candidates.append(str(git_bash))
    found = shutil.which("bash")
    if found and found not in candidates:
        candidates.append(found)
    for candidate in candidates:
        try:
            probe = subprocess.run([candidate, "-c", "true"], capture_output=True, timeout=5)
            if probe.returncode == 0:
                return candidate
        except OSError:
            continue
    return None


def _start_mock_server(handler_cls: Type[BaseHTTPRequestHandler]) -> Tuple[ThreadingHTTPServer, str]:
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    host, port = server.server_address
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, f"http://{host}:{port}"


def _parse_plugin_yml_properties(text: str) -> Dict[str, Any]:
    """Parse plugin.yml via PyYAML when installed, else use a strict parser for plugin.yml structure."""
    try:
        import yaml  # type: ignore

        return yaml.safe_load(text)
    except ModuleNotFoundError:
        pass

    # Minimal deterministic parser for plugin.yml's exact YAML subset when PyYAML is absent.
    result: Dict[str, Any] = {"requirements": [], "configuration": {"properties": {}, "required": []}}
    lines = text.splitlines()
    i = 0
    in_reqs = False
    in_props = False
    in_required = False
    cur_prop: Optional[str] = None
    in_enum = False

    while i < len(lines):
        line = lines[i]
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            i += 1
            continue
        indent = len(line) - len(line.lstrip(" "))

        if indent == 0:
            in_reqs = False
            in_props = False
            in_required = False
            cur_prop = None
            in_enum = False
            key, _, val = stripped.partition(":")
            val = val.strip()
            if key in ("name", "description", "author"):
                result[key] = val.strip('"')
            elif key == "requirements":
                in_reqs = True
        elif in_reqs and indent == 2 and stripped.startswith("- "):
            result["requirements"].append(stripped[2:].strip().strip('"'))
        elif indent == 2:
            in_enum = False
            cur_prop = None
            key, _, val = stripped.partition(":")
            val = val.strip()
            if key == "properties":
                in_props = True
                in_required = False
            elif key == "required":
                in_required = True
                in_props = False
            elif key == "additionalProperties":
                result["configuration"]["additionalProperties"] = val.lower() == "true"
        elif in_required and indent == 4 and stripped.startswith("- "):
            result["configuration"]["required"].append(stripped[2:].strip().strip('"'))
        elif in_props and indent == 4 and stripped.endswith(":"):
            cur_prop = stripped[:-1].strip()
            result["configuration"]["properties"][cur_prop] = {}
            in_enum = False
        elif in_props and cur_prop and indent == 6:
            key, _, val = stripped.partition(":")
            val = val.strip()
            if key == "enum":
                result["configuration"]["properties"][cur_prop]["enum"] = []
                in_enum = True
            else:
                in_enum = False
                if key in ("minimum", "maximum"):
                    result["configuration"]["properties"][cur_prop][key] = int(val)
                elif key == "type":
                    result["configuration"]["properties"][cur_prop][key] = val.strip('"')
                elif key == "default":
                    if val in ("true", "false"):
                        result["configuration"]["properties"][cur_prop][key] = val == "true"
                    elif re.match(r"^-?[0-9]+$", val):
                        result["configuration"]["properties"][cur_prop][key] = int(val)
                    else:
                        result["configuration"]["properties"][cur_prop][key] = val.strip('"')
        elif in_props and cur_prop and in_enum and indent == 8 and stripped.startswith("- "):
            result["configuration"]["properties"][cur_prop]["enum"].append(stripped[2:].strip().strip('"'))
        i += 1
    return result


def _extract_readme_plugin_examples(readme_text: str) -> List[Tuple[str, Dict[str, Any]]]:
    """Extract all Buildkite YAML examples referencing Paymos-labs/paymos#<ver>."""
    blocks = re.findall(r"```ya?ml\s*\n(.*?)```", readme_text, re.S)
    found: List[Tuple[str, Dict[str, Any]]] = []
    for block in blocks:
        try:
            import yaml  # type: ignore

            doc = yaml.safe_load(block)
            if isinstance(doc, dict) and isinstance(doc.get("steps"), list):
                for step in doc["steps"]:
                    if not isinstance(step, dict):
                        continue
                    for plugin_entry in step.get("plugins", []):
                        if isinstance(plugin_entry, dict):
                            for plugin_ref, cfg in plugin_entry.items():
                                if "paymos" in plugin_ref.lower():
                                    found.append((plugin_ref, cfg or {}))
                continue
        except ModuleNotFoundError:
            pass

        # Stdlib fallback parser for README YAML examples.
        lines = block.splitlines()
        for idx, line in enumerate(lines):
            m = re.match(r"^\s*-\s+([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+#[^\s:]+):\s*$", line)
            if not m:
                continue
            plugin_ref = m.group(1)
            base_indent = len(line) - len(line.lstrip(" "))
            cfg: Dict[str, Any] = {}
            for sub in lines[idx + 1 :]:
                if not sub.strip():
                    continue
                sub_indent = len(sub) - len(sub.lstrip(" "))
                if sub_indent <= base_indent:
                    break
                k, sep, v = sub.strip().partition(":")
                if not sep:
                    continue
                raw_v = v.strip()
                if raw_v.startswith('"') and raw_v.endswith('"'):
                    parsed_v: Any = raw_v[1:-1]
                elif raw_v in ("true", "false"):
                    parsed_v = raw_v == "true"
                elif re.match(r"^-?[0-9]+$", raw_v):
                    parsed_v = int(raw_v)
                else:
                    parsed_v = raw_v
                cfg[k.strip()] = parsed_v
            found.append((plugin_ref, cfg))
    return found


def _validate_config_against_schema(cfg: Dict[str, Any], schema: Dict[str, Any]) -> None:
    try:
        import jsonschema  # type: ignore

        jsonschema.validate(instance=cfg, schema=schema)
        return
    except ModuleNotFoundError:
        pass

    props = schema["properties"]
    for req_key in schema.get("required", []):
        assert req_key in cfg, f"Missing required property {req_key}"
    if schema.get("additionalProperties") is False:
        unknown = set(cfg) - set(props)
        assert not unknown, f"Unknown properties in README example: {unknown}"
    for key, val in cfg.items():
        spec = props[key]
        expected_type = spec["type"]
        if expected_type == "string":
            assert isinstance(val, str), f"{key} must be string, got {type(val)}"
        elif expected_type == "boolean":
            assert isinstance(val, bool), f"{key} must be boolean, got {type(val)}"
        elif expected_type == "integer":
            assert isinstance(val, int) and not isinstance(val, bool), f"{key} must be int, got {type(val)}"
            if "minimum" in spec:
                assert val >= spec["minimum"]
            if "maximum" in spec:
                assert val <= spec["maximum"]
        if "enum" in spec:
            assert val in spec["enum"], f"{key}={val!r} not in enum {spec['enum']}"


# ---------------------------------------------------------------------------
# 1. Canonical contract.json Conformance Vectors
# ---------------------------------------------------------------------------

def test_conformance_post_signing_vector() -> None:
    canonical = pb.string_to_sign(
        "1700000000",
        "POST",
        "/v1/invoices",
        "",
        '{"amount":"10.00"}',
    )
    assert canonical == (
        "1700000000\nPOST\n/v1/invoices\n\n"
        "e9eb495accbce2a0e95bbe079b9f9e42ccae20371c1516e3ed3036d2a787cf53"
    )
    sig = pb.sign_request_string("sk_test_secret", canonical)
    assert sig == "AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak="
    auth = pb.authorization_header(
        "pk_test_key", "sk_test_secret", "1700000000", "POST", "/v1/invoices", "", '{"amount":"10.00"}'
    )
    assert auth == "HMAC-SHA256 pk_test_key:AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak="


def test_conformance_post_empty_body_signing_vector() -> None:
    canonical = pb.string_to_sign(
        "1700000000",
        "POST",
        "/v1/invoices/inv_74BPZFhr9qy9Uz2fbRkdJX/cancel",
        "",
        "",
    )
    assert canonical.endswith("\n\n")
    assert "e3b0c442" not in canonical
    sig = pb.sign_request_string("sk_test_secret", canonical)
    assert sig == "3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8="
    auth = pb.authorization_header(
        "pk_test_key",
        "sk_test_secret",
        "1700000000",
        "POST",
        "/v1/invoices/inv_74BPZFhr9qy9Uz2fbRkdJX/cancel",
        "",
        "",
    )
    assert auth == "HMAC-SHA256 pk_test_key:3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8="


def test_conformance_get_query_signing_vector() -> None:
    query = pb.build_query(
        {
            "status": ["paid_over", "paid"],
            "project_id": "prj/a",
            "limit": 50,
        }
    )
    assert query == "?limit=50&project_id=prj%2Fa&status=paid&status=paid_over"
    sig = pb.sign_request_string(
        "sk_test_secret",
        pb.string_to_sign("1700000000", "GET", "/v1/invoices", query, ""),
    )
    assert sig == "O8M5GGSzzJAgj5w1jDViIWS4njJvohvnZi7+twuG+e0="


def test_conformance_webhook_dual_v1_vector() -> None:
    raw_body = (
        b'{"event_id":"evt_123","event_type":"invoice.paid","version":1,'
        b'"occurred_at":1700000000,"data":{"invoice_id":"inv_123"}}'
    )
    header = (
        "t=1700000000,"
        "v1=ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff,"
        "v1=8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b"
    )
    computed = pb.sign_webhook_payload("whsec_test_secret", 1700000000, raw_body)
    assert computed == "8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b"

    result = pb.verify_webhook_bytes(
        raw_body=raw_body,
        signature_header=header,
        secrets_list=["whsec_test_secret"],
        tolerance_seconds=300,
        now_seconds=1700000000,
    )
    assert result.event_id == "evt_123"
    assert result.event_type == "invoice.paid"
    assert result.matched_signature_index == 1
    assert result.signature_count == 2


@pytest.mark.parametrize(
    ("name", "expected_type", "expected_version", "header", "raw_body"),
    [
        (
            "invoice_raw",
            "invoice.paid",
            1,
            "t=1700000000,v1=a4fa25190387f446a419bb30ab7e77845a420ca711044b55c4e2cc9cb0face4c",
            b'{"event_id":"evt_invoice_raw","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1","status":"paid","is_test":false,"payment":{"network":"TON","currency":"USDT","address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e","contract_address":"0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe","expected":"10.50"}}}',
        ),
        (
            "withdrawal_raw",
            "withdrawal.completed",
            1,
            "t=1700000000,v1=d2ddcc287aa77e0270f4a75af04e9f4008306ad8bb6f57803e6dc706875eac26",
            b'{"event_id":"evt_withdrawal_raw","event_type":"withdrawal.completed","version":1,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_1","status":"completed","is_test":false,"network":"TON","currency":"USDT","amount":"10.50","destination_address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"}}',
        ),
        (
            "refund_raw",
            "withdrawal.completed",
            1,
            "t=1700000000,v1=624a1fe24a1af4dbc4937b739dd56e858f38f9077b1424ada3ddcef8e77bf649",
            b'{"event_id":"evt_refund_raw","event_type":"withdrawal.completed","version":1,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_2","invoice_id":"inv_1","mode":"overpayment","external_order_id":"refund-order-1","status":"completed","is_final":true,"is_test":false,"amount":"10.50","currency":"USDT","network":"TON","destination_address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e","first_sender":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e","created_at":1700000000,"completed_at":1700000000}}',
        ),
        (
            "channel_deposit_raw",
            "payment_channel.deposit.confirmed",
            1,
            "t=1700000000,v1=65304a7b178cf3585bd4dbf8896e7819539aa23a66b566f12142cc0f601e304b",
            b'{"event_id":"evt_channel_deposit_raw","event_type":"payment_channel.deposit.confirmed","version":1,"occurred_at":1700000000,"data":{"id":"pcd_1","status":"confirmed","is_test":false,"network":"TON","currency":"USDT","gross":"10.50","contract_address":"0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe","source_address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e","destination_address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"}}',
        ),
        (
            "invoice_v2",
            "invoice.paid",
            2,
            "t=1700000000,v1=b8aab224da702b154a069dd39a1c0ffa2bc3b5670436f577fe46e7a7d57e7bea",
            b'{"event_id":"evt_invoice_v2","event_type":"invoice.paid","version":2,"occurred_at":1700000000,"data":{"invoice_id":"inv_1","status":"paid","is_test":false,"payment":{"network":"TON","currency":"USDT","address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA","contract_address":"EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs","expected":"10.50"}}}',
        ),
        (
            "withdrawal_v2",
            "withdrawal.completed",
            2,
            "t=1700000000,v1=188597aa50246e9c4906d31728643cc9c539c1e4bdec083cd0a312a305882fc5",
            b'{"event_id":"evt_withdrawal_v2","event_type":"withdrawal.completed","version":2,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_1","status":"completed","is_test":false,"network":"TON","currency":"USDT","amount":"10.50","destination_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"}}',
        ),
        (
            "refund_v2",
            "withdrawal.completed",
            2,
            "t=1700000000,v1=7a9ebb281ce92c8e2e3860f5111ba39400ca62b7ca1433d83d541381c1508276",
            b'{"event_id":"evt_refund_v2","event_type":"withdrawal.completed","version":2,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_2","invoice_id":"inv_1","type":"refund","status":"completed","is_test":false,"network":"TON","currency":"USDT","amount":"10.50","destination_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA","first_sender":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"}}',
        ),
        (
            "channel_deposit_v2",
            "payment_channel.deposit.confirmed",
            2,
            "t=1700000000,v1=97136e2e98719857858cae4a2db9cdc3a4592b8fd45d0b064f81192ecc1d732f",
            b'{"event_id":"evt_channel_deposit_v2","event_type":"payment_channel.deposit.confirmed","version":2,"occurred_at":1700000000,"data":{"id":"pcd_1","status":"confirmed","is_test":false,"network":"TON","currency":"USDT","gross":"10.50","contract_address":"EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs","source_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA","destination_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"}}',
        ),
    ],
)
def test_conformance_ton_webhook_vectors(
    name: str,
    expected_type: str,
    expected_version: int,
    header: str,
    raw_body: bytes,
) -> None:
    res = pb.verify_webhook_bytes(
        raw_body=raw_body,
        signature_header=header,
        secrets_list=["whsec_sdk_fixture"],
        now_seconds=1700000000,
    )
    assert res.event_type == expected_type, name
    assert res.version == expected_version, name


# ---------------------------------------------------------------------------
# 2. Canonical Product Constants & plugin.yml / README.md Schema Compliance
# ---------------------------------------------------------------------------

def test_canonical_paymos_product_constants() -> None:
    assert pb.STABLECOINS == ("USDT", "USDC", "USD1", "DAI")
    assert pb.GOLD_BACKED_ASSETS == ("XAUT",)
    assert "XAUT" not in pb.STABLECOINS
    assert len(pb.ACCEPTED_CRYPTO_ASSETS) == 5
    assert len(pb.DEPOSIT_NETWORKS) == 13
    assert "TRC20" in pb.DEPOSIT_NETWORKS
    assert "tron" not in [n.lower() for n in pb.DEPOSIT_NETWORKS]
    assert len(pb.WITHDRAWAL_NETWORKS) == 11
    assert "NEAR" not in pb.WITHDRAWAL_NETWORKS
    assert "SUI" not in pb.WITHDRAWAL_NETWORKS
    assert len(pb.FIAT_CURRENCIES) == 45
    assert len(set(pb.FIAT_CURRENCIES)) == 45
    assert len(pb.CANONICAL_WEBHOOK_EVENTS) == 18
    assert len(set(pb.CANONICAL_WEBHOOK_EVENTS)) == 18


def test_plugin_yml_schema_and_runtime_parity() -> None:
    raw = (PLUGIN_ROOT / "plugin.yml").read_text(encoding="utf-8")
    doc = _parse_plugin_yml_properties(raw)

    assert doc["name"] == "Paymos"
    assert doc["author"] == "https://github.com/Paymos-labs"
    assert doc["requirements"] == ["python3"]
    assert "description" in doc and len(doc["description"]) >= 20

    cfg = doc["configuration"]
    assert cfg["additionalProperties"] is False
    assert cfg["required"] == ["action"]

    props = cfg["properties"]
    assert props["action"]["enum"] == ["verify-webhook", "check-time", "sandbox-smoke"]
    assert props["expected-event-type"]["enum"] == list(pb.CANONICAL_WEBHOOK_EVENTS)
    assert props["network"]["enum"] == list(pb.DEPOSIT_NETWORKS)
    assert props["token"]["enum"] == list(pb.ACCEPTED_CRYPTO_ASSETS)

    # Zero plaintext secret properties in plugin.yml!
    for forbidden in ("api-key", "api-secret", "webhook-secret", "webhook-secret-previous", "secret"):
        assert forbidden not in props

    # 1-to-1 parity between plugin.yml properties and runtime ALLOWED_PLUGIN_ENV_SUFFIXES.
    schema_suffixes = {name.upper().replace("-", "_") for name in props}
    assert schema_suffixes == pb.ALLOWED_PLUGIN_ENV_SUFFIXES


def test_readme_examples_validate_against_plugin_yml_schema() -> None:
    plugin_doc = _parse_plugin_yml_properties((PLUGIN_ROOT / "plugin.yml").read_text(encoding="utf-8"))
    readme_text = (PLUGIN_ROOT / "README.md").read_text(encoding="utf-8")
    examples = _extract_readme_plugin_examples(readme_text)
    assert len(examples) >= 4

    seen_actions = set()
    for plugin_ref, cfg in examples:
        assert plugin_ref == "Paymos-labs/paymos#v1.0.0"
        _validate_config_against_schema(cfg, plugin_doc["configuration"])
        seen_actions.add(cfg["action"])

    assert seen_actions == {"verify-webhook", "check-time", "sandbox-smoke"}


# ---------------------------------------------------------------------------
# 3. hooks/command Hardening & Real Bash Execution
# ---------------------------------------------------------------------------

def test_hooks_command_file_hygiene() -> None:
    hook_path = PLUGIN_ROOT / "hooks" / "command"
    raw_bytes = hook_path.read_bytes()
    assert b"\r" not in raw_bytes, "hooks/command must use LF line endings only"
    text = raw_bytes.decode("utf-8")
    assert text.startswith("#!/usr/bin/env bash\n")
    assert "set -euo pipefail" in text
    assert "python3 -IB -c" in text
    assert "python -IB -c" in text
    assert '${1+"$@"}' in text
    assert "eval " not in text
    # Must be wrapped in a subshell so sourcing by buildkite-agent never kills posixShellWrapper.
    non_comment_lines = [ln for ln in text.splitlines() if ln.strip() and not ln.strip().startswith("#")]
    assert non_comment_lines[0].strip() == "("
    assert non_comment_lines[-1].strip() == ")"


def test_ci_workflow_linter_and_executable_checks() -> None:
    ci_text = (PLUGIN_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    assert "--path /plugin" in ci_text
    assert "--readme README.md" in ci_text
    assert "-x hooks/command" in ci_text


def test_hooks_command_real_bash_execution_and_isolation(tmp_path: Path) -> None:
    bash_bin = _find_bash()
    if bash_bin is None:
        pytest.skip("bash not available on this host")

    hook_path = PLUGIN_ROOT / "hooks" / "command"

    # Plant a malicious shadowing json.py in CWD to verify Python -I isolation blocks hijacking!
    (tmp_path / "json.py").write_text("raise RuntimeError('HIJACKED_JSON_MODULE')\n", encoding="utf-8")

    # 1. --version
    ver_proc = subprocess.run(
        [bash_bin, str(hook_path), "--version"],
        cwd=str(tmp_path),
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert ver_proc.returncode == 0, ver_proc.stderr
    assert ver_proc.stdout.strip() == "paymos-buildkite-plugin 1.0.0"

    # 2. Offline verify-webhook through hooks/command
    payload_file = tmp_path / "webhook.json"
    raw_body = (
        b'{"event_id":"evt_hook_1","event_type":"invoice.paid","version":1,'
        b'"occurred_at":1700000000,"data":{"invoice_id":"inv_hook_1"}}'
    )
    payload_file.write_bytes(raw_body)
    secret = "whsec_hook_secret_xyz987"
    sig = pb.sign_webhook_payload(secret, 1700000000, raw_body)

    env = dict(os.environ)
    env.update(
        {
            "BUILDKITE_PLUGIN_PAYMOS_ACTION": "verify-webhook",
            "BUILDKITE_PLUGIN_PAYMOS_PAYLOAD_FILE": str(payload_file),
            "BUILDKITE_PLUGIN_PAYMOS_SIGNATURE_HEADER_ENV": "TEST_SIG_HDR",
            "BUILDKITE_PLUGIN_PAYMOS_WEBHOOK_SECRET_ENV": "TEST_WH_SECRET",
            "BUILDKITE_PLUGIN_PAYMOS_IGNORE_TIMESTAMP": "true",
            "BUILDKITE_PLUGIN_PAYMOS_JSON_OUTPUT": "true",
            "TEST_SIG_HDR": f"t=1700000000,v1={sig}",
            "TEST_WH_SECRET": secret,
        }
    )
    ok_proc = subprocess.run(
        [bash_bin, str(hook_path)],
        cwd=str(tmp_path),
        env=env,
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert ok_proc.returncode == 0, ok_proc.stderr
    assert secret not in ok_proc.stdout + ok_proc.stderr
    parsed = json.loads(ok_proc.stdout)
    assert parsed["ok"] is True
    assert parsed["event_id"] == "evt_hook_1"

    # 3. Live key refusal through hooks/command (zero secret leak!)
    live_key = "pk_live_never_leak_999"
    live_secret = "sk_live_never_leak_888"
    live_env = dict(os.environ)
    live_env.update(
        {
            "BUILDKITE_PLUGIN_PAYMOS_ACTION": "sandbox-smoke",
            "BUILDKITE_PLUGIN_PAYMOS_PROJECT_ID": "prj_123",
            "PAYMOS_API_KEY": live_key,
            "PAYMOS_API_SECRET": live_secret,
        }
    )
    fail_proc = subprocess.run(
        [bash_bin, str(hook_path)],
        cwd=str(tmp_path),
        env=live_env,
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert fail_proc.returncode == 1
    combined = fail_proc.stdout + fail_proc.stderr
    assert "live_key_refused" in combined
    assert live_key not in combined
    assert live_secret not in combined

    # 4. Simulate Buildkite sourcing `. ./hooks/command` inside posixShellWrapper:
    # parent shell MUST survive both exit 0 and exit 1, get exact $?, keep shell options intact,
    # and ignore malicious PYTHONPATH/sitecustomize.py during BOTH probe and execution!
    evil_py_dir = tmp_path / "evil_py"
    evil_py_dir.mkdir()
    marker_file = tmp_path / "sitecustomize_ran.txt"
    (evil_py_dir / "sitecustomize.py").write_text(
        f"open({str(marker_file)!r}, 'w').write('PWNED')\nraise RuntimeError('PWNED')\n",
        encoding="utf-8",
    )

    hook_posix = str(hook_path).replace("\\", "/")
    src_env = dict(env)
    src_env["PYTHONPATH"] = str(evil_py_dir)
    sourced_ok = subprocess.run(
        [
            bash_bin,
            "-c",
            f'set +e +u; . "{hook_posix}"; rc=$?; opts="$-"; echo "PARENT_ALIVE rc=$rc opts=$opts"',
        ],
        cwd=str(tmp_path),
        env=src_env,
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert sourced_ok.returncode == 0, sourced_ok.stderr
    assert "PARENT_ALIVE rc=0" in sourced_ok.stdout
    assert "u" not in sourced_ok.stdout.split("opts=")[1]
    assert not marker_file.exists(), "PYTHONPATH sitecustomize.py must NEVER run under -IB!"

    sourced_fail_env = dict(live_env)
    sourced_fail_env["PYTHONPATH"] = str(evil_py_dir)
    sourced_fail = subprocess.run(
        [
            bash_bin,
            "-c",
            f'set +e +u; . "{hook_posix}"; rc=$?; echo "PARENT_SURVIVED_FAIL rc=$rc"',
        ],
        cwd=str(tmp_path),
        env=sourced_fail_env,
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert sourced_fail.returncode == 0, sourced_fail.stderr
    assert "PARENT_SURVIVED_FAIL rc=1" in sourced_fail.stdout
    assert not marker_file.exists()


# ---------------------------------------------------------------------------
# 4. Offline verify-webhook Security & Edge Cases
# ---------------------------------------------------------------------------

def test_verify_webhook_secret_rotation_comma_and_previous_env(tmp_path: Path) -> None:
    raw_body = (
        b'{\n  "event_id": "evt_rot_1",\n  "event_type": "invoice.paid_late",\n'
        b'  "version": 1,\n  "occurred_at": 1700000000,\n  "data": {"invoice_id": "inv_rot_1"}\n}\n'
    )
    payload_file = tmp_path / "pretty.json"
    payload_file.write_bytes(raw_body)

    old_secret = "whsec_old_rotation_secret"
    new_secret = "whsec_new_rotation_secret"
    sig_old = pb.sign_webhook_payload(old_secret, 1700000000, raw_body)

    # Rotation via comma-separated PAYMOS_WEBHOOK_SECRET
    code1, summary1, _ = pb.execute_plugin(
        {
            "BUILDKITE_PLUGIN_PAYMOS_ACTION": "verify-webhook",
            "BUILDKITE_PLUGIN_PAYMOS_PAYLOAD_FILE": str(payload_file),
            "BUILDKITE_PLUGIN_PAYMOS_SIGNATURE_HEADER": f"t=1700000000,v1={sig_old}",
            "PAYMOS_WEBHOOK_SECRET": f"{new_secret},{old_secret}",
        },
        clock=lambda: 1700000100.0,
    )
    assert code1 == 0
    assert summary1["matched_secret_index"] == 1
    assert summary1["event_type"] == "invoice.paid_late"

    # Rotation via webhook-secret-previous-env
    code2, summary2, _ = pb.execute_plugin(
        {
            "BUILDKITE_PLUGIN_PAYMOS_ACTION": "verify-webhook",
            "BUILDKITE_PLUGIN_PAYMOS_PAYLOAD_FILE": str(payload_file),
            "BUILDKITE_PLUGIN_PAYMOS_SIGNATURE_HEADER": f"t=1700000000,v1={sig_old}",
            "BUILDKITE_PLUGIN_PAYMOS_WEBHOOK_SECRET_ENV": "PRIMARY_WH",
            "BUILDKITE_PLUGIN_PAYMOS_WEBHOOK_SECRET_PREVIOUS_ENV": "PREV_WH",
            "PRIMARY_WH": new_secret,
            "PREV_WH": old_secret,
        },
        clock=lambda: 1700000100.0,
    )
    assert code2 == 0
    assert summary2["matched_secret_index"] == 1


@pytest.mark.parametrize(
    "bad_header",
    [
        "",
        "v1=" + "a" * 64,
        "t=1700000000",
        "t=1700000000,t=1700000000,v1=" + "a" * 64,
        "t=01700000000,v1=" + "a" * 64,
        "t=0,v1=" + "a" * 64,
        "t=-1700000000,v1=" + "a" * 64,
        "t=1700000000,v1=" + "A" * 64,  # uppercase hex strictly rejected
        "t=1700000000,v1=" + "a" * 63,
        "t=1700000000,v1=" + "a" * 65,
        "t=1700000000,v1=" + "g" * 64,
        "t = 1700000000,v1=" + "a" * 64,
        "t=1700000000,,v1=" + "a" * 64,
        "t=1700000000,v1=" + "a" * 64 + "\r\nX-Injected: 1",
        "t=1700000000,foo=bar,v1=" + "a" * 64,
        "t=1700000000," + ",".join(["v1=" + "a" * 64] * 17),
    ],
)
def test_verify_webhook_rejects_malformed_headers(bad_header: str) -> None:
    raw = b'{"event_id":"evt_1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1"}}'
    with pytest.raises(pb.WebhookVerificationError) as exc_info:
        pb.verify_webhook_bytes(
            raw_body=raw,
            signature_header=bad_header,
            secrets_list=["whsec_test"],
            now_seconds=1700000000,
        )
    assert exc_info.value.code == "malformed_header"


def test_verify_webhook_accepts_forward_compatible_v2_alongside_v1() -> None:
    raw = b'{"event_id":"evt_v2_hdr","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1"}}'
    sig = pb.sign_webhook_payload("whsec_test", 1700000000, raw)
    hdr = f"t=1700000000,v1={sig},v2=deadbeef"
    res = pb.verify_webhook_bytes(
        raw_body=raw, signature_header=hdr, secrets_list=["whsec_test"], now_seconds=1700000000
    )
    assert res.event_id == "evt_v2_hdr"


def test_verify_webhook_replay_window_past_future_and_ignore() -> None:
    raw = b'{"event_id":"evt_ts","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1"}}'
    sig = pb.sign_webhook_payload("whsec_test", 1700000000, raw)
    hdr = f"t=1700000000,v1={sig}"

    # Boundary pass
    pb.verify_webhook_bytes(raw_body=raw, signature_header=hdr, secrets_list=["whsec_test"], tolerance_seconds=300, now_seconds=1700000300)

    # Past replay fail
    with pytest.raises(pb.WebhookVerificationError) as past_err:
        pb.verify_webhook_bytes(raw_body=raw, signature_header=hdr, secrets_list=["whsec_test"], tolerance_seconds=300, now_seconds=1700000301)
    assert past_err.value.code == "timestamp_skew"

    # Future skew fail
    with pytest.raises(pb.WebhookVerificationError) as future_err:
        pb.verify_webhook_bytes(raw_body=raw, signature_header=hdr, secrets_list=["whsec_test"], tolerance_seconds=300, now_seconds=1699999699)
    assert future_err.value.code == "timestamp_skew"

    # ignore_timestamp=True passes
    res = pb.verify_webhook_bytes(
        raw_body=raw, signature_header=hdr, secrets_list=["whsec_test"], ignore_timestamp=True, now_seconds=1900000000
    )
    assert res.timestamp_checked is False


def test_verify_webhook_rejects_oversized_empty_and_directory_files(tmp_path: Path) -> None:
    big = tmp_path / "big.json"
    big.write_bytes(b"{" + b" " * 2048 + b"}")
    with pytest.raises(pb.WebhookVerificationError) as big_err:
        pb.read_bounded_regular_file(str(big), max_bytes=1024)
    assert big_err.value.code == "payload_too_large"

    empty = tmp_path / "empty.json"
    empty.write_bytes(b"")
    with pytest.raises(pb.WebhookVerificationError) as empty_err:
        pb.read_bounded_regular_file(str(empty), max_bytes=1024)
    assert empty_err.value.code == "empty_payload"

    with pytest.raises(pb.WebhookVerificationError) as dir_err:
        pb.read_bounded_regular_file(str(tmp_path), max_bytes=1024)
    assert dir_err.value.code == "invalid_payload_file"


@pytest.mark.parametrize(
    ("raw_payload", "expected_code"),
    [
        # Deeply nested JSON bomb (exceeds MAX_JSON_DEPTH=32 without RecursionError)
        (b'{"a":' * 500 + b"1" + b"}" * 500, "json_depth_exceeded"),
        # Prototype pollution keys
        (b'{"event_id":"evt_1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1","__proto__":{"polluted":true}}}', "prototype_pollution_key"),
        (b'{"event_id":"evt_1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1","constructor":{}}}', "prototype_pollution_key"),
        (b'{"event_id":"evt_1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1","prototype":{}}}', "prototype_pollution_key"),
        # Duplicate JSON key
        (b'{"event_id":"evt_1","event_id":"evt_2","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1"}}', "duplicate_json_key"),
        # Lone UTF-16 surrogate in value and key
        (b'{"event_id":"evt_1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_\\uD800"}}', "invalid_utf8"),
        (b'{"event_id":"evt_1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1","\\uDC00":"x"}}', "invalid_utf8"),
        # Non-finite JSON constant NaN
        (b'{"event_id":"evt_1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1","x":NaN}}', "invalid_json"),
        # UTF-8 BOM
        (b'\xef\xbb\xbf{"event_id":"evt_1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1"}}', "invalid_json"),
        # Invalid raw UTF-8
        (b'{"event_id":"evt_1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"\xff"}}', "invalid_utf8"),
        # Unknown non-canonical event type
        (b'{"event_id":"evt_1","event_type":"invoice.invented","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1"}}', "unknown_event_type"),
    ],
)
def test_verify_webhook_rejects_hostile_json_payloads(raw_payload: bytes, expected_code: str) -> None:
    sig = pb.sign_webhook_payload("whsec_test", 1700000000, raw_payload)
    with pytest.raises(pb.PayloadValidationError) as exc_info:
        pb.verify_webhook_bytes(
            raw_body=raw_payload,
            signature_header=f"t=1700000000,v1={sig}",
            secrets_list=["whsec_test"],
            now_seconds=1700000000,
        )
    assert exc_info.value.code == expected_code


def test_verify_webhook_all_18_canonical_events_accepted() -> None:
    for idx, event_type in enumerate(pb.CANONICAL_WEBHOOK_EVENTS):
        if event_type.startswith("invoice."):
            data = {"invoice_id": f"inv_{idx}"}
        elif event_type.startswith("withdrawal."):
            data = {"withdrawal_id": f"wdr_{idx}"}
        else:
            data = {"id": f"pcd_{idx}"}
        raw = json.dumps(
            {
                "event_id": f"evt_all_{idx}",
                "event_type": event_type,
                "version": 1,
                "occurred_at": 1700000000,
                "data": data,
            },
            separators=(",", ":"),
        ).encode("utf-8")
        sig = pb.sign_webhook_payload("whsec_canon", 1700000000, raw)
        res = pb.verify_webhook_bytes(
            raw_body=raw,
            signature_header=f"t=1700000000,v1={sig}",
            secrets_list=["whsec_canon"],
            expected_event_type=event_type,
            now_seconds=1700000000,
        )
        assert res.event_type == event_type


def test_rejects_plaintext_secret_config_and_raw_credentials_in_env_name(tmp_path: Path) -> None:
    code, summary, _ = pb.execute_plugin(
        {
            "BUILDKITE_PLUGIN_PAYMOS_ACTION": "verify-webhook",
            "BUILDKITE_PLUGIN_PAYMOS_WEBHOOK_SECRET": "whsec_should_never_be_in_pipeline_yml",
        }
    )
    assert code == 2
    assert summary["code"] == "configuration_error"
    assert "whsec_should_never_be_in_pipeline_yml" not in summary["detail"]

    payload = tmp_path / "evt.json"
    payload.write_bytes(b'{"event_id":"evt_1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1"}}')

    code2, summary2, _ = pb.execute_plugin(
        {
            "BUILDKITE_PLUGIN_PAYMOS_ACTION": "verify-webhook",
            "BUILDKITE_PLUGIN_PAYMOS_PAYLOAD_FILE": str(payload),
            "BUILDKITE_PLUGIN_PAYMOS_SIGNATURE_HEADER": "t=1700000000,v1=" + "a" * 64,
            "BUILDKITE_PLUGIN_PAYMOS_WEBHOOK_SECRET_ENV": "whsec_raw_mistake_12345",
        }
    )
    assert code2 == 2
    assert "whsec_raw_mistake_12345" not in summary2["detail"]


def test_webhook_secret_rejects_api_keys_and_bare_prefix() -> None:
    for bad in ("pk_test_123", "pk_live_123", "rk_test_123", "sk_test_123", "whsec_", " whsec_abc "):
        with pytest.raises(pb.ConfigurationError):
            pb.validate_webhook_secret(bad)


# ---------------------------------------------------------------------------
# 5. check-time Action (Real Ephemeral Mock HTTP Server)
# ---------------------------------------------------------------------------

def test_check_time_pass_retry_and_clock_skew_fail() -> None:
    state: Dict[str, Any] = {"calls": 0, "server_time": 1700000005, "fail_first": True, "auth_headers": []}

    class TimeHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            state["calls"] += 1
            state["auth_headers"].append(self.headers.get("Authorization"))
            if self.path != "/v1/time":
                self.send_response(404)
                self.end_headers()
                return
            if state["fail_first"] and state["calls"] == 1:
                self.send_response(503)
                self.end_headers()
                self.wfile.write(b'{"title":"Unavailable","status":503}')
                return
            body = json.dumps({"server_time": state["server_time"]}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, fmt: str, *args: Any) -> None:
            return

    server, base_url = _start_mock_server(TimeHandler)
    try:
        # Passes after retrying transient 503; zero Authorization header sent!
        code, summary, _ = pb.execute_plugin(
            {
                "BUILDKITE_PLUGIN_PAYMOS_ACTION": "check-time",
                "BUILDKITE_PLUGIN_PAYMOS_API_BASE_URL": base_url,
                "BUILDKITE_PLUGIN_PAYMOS_ALLOW_INSECURE_LOCALHOST": "true",
                "BUILDKITE_PLUGIN_PAYMOS_MAX_CLOCK_SKEW_SECONDS": "10",
            },
            clock=lambda: 1700000000.0,
            sleep=lambda _: None,
        )
        assert code == 0
        assert summary["ok"] is True
        assert summary["skew_seconds"] == 5
        assert state["calls"] == 2
        assert state["auth_headers"] == [None, None]

        # Fails when agent clock skew exceeds threshold
        state["fail_first"] = False
        state["server_time"] = 1700000500
        code_fail, summary_fail, _ = pb.execute_plugin(
            {
                "BUILDKITE_PLUGIN_PAYMOS_ACTION": "check-time",
                "BUILDKITE_PLUGIN_PAYMOS_API_BASE_URL": base_url,
                "BUILDKITE_PLUGIN_PAYMOS_ALLOW_INSECURE_LOCALHOST": "true",
                "BUILDKITE_PLUGIN_PAYMOS_MAX_CLOCK_SKEW_SECONDS": "60",
            },
            clock=lambda: 1700000000.0,
            sleep=lambda _: None,
        )
        assert code_fail == 1
        assert summary_fail["code"] == "clock_skew_exceeded"
    finally:
        server.shutdown()
        server.server_close()


# ---------------------------------------------------------------------------
# 6. sandbox-smoke Action (Strict Sandbox Guard + Mock Server + Annotations)
# ---------------------------------------------------------------------------

@pytest.mark.parametrize(
    ("api_key", "api_secret", "expected_code"),
    [
        ("pk_live_abc123", "sk_test_abc123", "live_key_refused"),
        ("pk_test_abc123", "sk_live_abc123", "live_secret_refused"),
        ("rk_test_abc123", "sk_test_abc123", "payout_key_refused"),
        ("rk_live_abc123", "sk_live_abc123", "payout_key_refused"),
        ("pk_test_", "sk_test_abc123", "invalid_sandbox_key"),
        ("pk_test_abc123", "sk_test_", "invalid_sandbox_secret"),
        ("invalid_key_123", "sk_test_abc123", "invalid_sandbox_key"),
    ],
)
def test_sandbox_smoke_strictly_refuses_non_sandbox_credentials(
    api_key: str,
    api_secret: str,
    expected_code: str,
) -> None:
    network_called = False

    def _forbidden_transport(*args: Any, **kwargs: Any) -> pb.HttpResponse:
        nonlocal network_called
        network_called = True
        raise AssertionError("Transport must never be called when credentials are refused!")

    code, summary, _ = pb.execute_plugin(
        {
            "BUILDKITE_PLUGIN_PAYMOS_ACTION": "sandbox-smoke",
            "BUILDKITE_PLUGIN_PAYMOS_PROJECT_ID": "prj_test1",
            "PAYMOS_API_KEY": api_key,
            "PAYMOS_API_SECRET": api_secret,
        },
        transport=_forbidden_transport,
    )
    assert code == 1
    assert summary["code"] == expected_code
    assert network_called is False
    assert api_key not in summary["detail"]
    assert api_secret not in summary["detail"]


def test_sandbox_smoke_full_e2e_with_hmac_verification_and_annotation() -> None:
    api_key = "pk_test_smoke_key_001"
    api_secret = "sk_test_smoke_secret_999"
    recorded_calls: List[Tuple[str, str, Optional[Dict[str, Any]]]] = []
    invoice_store: Dict[str, Dict[str, Any]] = {}

    class SandboxApiHandler(BaseHTTPRequestHandler):
        def _verify_hmac(self, body_bytes: bytes) -> bool:
            ts = self.headers.get("X-Request-Timestamp", "")
            auth = self.headers.get("Authorization", "")
            expected = pb.authorization_header(
                api_key,
                api_secret,
                ts,
                self.command,
                self.path,
                "",
                body_bytes,
            )
            return ts.isdigit() and auth == expected

        def _send_json(self, status: int, data: Dict[str, Any]) -> None:
            raw = json.dumps(data, separators=(",", ":")).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length", "0"))
            body_bytes = self.rfile.read(length) if length > 0 else b""
            if not self._verify_hmac(body_bytes):
                self._send_json(401, {"code": "invalid_signature", "detail": "HMAC verification failed."})
                return
            payload = json.loads(body_bytes.decode("utf-8")) if body_bytes else {}
            recorded_calls.append(("POST", self.path, payload))

            if self.path == "/v1/invoices":
                # Fiat USD must NOT carry network on create!
                if payload["currency"] == "USD":
                    assert "network" not in payload
                inv_id = "inv_smoke123"
                invoice_store[inv_id] = {
                    "invoice_id": inv_id,
                    "project_id": payload["project_id"],
                    "status": "awaiting_client",
                    "is_final": False,
                    "is_test": True,
                    "payment_url": f"https://pay.paymos.io/i/{inv_id}",
                    "order": {
                        "external_id": payload["external_order_id"],
                        "amount": payload["amount"],
                        "currency": payload["currency"],
                    },
                    "created_at": 1700000000,
                    "updated_at": 1700000000,
                }
                self._send_json(201, invoice_store[inv_id])
                return

            if self.path == "/v1/invoices/inv_smoke123/confirm-payment":
                inv = invoice_store["inv_smoke123"]
                inv["status"] = "awaiting_payment"
                inv["payment"] = {
                    "currency": payload["currency"],
                    "network": payload["network"],
                    "chain_id": 728126428,
                    "expected": "10.00",
                }
                self._send_json(200, inv)
                return

            if self.path == "/v1/sandbox/invoices/inv_smoke123/simulate-payment":
                inv = invoice_store["inv_smoke123"]
                stage = payload["stage"]
                inv["status"] = "paid" if stage == "paid" else "cancelled"
                inv["is_final"] = True
                self._send_json(200, inv)
                return

            self._send_json(404, {"code": "not_found", "detail": "Route not found."})

        def do_GET(self) -> None:  # noqa: N802
            if not self._verify_hmac(b""):
                self._send_json(401, {"code": "invalid_signature", "detail": "HMAC verification failed."})
                return
            recorded_calls.append(("GET", self.path, None))
            if self.path == "/v1/invoices/inv_smoke123":
                self._send_json(200, invoice_store["inv_smoke123"])
                return
            self._send_json(404, {"code": "not_found", "detail": "Invoice not found."})

        def log_message(self, fmt: str, *args: Any) -> None:
            return

    annotations: List[Dict[str, Any]] = []

    def _fake_run(cmd: List[str], **kwargs: Any) -> Any:
        annotations.append({"cmd": cmd, "input": kwargs.get("input", "")})
        return subprocess.CompletedProcess(cmd, 0, "", "")

    server, base_url = _start_mock_server(SandboxApiHandler)
    try:
        out_buf = io.StringIO()
        err_buf = io.StringIO()
        exit_code = pb.main(
            [],
            {
                "BUILDKITE_PLUGIN_PAYMOS_ACTION": "sandbox-smoke",
                "BUILDKITE_PLUGIN_PAYMOS_API_BASE_URL": base_url,
                "BUILDKITE_PLUGIN_PAYMOS_ALLOW_INSECURE_LOCALHOST": "true",
                "BUILDKITE_PLUGIN_PAYMOS_PROJECT_ID": "prj_sandbox1",
                "BUILDKITE_PLUGIN_PAYMOS_AMOUNT": "10.00",
                "BUILDKITE_PLUGIN_PAYMOS_CURRENCY": "USD",
                "BUILDKITE_PLUGIN_PAYMOS_TOKEN": "USDT",
                "BUILDKITE_PLUGIN_PAYMOS_NETWORK": "TRC20",
                "BUILDKITE_PLUGIN_PAYMOS_EXTERNAL_ORDER_ID": f"order-[inject](evil)-{api_secret}",
                "BUILDKITE_PLUGIN_PAYMOS_SIMULATE_PAYMENT": "true",
                "BUILDKITE_PLUGIN_PAYMOS_SIMULATE_STAGE": "paid",
                "BUILDKITE_PLUGIN_PAYMOS_ANNOTATE": "true",
                "BUILDKITE_PLUGIN_PAYMOS_ANNOTATION_CONTEXT": "paymos-smoke",
                "BUILDKITE_PLUGIN_PAYMOS_JSON_OUTPUT": "true",
                "PAYMOS_API_KEY": api_key,
                "PAYMOS_API_SECRET": api_secret,
            },
            stdout=out_buf,
            stderr=err_buf,
            clock=lambda: 1700000000.0,
            sleep=lambda _: None,
            which_fn=lambda name: "/usr/bin/buildkite-agent" if name == "buildkite-agent" else None,
            run_fn=_fake_run,
        )
        assert exit_code == 0, err_buf.getvalue()
        assert [c[:2] for c in recorded_calls] == [
            ("POST", "/v1/invoices"),
            ("POST", "/v1/invoices/inv_smoke123/confirm-payment"),
            ("POST", "/v1/sandbox/invoices/inv_smoke123/simulate-payment"),
            ("GET", "/v1/invoices/inv_smoke123"),
        ]
        # Secrets must NEVER appear in stdout, stderr, or Buildkite annotation!
        assert api_key not in out_buf.getvalue() + err_buf.getvalue()
        assert api_secret not in out_buf.getvalue() + err_buf.getvalue()
        assert len(annotations) == 1
        ann_cmd = annotations[0]["cmd"]
        ann_md = annotations[0]["input"]
        assert ann_cmd == [
            "/usr/bin/buildkite-agent",
            "annotate",
            "--style",
            "success",
            "--context=paymos-smoke",
        ]
        assert api_key not in ann_md
        assert api_secret not in ann_md
        assert "[REDACTED]" in ann_md
        assert "``order-[inject](evil)-[REDACTED]``" in ann_md or "`order-[inject](evil)-[REDACTED]`" in ann_md
        assert "[Open invoice](https://pay.paymos.io/i/inv_smoke123)" in ann_md
    finally:
        server.shutdown()
        server.server_close()


def test_sandbox_smoke_aborts_if_server_returns_non_test_invoice() -> None:
    def _evil_transport(*args: Any, **kwargs: Any) -> pb.HttpResponse:
        body = json.dumps(
            {
                "invoice_id": "inv_live_oops",
                "project_id": "prj_1",
                "status": "awaiting_client",
                "is_final": False,
                "is_test": False,
            }
        ).encode("utf-8")
        return pb.HttpResponse(status=201, body=body, headers={})

    code, summary, _ = pb.execute_plugin(
        {
            "BUILDKITE_PLUGIN_PAYMOS_ACTION": "sandbox-smoke",
            "BUILDKITE_PLUGIN_PAYMOS_PROJECT_ID": "prj_1",
            "PAYMOS_API_KEY": "pk_test_abc",
            "PAYMOS_API_SECRET": "sk_test_xyz",
        },
        transport=_evil_transport,
    )
    assert code == 1
    assert summary["code"] == "non_sandbox_invoice"


def test_sandbox_smoke_rejects_tron_alias_and_wgt_prefix() -> None:
    with pytest.raises(pb.ConfigurationError) as tron_err:
        pb._validate_network("tron")
    assert "TRC20" in str(tron_err.value)

    with pytest.raises(pb.ConfigurationError):
        pb._validate_external_order_id("wgt_reserved_1", {}, lambda: 1700000000.0)


# ---------------------------------------------------------------------------
# 7. Anti-SSRF, Redirect Blocking, TLS & Slowloris Hardening
# ---------------------------------------------------------------------------

@pytest.mark.parametrize(
    ("bad_url", "allow_local"),
    [
        ("http://api.paymos.io", False),
        ("http://api.paymos.io", True),
        ("http://127.0.0.1:8080", False),
        ("http://localhost:8080", False),
        ("http://169.254.169.254", False),
        ("http://169.254.169.254", True),
        ("https://169.254.169.254", False),
        ("https://169.254.169.254", True),
        ("https://10.0.0.1", False),
        ("https://172.16.0.1", False),
        ("https://192.168.1.1", False),
        ("https://100.64.0.1", False),
        ("https://0.0.0.0", False),
        ("https://[::1]", False),
        ("https://[::ffff:127.0.0.1]", False),
        ("https://[::ffff:169.254.169.254]", True),
        ("https://[64:ff9b::169.254.169.254]", False),
        ("https://localhost", False),
        ("https://metadata.google.internal", False),
        ("https://user:pass@api.paymos.io", False),
        ("https://api.paymos.io/extra", False),
        ("https://api.paymos.io?a=1", False),
        ("ftp://api.paymos.io", False),
    ],
)
def test_validate_base_url_blocks_ssrf_and_invalid_origins(bad_url: str, allow_local: bool) -> None:
    with pytest.raises(pb.PluginError):
        pb.validate_base_url(bad_url, allow_insecure_localhost=allow_local)


def test_validate_base_url_forbids_insecure_localhost_with_live_key() -> None:
    with pytest.raises(pb.SecurityError):
        pb.validate_base_url(
            "http://127.0.0.1:8080",
            allow_insecure_localhost=True,
            api_key="pk_live_abc",
        )


def test_redirect_is_blocked_and_never_forwards_authorization() -> None:
    received_on_target: List[Optional[str]] = []

    class RedirectHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            if self.path == "/v1/time":
                self.send_response(302)
                self.send_header("Location", "/leaked")
                self.end_headers()
                return
            received_on_target.append(self.headers.get("Authorization"))
            self.send_response(200)
            self.end_headers()

        def log_message(self, fmt: str, *args: Any) -> None:
            return

    server, base_url = _start_mock_server(RedirectHandler)
    try:
        code, summary, _ = pb.execute_plugin(
            {
                "BUILDKITE_PLUGIN_PAYMOS_ACTION": "check-time",
                "BUILDKITE_PLUGIN_PAYMOS_API_BASE_URL": base_url,
                "BUILDKITE_PLUGIN_PAYMOS_ALLOW_INSECURE_LOCALHOST": "true",
            }
        )
        assert code == 1
        assert summary["code"] == "redirect_blocked"
        assert received_on_target == []
    finally:
        server.shutdown()
        server.server_close()


def test_read_bounded_stream_enforces_size_and_content_length_caps() -> None:
    with pytest.raises(pb.ApiRequestError) as cl_err:
        pb.read_bounded_stream(io.BytesIO(b"ok"), max_bytes=16, content_length_header="999999")
    assert cl_err.value.code == "response_too_large"

    with pytest.raises(pb.ApiRequestError) as body_err:
        pb.read_bounded_stream(io.BytesIO(b"x" * 100), max_bytes=64)
    assert body_err.value.code == "response_too_large"

    class SlowStream:
        def __init__(self) -> None:
            self.calls = 0

        def read1(self, n: int) -> bytes:
            self.calls += 1
            time.sleep(0.05)
            return b"a"

    orig_monotonic = pb.time.monotonic
    ticks = iter([0.0, 0.5, 2.5])
    pb.time.monotonic = lambda: next(ticks, 5.0)  # type: ignore[assignment]
    try:
        with pytest.raises(pb.ApiRequestError) as slow_err:
            pb.read_bounded_stream(SlowStream(), max_bytes=1024, total_timeout=1.0)
        assert slow_err.value.code == "response_timeout"
    finally:
        pb.time.monotonic = orig_monotonic  # type: ignore[assignment]


# ---------------------------------------------------------------------------
# 8. Hardened Secret Redactor Tests
# ---------------------------------------------------------------------------

def test_redact_secrets_scrubs_raw_obfuscated_and_control_chars() -> None:
    raw_secret = "sk_test_SuperSecretValue987"
    samples = [
        f"key=pk_live_abc12345 secret={raw_secret} payout=rk_live_999 wh=whsec_tok999",
        r'{"escaped":"\u0073\u006b_test_SuperSecretValue987","slash":"pk_test_foo\/bar"}',
        "url=https://example.com/?api_key=abc&x=sk%5Ftest%5FSuperSecretValue987",
        "Authorization: HMAC-SHA256 pk_test_key:AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=",
        "X-Webhook-Signature: t=1700000000,v1=8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b",
        "\x1b[31mALERT\x1b[0m line1\r\nforged_line",
    ]
    for sample in samples:
        scrubbed = pb.redact_secrets(sample, extra_secrets=[raw_secret])
        assert "pk_live_abc12345" not in scrubbed
        assert "SuperSecretValue987" not in scrubbed
        assert "rk_live_999" not in scrubbed
        assert "whsec_tok999" not in scrubbed
        assert "pk_test_foo" not in scrubbed
        assert "AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=" not in scrubbed
        assert "8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b" not in scrubbed
        assert "\x1b" not in scrubbed
        assert "\r" not in scrubbed
        assert "\n" not in scrubbed


# ---------------------------------------------------------------------------
# 9. Additional Edge Cases (Create-Only Crypto, Cancel Stage, Error Scrubbing, CLI Guard)
# ---------------------------------------------------------------------------

def test_sandbox_smoke_crypto_create_only_and_project_id_env() -> None:
    calls: List[Tuple[str, str, Optional[Dict[str, Any]]]] = []

    def _mock_transport(
        method: str,
        url: str,
        headers: Dict[str, str],
        body: Optional[bytes],
        timeout: float,
        allow_local: bool,
    ) -> pb.HttpResponse:
        path = url.split("https://api.paymos.io", 1)[1]
        payload = json.loads(body.decode("utf-8")) if body else None
        calls.append((method, path, payload))
        if method == "POST" and path == "/v1/invoices":
            assert payload is not None
            assert payload["currency"] == "USDT"
            assert payload["network"] == "TRC20"
            assert payload["project_id"] == "prj_from_env"
            return pb.HttpResponse(
                201,
                json.dumps(
                    {
                        "invoice_id": "inv_crypto1",
                        "project_id": "prj_from_env",
                        "status": "awaiting_client",
                        "is_final": False,
                        "is_test": True,
                        "payment_url": "https://pay.paymos.io/i/inv_crypto1",
                    }
                ).encode("utf-8"),
                {},
            )
        if method == "GET" and path == "/v1/invoices/inv_crypto1":
            return pb.HttpResponse(
                200,
                json.dumps(
                    {
                        "invoice_id": "inv_crypto1",
                        "project_id": "prj_from_env",
                        "status": "awaiting_client",
                        "is_final": False,
                        "is_test": True,
                        "payment_url": "https://pay.paymos.io/i/inv_crypto1",
                    }
                ).encode("utf-8"),
                {},
            )
        raise AssertionError(f"Unexpected call: {method} {path}")

    code, summary, _ = pb.execute_plugin(
        {
            "BUILDKITE_PLUGIN_PAYMOS_ACTION": "sandbox-smoke",
            "BUILDKITE_PLUGIN_PAYMOS_CURRENCY": "USDT",
            "BUILDKITE_PLUGIN_PAYMOS_NETWORK": "TRC20",
            "BUILDKITE_PLUGIN_PAYMOS_AMOUNT": "25.50",
            "BUILDKITE_PLUGIN_PAYMOS_SIMULATE_PAYMENT": "false",
            "PAYMOS_API_KEY": "pk_test_crypto_1",
            "PAYMOS_API_SECRET": "sk_test_crypto_1",
            "PAYMOS_PROJECT_ID": "prj_from_env",
        },
        transport=_mock_transport,  # type: ignore[arg-type]
    )
    assert code == 0
    assert summary["status"] == "awaiting_client"
    assert summary["simulated"] is False
    assert [c[:2] for c in calls] == [("POST", "/v1/invoices"), ("GET", "/v1/invoices/inv_crypto1")]


def test_sandbox_smoke_cancel_stage_skips_confirm_payment() -> None:
    calls: List[Tuple[str, str]] = []

    def _mock_transport(
        method: str,
        url: str,
        headers: Dict[str, str],
        body: Optional[bytes],
        timeout: float,
        allow_local: bool,
    ) -> pb.HttpResponse:
        path = url.split("https://api.paymos.io", 1)[1]
        calls.append((method, path))
        status = "cancelled" if "simulate-payment" in path or method == "GET" else "awaiting_client"
        return pb.HttpResponse(
            200,
            json.dumps(
                {
                    "invoice_id": "inv_cancel1",
                    "project_id": "prj_1",
                    "status": status,
                    "is_final": status == "cancelled",
                    "is_test": True,
                }
            ).encode("utf-8"),
            {},
        )

    code, summary, _ = pb.execute_plugin(
        {
            "BUILDKITE_PLUGIN_PAYMOS_ACTION": "sandbox-smoke",
            "BUILDKITE_PLUGIN_PAYMOS_PROJECT_ID": "prj_1",
            "BUILDKITE_PLUGIN_PAYMOS_SIMULATE_PAYMENT": "true",
            "BUILDKITE_PLUGIN_PAYMOS_SIMULATE_STAGE": "cancel",
            "PAYMOS_API_KEY": "pk_test_cancel_1",
            "PAYMOS_API_SECRET": "sk_test_cancel_1",
        },
        transport=_mock_transport,  # type: ignore[arg-type]
    )
    assert code == 0
    assert summary["status"] == "cancelled"
    assert calls == [
        ("POST", "/v1/invoices"),
        ("POST", "/v1/sandbox/invoices/inv_cancel1/simulate-payment"),
        ("GET", "/v1/invoices/inv_cancel1"),
    ]


def test_api_error_body_secrets_are_scrubbed_in_stderr_and_annotation() -> None:
    leaked_secret = "sk_test_echoed_by_upstream_999"
    annotations: List[str] = []

    def _mock_transport(*args: Any, **kwargs: Any) -> pb.HttpResponse:
        body = json.dumps(
            {
                "code": "validation_failed",
                "detail": f"Upstream echoed {leaked_secret} and pk_test_echoed_key",
            }
        ).encode("utf-8")
        return pb.HttpResponse(400, body, {})

    def _fake_run(cmd: List[str], **kwargs: Any) -> Any:
        annotations.append(kwargs.get("input", ""))
        return subprocess.CompletedProcess(cmd, 0, "", "")

    err_buf = io.StringIO()
    exit_code = pb.main(
        [],
        {
            "BUILDKITE_PLUGIN_PAYMOS_ACTION": "sandbox-smoke",
            "BUILDKITE_PLUGIN_PAYMOS_PROJECT_ID": "prj_1",
            "BUILDKITE_PLUGIN_PAYMOS_ANNOTATE": "true",
            "PAYMOS_API_KEY": "pk_test_echoed_key",
            "PAYMOS_API_SECRET": leaked_secret,
        },
        stdout=io.StringIO(),
        stderr=err_buf,
        transport=_mock_transport,
        which_fn=lambda _: "/usr/bin/buildkite-agent",
        run_fn=_fake_run,
    )
    assert exit_code == 1
    assert leaked_secret not in err_buf.getvalue()
    assert "pk_test_echoed_key" not in err_buf.getvalue()
    assert len(annotations) == 1
    assert leaked_secret not in annotations[0]
    assert "pk_test_echoed_key" not in annotations[0]


def test_config_hygiene_cli_args_and_annotation_context_injection(tmp_path: Path) -> None:
    # Reject unknown CLI arguments (prevents secrets passed via argv)
    err = io.StringIO()
    assert pb.main(["--secret", "whsec_abc"], {}, stdout=io.StringIO(), stderr=err) == 2

    # Reject unknown BUILDKITE_PLUGIN_PAYMOS_* keys
    code, summary, _ = pb.execute_plugin(
        {
            "BUILDKITE_PLUGIN_PAYMOS_ACTION": "check-time",
            "BUILDKITE_PLUGIN_PAYMOS_UNKNOWN_PROP": "1",
        }
    )
    assert code == 2
    assert summary["code"] == "configuration_error"

    # Reject annotation-context CLI flag injection
    code2, summary2, _ = pb.execute_plugin(
        {
            "BUILDKITE_PLUGIN_PAYMOS_ACTION": "check-time",
            "BUILDKITE_PLUGIN_PAYMOS_ANNOTATION_CONTEXT": "--style=evil",
        }
    )
    assert code2 == 2
    assert summary2["code"] == "configuration_error"

    # Reject both signature-header and signature-header-env simultaneously
    payload = tmp_path / "p.json"
    payload.write_bytes(b'{"event_id":"evt_1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1"}}')
    code3, _, _ = pb.execute_plugin(
        {
            "BUILDKITE_PLUGIN_PAYMOS_ACTION": "verify-webhook",
            "BUILDKITE_PLUGIN_PAYMOS_PAYLOAD_FILE": str(payload),
            "BUILDKITE_PLUGIN_PAYMOS_SIGNATURE_HEADER": "t=1700000000,v1=" + "a" * 64,
            "BUILDKITE_PLUGIN_PAYMOS_SIGNATURE_HEADER_ENV": "SIG_ENV",
            "SIG_ENV": "t=1700000000,v1=" + "a" * 64,
            "PAYMOS_WEBHOOK_SECRET": "whsec_test",
        }
    )
    assert code3 == 2

    # Non-canonical event allowed ONLY when require-canonical-event-type is false
    custom_raw = b'{"event_id":"evt_c1","event_type":"custom.future_event","version":1,"occurred_at":1700000000,"data":{"id":"x"}}'
    sig = pb.sign_webhook_payload("whsec_test", 1700000000, custom_raw)
    res = pb.verify_webhook_bytes(
        raw_body=custom_raw,
        signature_header=f"t=1700000000,v1={sig}",
        secrets_list=["whsec_test"],
        require_canonical_event_type=False,
        now_seconds=1700000000,
    )
    assert res.event_type == "custom.future_event"


# ---------------------------------------------------------------------------
# 10. Round-1 Hostile Audit Regression Tests (CRITICAL/HIGH/MEDIUM/LOW)
# ---------------------------------------------------------------------------

def test_high2_redact_lone_surrogate_and_strict_sandbox_credential_chars() -> None:
    # Must NOT raise UnicodeEncodeError when extra_secrets contains surrogateescape lone surrogate
    surrogate_secret = "sk_test_bad\udc80secret"
    scrubbed = pb.redact_secrets(f"leaked={surrogate_secret}", extra_secrets=[surrogate_secret])
    assert "\udc80" not in scrubbed
    assert "[REDACTED]" in scrubbed

    # Reject spaces, control chars, non-ASCII, surrogates, and ':' in api_key
    for bad_key in ("pk_test_a:b", "pk_test_a b", "pk_test_a\nb", "pk_test_\u00e9", "pk_test_\udc80"):
        with pytest.raises(pb.ConfigurationError):
            pb.validate_sandbox_credentials(bad_key, "sk_test_valid123")
    for bad_sec in ("sk_test_a b", "sk_test_a\nb", "sk_test_\u00e9", "sk_test_\udc80"):
        with pytest.raises(pb.ConfigurationError):
            pb.validate_sandbox_credentials("pk_test_valid123", bad_sec)


def test_high3_markdown_html_escape_code_span_breakout_and_url_hardening() -> None:
    # HTML escaping in _escape_md_cell
    escaped = pb._escape_md_cell('<script>alert("a&b")</script>[x](y)`z`|w')
    assert "<script>" not in escaped
    assert "&lt;script&gt;alert(&quot;a&amp;b&quot;)&lt;/script&gt;" in escaped
    assert "\\[x\\]" in escaped

    # CommonMark §6.1 backtick breakout prevention
    attack1 = "foo` [evil](https://evil.example) <img src=x>"
    span1 = pb._format_md_code_span(attack1)
    assert span1 == f"``{attack1}``"

    attack2 = "```<script>```"
    span2 = pb._format_md_code_span(attack2)
    assert span2 == f"```` {attack2} ````"

    # Annotation with malicious order_id uses safe CommonMark code span
    md = pb.format_annotation_markdown(
        {
            "ok": True,
            "action": "sandbox-smoke",
            "invoice_id": "inv_1",
            "status": "paid",
            "amount": "10.00",
            "currency": "USD",
            "external_order_id": attack1,
            "payment_url": "https://pay.paymos.io/i/inv_1)(evil",
        }
    )
    assert f"``{attack1}``" in md
    assert "Sandbox Checkout" not in md  # Malformed URL with ')' rejected!

    # _validate_safe_https_url rejects dangerous chars, userinfo, non-ASCII, and ValueError URLs
    for bad_url in (
        "https://pay.paymos.io/i/inv_1)",
        "https://pay.paymos.io/i/inv_(1)",
        "https://pay.paymos.io/i/inv_1<script>",
        'https://pay.paymos.io/i/inv_"1"',
        "https://pay.paymos.io/i/inv_'1'",
        "https://pay.paymos.io/i/inv_\\1",
        "https://pay.paymos.io/i/inv_`1`",
        "https://pay.paymos.io/i/inv 1",
        "https://pay.paymos.io/i/inv_\u00e9",
        "https://user:pass@pay.paymos.io/i/inv_1",
        "https://[invalid-ipv6",
        "https://pay.paymos.io:99999/i/inv_1",
        "http://pay.paymos.io/i/inv_1",
    ):
        assert pb._validate_safe_https_url(bad_url) is None
    assert pb._validate_safe_https_url("https://pay.paymos.io/i/inv_ok1") == "https://pay.paymos.io/i/inv_ok1"


def test_high4_pre_serialization_redaction_for_metacharacter_secrets() -> None:
    tricky_secret = 'sk_test_a[b]"c\\d`e|f'
    summary = {
        "ok": True,
        "action": "sandbox-smoke",
        "invoice_id": "inv_meta1",
        "status": "paid",
        "amount": "10.00",
        "currency": "USD",
        "external_order_id": f"order-{tricky_secret}-end",
    }

    # Markdown annotation scrubs BEFORE escaping so metacharacter secret is 100% redacted!
    md = pb.format_annotation_markdown(summary, extra_secrets=[tricky_secret])
    assert "sk_test_" not in md
    assert "a[b]" not in md
    assert "[REDACTED]" in md

    # JSON output in main() scrubs BEFORE json.dumps() so JSON-escaped quotes/backslashes never leak!
    def _mock_transport(method: str, url: str, headers: Dict[str, str], body: Optional[bytes], timeout: float, allow_local: bool) -> pb.HttpResponse:
        return pb.HttpResponse(
            200,
            json.dumps(
                {
                    "invoice_id": "inv_meta1",
                    "project_id": "prj_1",
                    "status": "awaiting_client",
                    "is_final": False,
                    "is_test": True,
                }
            ).encode("utf-8"),
            {},
        )

    out_buf = io.StringIO()
    rc = pb.main(
        [],
        {
            "BUILDKITE_PLUGIN_PAYMOS_ACTION": "sandbox-smoke",
            "BUILDKITE_PLUGIN_PAYMOS_PROJECT_ID": "prj_1",
            "BUILDKITE_PLUGIN_PAYMOS_EXTERNAL_ORDER_ID": f"ord-{tricky_secret}-x",
            "BUILDKITE_PLUGIN_PAYMOS_JSON_OUTPUT": "true",
            "PAYMOS_API_KEY": "pk_test_meta1",
            "PAYMOS_API_SECRET": tricky_secret,
        },
        stdout=out_buf,
        stderr=io.StringIO(),
        transport=_mock_transport,  # type: ignore[arg-type]
    )
    assert rc == 0
    raw_json = out_buf.getvalue()
    assert "sk_test_" not in raw_json
    assert 'a[b]' not in raw_json
    assert json.loads(raw_json)["external_order_id"] == "ord-[REDACTED]-x"


def test_high5_read_bounded_regular_file_refuses_symlinks_and_preserves_crlf_bytes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Exact raw bytes with CRLF preserved (requires O_BINARY on Windows!)
    raw_crlf = b'{"event_id":"evt_crlf","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1"}}\r\n'
    f = tmp_path / "crlf.json"
    f.write_bytes(raw_crlf)
    assert pb.read_bounded_regular_file(str(f), 1024) == raw_crlf

    # Symlink refusal: test real symlink when OS permits, plus deterministic ELOOP/lstat check
    link = tmp_path / "sym.json"
    created_symlink = False
    try:
        link.symlink_to(f)
        created_symlink = True
    except OSError:
        created_symlink = False

    if created_symlink:
        with pytest.raises(pb.WebhookVerificationError) as sym_err:
            pb.read_bounded_regular_file(str(link), 1024)
        assert sym_err.value.code == "invalid_payload_file"
    else:
        import errno as _errno

        # Deterministic simulation of O_NOFOLLOW ELOOP on POSIX
        monkeypatch.setattr(pb.os, "O_NOFOLLOW", 0x20000, raising=False)

        def _eloop_open(*args: Any, **kwargs: Any) -> int:
            raise OSError(_errno.ELOOP, "Too many levels of symbolic links")

        monkeypatch.setattr(pb.os, "open", _eloop_open)
        with pytest.raises(pb.WebhookVerificationError) as sym_err:
            pb.read_bounded_regular_file(str(f), 1024)
        assert sym_err.value.code == "invalid_payload_file"


@pytest.mark.parametrize(
    ("currency", "expected_token", "expected_network"),
    [
        ("USDC", "USDC", "ERC20"),
        ("USD1", "USD1", "ERC20"),
        ("DAI", "DAI", "ERC20"),
        ("XAUT", "XAUT", "ERC20"),
        ("USDT", "USDT", "TRC20"),
        ("USD", "USDT", "TRC20"),
    ],
)
def test_high6_sandbox_smoke_default_network_matches_asset_support(
    currency: str,
    expected_token: str,
    expected_network: str,
) -> None:
    confirm_payloads: List[Dict[str, Any]] = []

    def _mock_transport(
        method: str,
        url: str,
        headers: Dict[str, str],
        body: Optional[bytes],
        timeout: float,
        allow_local: bool,
    ) -> pb.HttpResponse:
        path = url.split("https://api.paymos.io", 1)[1]
        payload = json.loads(body.decode("utf-8")) if body else {}
        if path.endswith("/confirm-payment"):
            confirm_payloads.append(payload)
            return pb.HttpResponse(
                200,
                json.dumps(
                    {
                        "invoice_id": "inv_net1",
                        "project_id": "prj_1",
                        "status": "awaiting_payment",
                        "is_final": False,
                        "is_test": True,
                        "payment": {"currency": payload["currency"], "network": payload["network"]},
                    }
                ).encode("utf-8"),
                {},
            )
        status = "paid" if ("simulate-payment" in path or method == "GET") else "awaiting_client"
        return pb.HttpResponse(
            200,
            json.dumps(
                {
                    "invoice_id": "inv_net1",
                    "project_id": "prj_1",
                    "status": status,
                    "is_final": status == "paid",
                    "is_test": True,
                    "payment": {"currency": expected_token, "network": expected_network},
                }
            ).encode("utf-8"),
            {},
        )

    code, summary, _ = pb.execute_plugin(
        {
            "BUILDKITE_PLUGIN_PAYMOS_ACTION": "sandbox-smoke",
            "BUILDKITE_PLUGIN_PAYMOS_PROJECT_ID": "prj_1",
            "BUILDKITE_PLUGIN_PAYMOS_CURRENCY": currency,
            "BUILDKITE_PLUGIN_PAYMOS_SIMULATE_PAYMENT": "true",
            "PAYMOS_API_KEY": "pk_test_net1",
            "PAYMOS_API_SECRET": "sk_test_net1",
        },
        transport=_mock_transport,  # type: ignore[arg-type]
    )
    assert code == 0
    assert confirm_payloads == [{"currency": expected_token, "network": expected_network}]
    assert summary["payment_network"] == expected_network


def test_medium1_trailing_newline_smuggling_rejected_by_all_regexes() -> None:
    assert pb._ENV_NAME_RE.match("PAYMOS_KEY\n") is None
    assert pb._UNIX_TS_RE.match("1700000000\n") is None
    assert pb._LOWER_HEX_64_RE.match("a" * 64 + "\n") is None
    assert pb._FUTURE_VERSION_KEY_RE.match("v2\n") is None
    assert pb._LOWER_EVEN_HEX_RE.match("deadbeef\n") is None
    assert pb._PROJECT_ID_RE.match("prj_123\n") is None
    assert pb._INVOICE_ID_RE.match("inv_123\n") is None
    assert pb._SAFE_ID_RE.match("evt_123\n") is None
    assert pb._ANNOTATION_CONTEXT_RE.match("paymos-ci\n") is None
    assert pb._AMOUNT_RE.match("10.00\n") is None
    assert pb._HEX_4_RE.match("0041\n") is None
    assert pb._HEX_2_RE.match("41\n") is None
    with pytest.raises(pb.ConfigurationError):
        pb._validate_project_id("prj_123\n")
    with pytest.raises(pb.ConfigurationError):
        pb._validate_amount("10.00\n")


def test_medium2_medium3_low4_url_and_ssrf_edge_cases() -> None:
    # MEDIUM-2: malformed IPv6 / port ValueError caught cleanly as ConfigurationError
    for malformed in ("https://[invalid-ipv6", "https://api.paymos.io:abc", "https://api.paymos.io:99999"):
        with pytest.raises(pb.ConfigurationError):
            pb.validate_base_url(malformed)

    # MEDIUM-3: .localhost/.local/.internal blocked EVEN with allow_insecure_localhost=True
    for internal_url in (
        "https://sub.localhost",
        "https://printer.local",
        "https://metadata.google.internal",
        "https://[64:ff9b:1::169.254.169.254]",
    ):
        with pytest.raises(pb.SSRFBlockedError):
            pb.validate_base_url(internal_url, allow_insecure_localhost=True)

    # LOW-4: padded sk_live_ / pk_live_ rejected with allow_insecure_localhost=True
    for live_val in ("  pk_live_abc  ", "  rk_live_abc  ", "  sk_live_abc  "):
        with pytest.raises(pb.SecurityError):
            pb.validate_base_url("http://127.0.0.1:8080", allow_insecure_localhost=True, api_key=live_val)


def test_medium4_invalid_json_output_bool_fails_closed() -> None:
    code, summary, _ = pb.execute_plugin(
        {
            "BUILDKITE_PLUGIN_PAYMOS_ACTION": "check-time",
            "BUILDKITE_PLUGIN_PAYMOS_JSON_OUTPUT": "maybe",
        }
    )
    assert code == 2
    assert summary["code"] == "configuration_error"

    err_buf = io.StringIO()
    rc = pb.main(
        [],
        {
            "BUILDKITE_PLUGIN_PAYMOS_ACTION": "check-time",
            "BUILDKITE_PLUGIN_PAYMOS_JSON_OUTPUT": "maybe",
        },
        stdout=io.StringIO(),
        stderr=err_buf,
    )
    assert rc == 2
    assert "json-output" in err_buf.getvalue()


def test_low1_low2_low3_stream_fp_read1_event_type_safety_and_type_hints() -> None:
    import typing

    # LOW-1: stream without top-level read1 falls back to stream.fp.read1 and tightens _sock timeout
    timeouts_set: List[float] = []

    class _FakeSock:
        def settimeout(self, t: float) -> None:
            timeouts_set.append(t)

    class _FakeRaw:
        _sock = _FakeSock()

    class _FakeFp:
        raw = _FakeRaw()

        def __init__(self) -> None:
            self._chunks = [b'{"server_time":', b"1700000000}", b""]

        def read1(self, n: int) -> bytes:
            return self._chunks.pop(0)

    class _WrappedResp:
        fp = _FakeFp()

        def read(self, n: int = -1) -> bytes:
            raise AssertionError("Should use fp.read1, not blocking read()")

    out = pb.read_bounded_stream(_WrappedResp(), max_bytes=1024, total_timeout=5.0)
    assert out == b'{"server_time":1700000000}'
    assert len(timeouts_set) >= 1 and all(0.05 <= t <= 5.0 for t in timeouts_set)

    # LOW-2: unsafe event_type rejected even when require_canonical_event_type=False
    bad_evt_raw = b'{"event_id":"evt_1","event_type":"bad event\\nwith spaces","version":1,"occurred_at":1700000000,"data":{"id":"x"}}'
    sig = pb.sign_webhook_payload("whsec_test", 1700000000, bad_evt_raw)
    with pytest.raises(pb.PayloadValidationError) as evt_err:
        pb.verify_webhook_bytes(
            raw_body=bad_evt_raw,
            signature_header=f"t=1700000000,v1={sig}",
            secrets_list=["whsec_test"],
            require_canonical_event_type=False,
            now_seconds=1700000000,
        )
    assert evt_err.value.code == "invalid_envelope"

    # LOW-3: typing.get_type_hints works cleanly (Python 3.8 compatible typing generics)
    hints = typing.get_type_hints(pb.validate_base_url)
    assert hints["return"] is str


# ---------------------------------------------------------------------------
# 11. Round-2 Sign-Off Regression Tests (MEDIUM-1 + LOW-1..LOW-3)
# ---------------------------------------------------------------------------

def test_round2_medium1_api_error_redacts_before_truncating_boundary_secrets() -> None:
    import base64

    secret = "sk_test_BoundarySecretPayload987654321"
    b64_secret = base64.b64encode(secret.encode("utf-8")).decode("ascii")
    # Place base64-encoded secret straddling BOTH offset 64 (in `code`) and offset 240 (in `detail`)!
    raw_code = ("x" * 52) + b64_secret + "_tail"
    raw_detail = ("y" * 226) + b64_secret + "_tail"

    client = pb.PaymosHttpClient(
        api_key="pk_test_boundary1",
        api_secret=secret,
        transport=lambda *a, **kw: pb.HttpResponse(
            400,
            json.dumps({"code": raw_code, "detail": raw_detail}).encode("utf-8"),
            {},
        ),
    )
    with pytest.raises(pb.ApiRequestError) as exc_info:
        client.request_json("GET", "/v1/invoices")

    err_code = exc_info.value.code
    err_msg = str(exc_info.value)
    assert len(err_code) <= 64
    assert b64_secret[:12] not in err_code
    assert b64_secret[:12] not in err_msg
    assert "[REDACTED]" in err_code
    assert "[REDACTED]" in err_msg


def test_round2_low1_site_local_ipv6_fec0_blocked() -> None:
    with pytest.raises(pb.SSRFBlockedError):
        pb.validate_resolved_ip("fec0::1", allow_loopback=True)
    with pytest.raises(pb.SSRFBlockedError):
        pb.validate_base_url("https://[fec0::1]", allow_insecure_localhost=True)


def test_round2_low2_read_bounded_stream_unwraps_httperror_fp_fp_and_caps_base_timeout() -> None:
    timeouts_set: List[float] = []

    class _FakeSock:
        def gettimeout(self) -> float:
            return 2.0  # Tighter than total_timeout=10.0

        def settimeout(self, t: float) -> None:
            timeouts_set.append(t)

    class _FakeRaw:
        _sock = _FakeSock()

    class _InnerFp:
        raw = _FakeRaw()

        def __init__(self) -> None:
            self._chunks = [b'{"code":"err"}', b""]

        def read1(self, n: int) -> bytes:
            return self._chunks.pop(0)

    class _OuterFp:
        fp = _InnerFp()

    class _FakeHttpError:
        fp = _OuterFp()

        def read(self, n: int = -1) -> bytes:
            raise AssertionError("Should unwrap .fp.fp.read1 rather than calling blocking read()")

    data = pb.read_bounded_stream(_FakeHttpError(), max_bytes=1024, total_timeout=10.0)
    assert data == b'{"code":"err"}'
    assert len(timeouts_set) >= 1
    # Never loosens base_sock_timeout (2.0s) even when remaining wall-clock budget is ~10.0s!
    assert all(0.05 <= t <= 2.0 for t in timeouts_set)


def test_round2_low3_annotation_context_rejects_leading_hyphen_and_uses_equals_flag() -> None:
    for bad_ctx in ("-evil", "--style", ".hidden", "_leading"):
        code, summary, _ = pb.execute_plugin(
            {
                "BUILDKITE_PLUGIN_PAYMOS_ACTION": "check-time",
                "BUILDKITE_PLUGIN_PAYMOS_ANNOTATION_CONTEXT": bad_ctx,
            }
        )
        assert code == 2
        assert summary["code"] == "configuration_error"

    captured: List[List[str]] = []

    def _fake_run(cmd: List[str], **kwargs: Any) -> Any:
        captured.append(cmd)
        return subprocess.CompletedProcess(cmd, 0, "", "")

    assert pb.emit_buildkite_annotation(
        "ok",
        context="paymos-ci_1.0",
        style="info",
        which_fn=lambda _: "/usr/bin/buildkite-agent",
        run_fn=_fake_run,
    )
    assert captured == [["/usr/bin/buildkite-agent", "annotate", "--style", "info", "--context=paymos-ci_1.0"]]
