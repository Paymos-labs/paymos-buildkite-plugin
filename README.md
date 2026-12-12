# Paymos Buildkite Plugin

A zero-dependency Buildkite CI/CD plugin for [Paymos](https://paymos.io) — run Sandbox checkout smoke tests, verify Paymos `X-Webhook-Signature` HMAC-SHA256 webhooks offline, and validate Buildkite agent clock alignment against `https://api.paymos.io/v1/time` before signed API calls run.

## Overview

[Paymos](https://paymos.io) is a custodial crypto payment processor supporting **4 stablecoins** (`USDT`, `USDC`, `USD1`, `DAI`) and **1 gold-backed token** (`XAUT`) across **13 mainnet deposit networks** (`TRC20`, `ERC20`, `BEP20`, `POLYGON`, `ARBITRUM`, `OPTIMISM`, `BASE`, `TON`, `AVAX`, `SOL`, `NEAR`, `SUI`, `PLASMA`) and **11 withdrawal networks** (`NEAR` and `SUI` are deposit-only), with invoice pricing in **45 ISO-4217 fiat currencies**, a **1.0% standard incoming processing fee**, and **0% Paymos withdrawal commission**. See the [Paymos Overview](https://paymos.io/docs/overview) and [Supported Currencies](https://paymos.io/docs/supported-currencies) documentation for the full network and asset matrix.

Paymos uses a **single API origin** (`https://api.paymos.io`) for both Sandbox and Production. The environment is determined solely by the credential prefix (`pk_test_*` / `sk_test_*` for Sandbox vs `pk_live_*` / `sk_live_*` for Production). See [Paymos Testing & Sandbox](https://paymos.io/docs/testing) and [API Authentication](https://paymos.io/docs/authentication).

## Features

- **`verify-webhook` (100% offline)**: Verifies Paymos `X-Webhook-Signature` (`t=<unix>,v1=<64-lowercase-hex>`) over exact raw file bytes with constant-time comparison across dual-`v1=` headers and rotating secrets (`whsec_*`), replay-window enforcement, bounded file reads, JSON safety guards (nesting depth, duplicate keys, lone surrogates, prototype-pollution keys), and validation against all **18 canonical Paymos webhook event types**. See [Paymos Webhooks](https://paymos.io/docs/webhooks).
- **`check-time`**: Calls anonymous `GET https://api.paymos.io/v1/time` over TLS 1.2+ (no redirects, bounded read) and fails the step if the Buildkite agent's clock drifts beyond `max-clock-skew-seconds` (default `60s`), preventing HMAC-SHA256 timestamp rejections in CI.
- **`sandbox-smoke`**: Creates a Paymos Sandbox invoice (`POST /v1/invoices`), verifies `is_test: true`, optionally confirms payment (`POST /v1/invoices/{id}/confirm-payment`) and simulates completion (`POST /v1/sandbox/invoices/{id}/simulate-payment`), reads back the invoice (`GET /v1/invoices/{id}`), and optionally emits a scrubbed Buildkite Markdown annotation. **Production keys (`pk_live_*`, `sk_live_*`) and Payout keys (`rk_*`) are strictly refused.**
- **Zero third-party dependencies**: Uses only Python 3.8+ standard library executed in isolated mode (`python3 -IB`) via a hardened `hooks/command` Bash wrapper. No `curl`, `jq`, or `openssl` required.
- **No plaintext secrets in `pipeline.yml`**: `plugin.yml` enforces `additionalProperties: false` and only accepts environment variable names (`api-key-env`, `api-secret-env`, `webhook-secret-env`, `webhook-secret-previous-env`). All output and annotations are scrubbed for `pk_*`, `rk_*`, `sk_*`, `whsec_*`, and obfuscated encodings.

## Requirements

- `python3` (Python 3.8 or later) available on the Buildkite agent `PATH`.
- Optional: `buildkite-agent` on `PATH` when `annotate: true` is enabled.

## Usage Examples

### 1. Offline Webhook HMAC-SHA256 Verification (`verify-webhook`)

Verify a captured or fixture Paymos webhook payload offline with secret rotation support (`PAYMOS_WEBHOOK_SECRET` and optional `PAYMOS_WEBHOOK_SECRET_PREVIOUS` injected via Buildkite secrets):

```yaml
steps:
  - label: ":lock: Verify Paymos webhook fixture"
    plugins:
      - Paymos-labs/paymos#v1.0.0:
          action: verify-webhook
          payload-file: tests/fixtures/invoice_paid.json
          signature-header-env: PAYMOS_WEBHOOK_SIGNATURE
          webhook-secret-env: PAYMOS_WEBHOOK_SECRET
          webhook-secret-previous-env: PAYMOS_WEBHOOK_SECRET_PREVIOUS
          tolerance-seconds: 300
          expected-event-type: invoice.paid
```

For static committed fixtures with a fixed historical timestamp, set `ignore-timestamp: true`:

```yaml
steps:
  - label: ":white_check_mark: Verify static webhook vector"
    plugins:
      - Paymos-labs/paymos#v1.0.0:
          action: verify-webhook
          payload-file: tests/fixtures/static_invoice_paid.json
          signature-header-env: PAYMOS_FIXTURE_SIGNATURE
          webhook-secret-env: PAYMOS_WEBHOOK_SECRET
          ignore-timestamp: true
          max-body-bytes: 1048576
```

### 2. Agent Clock-Skew Health Check (`check-time`)

Verify Buildkite agent clock alignment against `https://api.paymos.io/v1/time` before running signed integration tests:

```yaml
steps:
  - label: ":clock1: Check Paymos API clock skew"
    plugins:
      - Paymos-labs/paymos#v1.0.0:
          action: check-time
          max-clock-skew-seconds: 60
          timeout-seconds: 15
          annotate: true
          annotation-context: paymos-clock-check
```

### 3. End-to-End Sandbox Checkout Smoke Test (`sandbox-smoke`)

Run a full Paymos Sandbox invoice creation, confirmation, payment simulation, and read-back verification using Sandbox credentials (`pk_test_*` and `sk_test_*`) injected via Buildkite agent secrets:

```yaml
steps:
  - label: ":test_tube: Paymos Sandbox checkout smoke test"
    plugins:
      - Paymos-labs/paymos#v1.0.0:
          action: sandbox-smoke
          api-key-env: PAYMOS_API_KEY
          api-secret-env: PAYMOS_API_SECRET
          project-id-env: PAYMOS_PROJECT_ID
          amount: "10.00"
          currency: USD
          token: USDT
          network: TRC20
          simulate-payment: true
          simulate-stage: paid
          annotate: true
          annotation-context: paymos-sandbox-smoke
```

## Configuration Reference

| Property | Type | Default | Description |
| --- | --- | --- | --- |
| `action` | string (required) | — | One of `verify-webhook`, `check-time`, `sandbox-smoke`. |
| `api-base-url` | string | `https://api.paymos.io` | Paymos API origin. HTTPS required (loopback `http://` only with `allow-insecure-localhost: true`). |
| `allow-insecure-localhost` | boolean | `false` | Permits plain `http://127.0.0.1`, `http://localhost`, or `http://[::1]` for local CI mock servers only. Never allowed with live keys. |
| `timeout-seconds` | integer | `15` | Per-operation HTTP socket timeout (`1`–`120`). |
| `annotate` | boolean | `false` | Emits a scrubbed Buildkite Markdown annotation when `buildkite-agent` is on `PATH`. |
| `annotation-context` | string | `paymos-ci` | Safe Buildkite annotation context (`1`–`64` ASCII `[A-Za-z0-9._-]`). |
| `json-output` | boolean | `false` | Prints a scrubbed machine-readable JSON summary to stdout/stderr. |
| `payload-file` | string | — | (`verify-webhook`) Path to raw webhook payload file (regular file only). |
| `signature-header` | string | — | (`verify-webhook`) Literal `X-Webhook-Signature` value. Mutually exclusive with `signature-header-env`. |
| `signature-header-env` | string | — | (`verify-webhook`) Env var name holding `X-Webhook-Signature`. |
| `webhook-secret-env` | string | `PAYMOS_WEBHOOK_SECRET` | (`verify-webhook`) Env var name holding active `whsec_*` secret (or comma-separated secrets). |
| `webhook-secret-previous-env` | string | — | (`verify-webhook`) Optional env var name holding previous `whsec_*` secret during 24-hour rotation. |
| `tolerance-seconds` | integer | `300` | (`verify-webhook`) Replay tolerance window in seconds (`0`–`86400`). |
| `ignore-timestamp` | boolean | `false` | (`verify-webhook`) Disables timestamp age check for static fixtures only. |
| `max-body-bytes` | integer | `1048576` | (`verify-webhook`) Maximum raw payload file size in bytes (`1`–`10485760`). |
| `expected-event-type` | string | — | (`verify-webhook`) Optional assertion matching one of the 18 canonical Paymos webhook event types. |
| `require-canonical-event-type` | boolean | `true` | (`verify-webhook`) Rejects payloads whose `event_type` is not one of the 18 canonical Paymos events. |
| `max-clock-skew-seconds` | integer | `60` | (`check-time`) Maximum tolerated absolute clock skew in seconds (`0`–`3600`). |
| `api-key-env` | string | `PAYMOS_API_KEY` | (`sandbox-smoke`) Env var name holding a Sandbox Payment key (`pk_test_*`). Refuses `pk_live_*` and `rk_*`. |
| `api-secret-env` | string | `PAYMOS_API_SECRET` | (`sandbox-smoke`) Env var name holding a Sandbox secret (`sk_test_*`). Refuses `sk_live_*`. |
| `project-id` | string | — | (`sandbox-smoke`) Sandbox project ID (`prj_*`). Falls back to `project-id-env` when omitted. |
| `project-id-env` | string | `PAYMOS_PROJECT_ID` | (`sandbox-smoke`) Env var name holding the Sandbox project ID (`prj_*`). |
| `amount` | string | `"10.00"` | (`sandbox-smoke`) Positive decimal string invoice amount. |
| `currency` | string | `USD` | (`sandbox-smoke`) Any of the 45 supported ISO-4217 fiat currencies or 5 accepted crypto assets (`USDT`, `USDC`, `USD1`, `DAI`, `XAUT`). |
| `token` | string | — | (`sandbox-smoke`) Settlement asset (`USDT`, `USDC`, `USD1`, `DAI`, `XAUT`) used for `confirm-payment` before simulation. |
| `network` | string | — | (`sandbox-smoke`) Deposit network (`TRC20`, `ERC20`, `BEP20`, `POLYGON`, `ARBITRUM`, `OPTIMISM`, `BASE`, `TON`, `AVAX`, `SOL`, `NEAR`, `SUI`, `PLASMA`). Defaults to `TRC20` for `USDT` and `ERC20` for `USDC`, `USD1`, `DAI`, and `XAUT` during simulation confirmation. |
| `external-order-id` | string | — | (`sandbox-smoke`) Optional custom `external_order_id` (cannot start with `wgt_`). Auto-generated if omitted. |
| `simulate-payment` | boolean | `false` | (`sandbox-smoke`) Confirms payment (if `awaiting_client`) and calls `POST /v1/sandbox/invoices/{id}/simulate-payment`. |
| `simulate-stage` | string | `paid` | (`sandbox-smoke`) Simulation stage when `simulate-payment: true`: `paid`, `overpaid`, `underpay`, or `cancel`. |

## Canonical Webhook Events (18)

`verify-webhook` validates envelopes against all 18 canonical Paymos webhook event types:

- **Invoices (9)**: `invoice.awaiting_payment`, `invoice.confirming`, `invoice.underpaid_waiting`, `invoice.paid`, `invoice.paid_over`, `invoice.underpaid`, `invoice.expired`, `invoice.cancelled`, `invoice.paid_late`
- **Withdrawals & Refunds (6)**: `withdrawal.created`, `withdrawal.processing`, `withdrawal.completed`, `withdrawal.failed`, `withdrawal.cancelled`, `withdrawal.completion_rewound`
- **Payment Channel Deposits (3)**: `payment_channel.deposit.confirming`, `payment_channel.deposit.reorged`, `payment_channel.deposit.confirmed`

## Security

See [SECURITY.md](SECURITY.md) for responsible disclosure (`security@paymos.io`) and full threat-model details.

## License

MIT License — Copyright (c) 2026 Paymos Labs. See [LICENSE](LICENSE).
