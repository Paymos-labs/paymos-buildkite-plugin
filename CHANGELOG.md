# Changelog

All notable changes to `paymos-buildkite-plugin` are documented in this file.

## [1.0.0] - 2026-12-12

### Added
- Initial release of `paymos-buildkite-plugin` for Buildkite CI/CD pipelines.
- `verify-webhook`: offline fail-closed `X-Webhook-Signature` HMAC-SHA256 verification with dual-`v1=` and secret-rotation support, replay tolerance, bounded file reads, JSON safety validation, and canonical 18-event Paymos envelope checks.
- `check-time`: anonymous `GET https://api.paymos.io/v1/time` agent clock-skew verification for reliable HMAC-SHA256 request signing.
- `sandbox-smoke`: strict Sandbox-only (`pk_test_*` / `sk_test_*`) invoice creation, optional payment confirmation (`POST /v1/invoices/{id}/confirm-payment`) and Sandbox simulation (`POST /v1/sandbox/invoices/{id}/simulate-payment`), read-back verification, and optional scrubbed Buildkite Markdown annotations.
- Hardened zero-dependency Python 3.8+ runner (`lib/paymos_buildkite.py`) invoked via isolated `hooks/command` Bash wrapper.
