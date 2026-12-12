# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in `paymos-buildkite-plugin`, please report it privately by emailing **security@paymos.io**.

Please include:

- A clear description of the vulnerability and its potential impact.
- Minimal steps to reproduce (or a failing test case).
- The plugin version (`v1.0.0`) and Buildkite agent / Python runtime version.

Please do not disclose security vulnerabilities in public GitHub issues before a fix is available.

## Security Design Principles

This plugin is built for untrusted CI/CD logs and shared Buildkite agent environments:

1. **No plaintext secrets in `pipeline.yml`**: `plugin.yml` sets `additionalProperties: false` and accepts only environment variable names (`api-key-env`, `api-secret-env`, `webhook-secret-env`, `webhook-secret-previous-env`). The runtime also rejects direct secret env keys and env variable names that resemble Paymos credentials (`pk_*`, `rk_*`, `sk_*`, `whsec_*`).
2. **Sandbox-only enforcement**: `sandbox-smoke` strictly accepts Sandbox Payment keys (`pk_test_*`) paired with Sandbox secrets (`sk_test_*`). Production keys (`pk_live_*`, `sk_live_*`) and Payout keys (`rk_*`) are refused before any network request is made, and every Sandbox API response is checked for `is_test: true`.
3. **Zero external dependencies and isolated execution**: `hooks/command` executes Python with `-IB` (isolated mode, preventing `PYTHONPATH`/`PYTHONSTARTUP`/CWD module hijacking) and passes no credentials on argv (`ps` leak impossible).
4. **Offline fail-closed webhook verification**: `verify-webhook` hashes exact file bytes, enforces `S_ISREG` and bounded reads, parses `X-Webhook-Signature` fail-closed (single canonical `t=`, strict 64-character lowercase hex `v1=`), evaluates all `(secret, v1)` pairs in constant time without short-circuiting, enforces replay tolerance, and blocks deeply nested JSON, duplicate keys, lone surrogates, and prototype-pollution keys (`__proto__`, `constructor`, `prototype`).
5. **Anti-SSRF and TLS hardening**: API requests enforce HTTPS with TLS 1.2+ certificate verification, disable HTTP redirects (preventing signed `Authorization: HMAC-SHA256 ...` forwarding), block private/loopback/link-local/metadata IP ranges at connection time, and cap response size and total read time against Slowloris attacks.
6. **Output and annotation scrubbing**: All stdout, stderr, and optional `buildkite-agent annotate` output is scrubbed for `pk_*`, `rk_*`, `sk_*`, `whsec_*`, signed headers, obfuscated encodings (`\uXXXX`, `\/`, `%XX`), and control/ANSI escape sequences.
