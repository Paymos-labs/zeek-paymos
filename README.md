# zeek-paymos

Passive [Zeek](https://zeek.org/) Network Security Monitor package (`Paymos` module) for monitoring HTTP, TLS-decrypted mirror, and reverse-proxy traffic involving the [Paymos](https://paymos.io) Merchant API v1 (`https://api.paymos.io`), Paymos Hosted Checkout (`checkout.paymos.io` / `pay.paymos.io`), and merchant webhook endpoints.

Zero external runtime dependencies. Requires Zeek `>= 6.0.0`.

## What It Detects

All detectors are strictly scoped to Paymos traffic so ordinary third-party HTTP traffic generates zero false positives. Every finding writes a structured row to `paymos.log` (`Paymos::LOG`) and raises a corresponding `Notice::Type` alert:

| Notice Type | What It Detects |
| --- | --- |
| `Paymos::Plaintext_API_Traffic` | Unencrypted HTTP requests targeting `api.paymos.io`, `checkout.paymos.io`, or `pay.paymos.io` (including uppercase variants, trailing DNS root dots such as `api.paymos.io.`, and explicit `:port` suffixes). Proxy `CONNECT` tunnels are excluded. |
| `Paymos::Deprecated_Webhook_Header` | Incoming webhook requests carrying deprecated Paymos-prefixed signature headers instead of the canonical `X-Webhook-Signature` header. |
| `Paymos::Malformed_Webhook_Signature` | Scoped to Paymos webhook requests (`webhook_path_pattern`, `monitored_webhook_hosts`, Paymos `User-Agent`, or Paymos context): validates strict `t=<digits>,v1=<64-lowercase-hex>` syntax (supporting multiple `v1=` rotation signatures), rejects uppercase hex, extra tokens, non-numeric/zero/negative/duplicate timestamps, duplicate `X-Webhook-Signature` headers, missing signatures on `POST`, and replay-window violations (`|network_time() - t| > webhook_replay_tolerance`, default `300 secs`). |
| `Paymos::Credential_Leak` | Detects Paymos secrets (`sk_live_`, `sk_test_`, `rs_live_`, `rs_test_`, `whsec_`) in HTTP URIs, query strings (including nested percent-encoding and JSON `\u00XX` escapes), or request headers, plus API keys (`pk_live_`, `pk_test_`, `rk_live_`, `rk_test_`) in URI paths, query strings, non-`Authorization` headers, or non-canonical/non-API `Authorization` headers — while permitting canonical `Authorization: HMAC-SHA256 {api_key}:{base64}` strictly on `api.paymos.io`. |
| `Paymos::Invalid_API_Request_Hygiene` | Detects `Authorization` or `X-Request-Timestamp` accidentally attached to anonymous `GET /v1/time`; missing, duplicate, or malformed `X-Request-Timestamp`; non-`HMAC-SHA256` authentication schemes; Payment (`pk_`) vs Payout (`rk_`) key scope mismatches; live keys sent to `/v1/sandbox/...` simulation routes; legacy path prefixes; and requests targeting non-canonical `.paymos.io` subdomains (both Production and Sandbox share `https://api.paymos.io`). |
| `Paymos::Error_Response_Hygiene` | On Paymos API and webhook HTTP error responses (`status_code >= 400`), verifies RFC 9457 `Content-Type: application/problem+json`, exact `Cache-Control` directive token `no-store` (rejecting substring spoofs), and `X-Content-Type-Options: nosniff`. |

### Redaction Guarantee

`zeek-paymos` **never** writes raw API secrets, webhook secrets, or HMAC signatures to `paymos.log` or `notice.log`. `Paymos::safe_log_string()` always invokes `Paymos::redact_secrets()` (`[REDACTED]`) **before** applying `Paymos::max_log_field_len` truncation, preventing partial secret leakage across truncation boundaries.

## Installation

Install with the Zeek Package Manager (`zkg`):

```bash
zkg install https://github.com/Paymos-labs/zeek-paymos
```

Or load the package directly in your `local.zeek`:

```zeek
@load zeek-paymos
```

## Configuration Options

All operational knobs are exported as runtime Zeek `option` values in `scripts/consts.zeek`:

```zeek
# Adjust webhook replay window tolerance (default: 300 secs)
redef Paymos::webhook_replay_tolerance = 180 secs;

# Register custom merchant webhook receiver hostnames (automatically normalized at match time)
redef Paymos::monitored_webhook_hosts += {
    "hooks.merchant.example",
};

# Customize webhook URL path matching if your endpoint does not include "paymos"
redef Paymos::webhook_path_pattern = /\/(billing\/hooks|webhooks\/paymos)\/?$/i;

# If Zeek monitors a TLS-decrypted mirror / reverse-proxy tap, exempt the mirror
# port or disable plaintext HTTP alerts while keeping auth/leak/hygiene checks active:
redef Paymos::plaintext_exempt_ports += { 8443/tcp };
# redef Paymos::detect_plaintext_api_traffic = F;
```

## Canonical Catalog & Helpers

`scripts/consts.zeek` and `scripts/validators.zeek` export reusable Paymos constants and helpers for custom site policies:

- **Hosts:** single API host `https://api.paymos.io` (Production and Sandbox selected strictly by `pk_live_`/`rk_live_` vs `pk_test_`/`rk_test_` key prefixes and `/v1/sandbox/...` routes), Merchant Dashboard `app.paymos.io`, and Hosted Checkout hosts `checkout.paymos.io` (`/invoice/{id}`) and `pay.paymos.io` (`/i/{id}`).
- **Strict Checkout URL Validator:** `Paymos::is_valid_checkout_url(url)` strictly allows canonical `https://checkout.paymos.io/invoice/{id}` and `https://pay.paymos.io/i/{id}` URLs while rejecting `?`, `#`, `%`, `..`, explicit ports (`:443`), trailing dots, userinfo, non-HTTPS schemes, and unknown hosts.
- **Assets (strict separation):** 4 stablecoins (`USDT`, `USDC`, `USD1`, `DAI`, 2 invoice decimals) and 1 gold-backed asset (`XAUT`, 6 invoice decimals) in separate sets (`Paymos::stablecoins` vs `Paymos::gold_backed_assets`).
- **Networks:** 13 mainnet deposit networks (`TRC20`, `ERC20`, `BEP20`, `POLYGON`, `ARBITRUM`, `OPTIMISM`, `BASE`, `TON`, `AVAX`, `SOL`, `NEAR`, `SUI`, `PLASMA`) and 11 mainnet withdrawal networks (`NEAR` and `SUI` are deposit-only).
- **Lifecycle & Webhooks:** 9 canonical `InvoiceStatus` values (`Paymos::invoice_statuses`) and 18 canonical webhook event types (`Paymos::webhook_events`).

## Running Tests

Tests run via Zeek's standard `btest` runner and generate deterministic synthetic HTTP PCAPs on the fly using Python 3's standard library (zero binary traces or third-party dependencies):

```bash
cd testing && btest -c btest.cfg
```

Or via `zkg`:

```bash
zkg test .
```

## About Paymos

[Paymos](https://paymos.io) is a custodial crypto payment processor for merchants accepting 4 stablecoins (`USDT`, `USDC`, `USD1`, `DAI`) and gold-backed `XAUT` across 13 mainnet deposit networks (11 withdrawal networks; `NEAR` and `SUI` are deposit-only), with unified double-entry merchant balances per asset, standard 1.0% incoming processing fee (reduced down to 0.3% on request for high-volume merchants), and no Paymos withdrawal processing commission.

### Official Documentation & Resources

- [Paymos Homepage](https://paymos.io)
- [API Overview](https://paymos.io/docs/overview)
- [Webhook Documentation](https://paymos.io/docs/webhooks)
- [Webhook Signature Verification](https://paymos.io/docs/webhooks/verify)
- [Server SDKs](https://paymos.io/docs/server-sdks)
- [Supported Currencies & Networks](https://paymos.io/docs/supported-currencies)
- [Sandbox & Testing Guide](https://paymos.io/docs/testing)
- [Error Codes (RFC 9457)](https://paymos.io/docs/errors/codes)
- [Pricing](https://paymos.io/pricing)
- [Privacy Policy](https://paymos.io/privacy)
- [Terms of Service](https://paymos.io/terms)

## License

MIT License — Copyright (c) 2026 Paymos Labs. See [LICENSE](LICENSE).
