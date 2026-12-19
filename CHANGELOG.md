# Changelog

All notable changes to `zeek-paymos` are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-12-19

### Added

- Initial `zkg`-compatible Zeek package (`Paymos` module) for Zeek `>= 6.0.0` with zero external runtime dependencies.
- Structured `paymos.log` (`Paymos::LOG`) stream and six targeted `Notice::Type` detectors strictly scoped to Paymos traffic:
  - `Paymos::Plaintext_API_Traffic`
  - `Paymos::Deprecated_Webhook_Header`
  - `Paymos::Malformed_Webhook_Signature`
  - `Paymos::Credential_Leak` (with mandatory `[REDACTED]` scrubbing before truncation)
  - `Paymos::Invalid_API_Request_Hygiene`
  - `Paymos::Error_Response_Hygiene` (RFC 9457 `application/problem+json`, exact `Cache-Control: no-store`, and `X-Content-Type-Options: nosniff`)
- Canonical Paymos catalog constants (`scripts/consts.zeek`) and reusable validators (`scripts/validators.zeek`), including strict `Paymos::is_valid_checkout_url`.
- Comprehensive BTest suite (`testing/tests/`) covering unit assertions, end-to-end synthetic PCAP replay, pre-truncation redaction guarantees, and third-party false-positive isolation.
