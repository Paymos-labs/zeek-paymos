##! Canonical Paymos Merchant API v1 catalog constants, asset/network matrices,
##! webhook event sets, invoice statuses, and configurable monitor options.

module Paymos;

export {
	## Single canonical API host for both Production and Sandbox environments.
	const api_host: string = "api.paymos.io";

	## Single canonical API base URL for both Production and Sandbox environments.
	const api_base_url: string = "https://api.paymos.io";

	## Canonical Merchant Dashboard host.
	const dashboard_host: string = "app.paymos.io";

	## Canonical Hosted Checkout hosts:
	## - ``checkout.paymos.io`` (``/invoice/{id}``)
	## - ``pay.paymos.io`` (``/i/{id}``)
	const checkout_hosts: set[string] = {
		"checkout.paymos.io",
		"pay.paymos.io",
	};

	## Canonical Paymos HTTP hosts monitored for plaintext traffic exposure.
	const plaintext_monitored_hosts: set[string] = {
		"api.paymos.io",
		"checkout.paymos.io",
		"pay.paymos.io",
	};

	## Known canonical Paymos public/API/dashboard hostnames.
	const canonical_paymos_hosts: set[string] = {
		"api.paymos.io",
		"checkout.paymos.io",
		"pay.paymos.io",
		"app.paymos.io",
		"paymos.io",
		"www.paymos.io",
	};

	## Paymos app/API/checkout hosts whose Referer/Origin indicates an active Paymos flow.
	const paymos_flow_hosts: set[string] = {
		"api.paymos.io",
		"checkout.paymos.io",
		"pay.paymos.io",
		"app.paymos.io",
	};

	## Non-canonical subdomain prefixes under ``.paymos.io`` that indicate
	## misconfigured integrations (Production and Sandbox both share
	## ``https://api.paymos.io``).
	const non_canonical_api_subdomains: set[string] = {
		"sandbox",
		"sandbox-api",
		"sandbox.api",
		"api.sandbox",
		"api-sandbox",
		"testnet",
		"test",
		"staging",
		"dev",
	};

	## Canonical HTTP request and webhook header names.
	const auth_header: string = "Authorization";
	const auth_scheme: string = "HMAC-SHA256";
	const request_timestamp_header: string = "X-Request-Timestamp";
	const webhook_signature_header: string = "X-Webhook-Signature";

	## Uppercased HTTP header names matching Zeek's ``http_header`` ``name`` argument.
	const auth_header_upper: string = "AUTHORIZATION";
	const request_timestamp_header_upper: string = "X-REQUEST-TIMESTAMP";
	const webhook_signature_header_upper: string = "X-WEBHOOK-SIGNATURE";
	const host_header_upper: string = "HOST";
	const user_agent_header_upper: string = "USER-AGENT";
	const referer_header_upper: string = "REFERER";
	const origin_header_upper: string = "ORIGIN";
	const content_type_header_upper: string = "CONTENT-TYPE";
	const cache_control_header_upper: string = "CACHE-CONTROL";
	const x_content_type_options_header_upper: string = "X-CONTENT-TYPE-OPTIONS";

	## Legacy Paymos-prefixed header stem (never accepted by Paymos Merchant API v1
	## or Paymos webhooks).
	const legacy_header_prefix: string = "X-PAYMOS-";

	## Deprecated/wrong webhook signature headers (canonical header is ``X-Webhook-Signature``).
	const deprecated_webhook_headers: set[string] = {
		cat(legacy_header_prefix, "SIGNATURE"),
		cat(legacy_header_prefix, "WEBHOOK"),
	};

	## Deprecated Paymos-branded API auth headers (exclusively Paymos-specific).
	const deprecated_paymos_auth_headers: set[string] = {
		cat(legacy_header_prefix, "KEY"),
		cat(legacy_header_prefix, "TIMESTAMP"),
	};

	## Non-canonical API authentication headers rejected on ``api.paymos.io``.
	const deprecated_api_auth_headers: set[string] = {
		cat(legacy_header_prefix, "KEY"),
		cat(legacy_header_prefix, "TIMESTAMP"),
		cat("X-", "API", "-KEY"),
	};

	## Upper bound for Unix timestamps (9999-12-31T23:59:59Z).
	const max_unix_timestamp: count = 253402300799;

	## Maximum accepted length of an ``X-Webhook-Signature`` header value.
	const max_webhook_signature_length: count = 2048;

	## Maximum comma-separated segments allowed in ``X-Webhook-Signature``.
	const max_webhook_signature_segments: count = 16;

	## The 4 supported stablecoins (2 invoice decimal places).
	## Note: Gold-backed ``XAUT`` is tracked separately in ``gold_backed_assets``.
	const stablecoins: set[string] = {
		"USDT",
		"USDC",
		"USD1",
		"DAI",
	};

	## The 1 supported gold-backed asset (6 invoice decimal places; not a stablecoin).
	const gold_backed_assets: set[string] = {
		"XAUT",
	};

	## All 5 supported Paymos crypto assets (4 stablecoins + 1 gold-backed asset).
	const supported_assets: set[string] = {
		"USDT",
		"USDC",
		"USD1",
		"DAI",
		"XAUT",
	};

	## Invoice decimal precision per supported crypto asset.
	const asset_invoice_decimals: table[string] of count = {
		["USDT"] = 2,
		["USDC"] = 2,
		["USD1"] = 2,
		["DAI"] = 2,
		["XAUT"] = 6,
	};

	## All 13 supported mainnet deposit networks.
	const deposit_networks: set[string] = {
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
	};

	## Deposit-only networks that cannot be used for withdrawals.
	const deposit_only_networks: set[string] = {
		"NEAR",
		"SUI",
	};

	## All 11 supported mainnet withdrawal networks (``deposit_networks`` minus ``NEAR`` and ``SUI``).
	const withdrawal_networks: set[string] = {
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
	};

	## All 9 canonical Paymos ``InvoiceStatus`` values.
	const invoice_statuses: set[string] = {
		"awaiting_client",
		"awaiting_payment",
		"confirming",
		"underpaid_waiting",
		"paid",
		"paid_over",
		"underpaid",
		"expired",
		"cancelled",
	};

	## Terminal ``InvoiceStatus`` values.
	const terminal_invoice_statuses: set[string] = {
		"paid",
		"paid_over",
		"underpaid",
		"expired",
		"cancelled",
	};

	## All 18 canonical Paymos webhook event types:
	## 9 invoice events, 6 withdrawal events, and 3 payment channel deposit events.
	const webhook_events: set[string] = {
		# Invoice events (9)
		"invoice.awaiting_payment",
		"invoice.confirming",
		"invoice.underpaid_waiting",
		"invoice.paid",
		"invoice.paid_over",
		"invoice.underpaid",
		"invoice.expired",
		"invoice.cancelled",
		"invoice.paid_late",
		# Withdrawal events (6)
		"withdrawal.created",
		"withdrawal.processing",
		"withdrawal.completed",
		"withdrawal.failed",
		"withdrawal.cancelled",
		"withdrawal.completion_rewound",
		# Payment channel deposit events (3)
		"payment_channel.deposit.confirming",
		"payment_channel.deposit.reorged",
		"payment_channel.deposit.confirmed",
	};

	## Canonical anonymous API route (``GET /v1/time``).
	const anonymous_time_path: string = "/v1/time";

	## Non-canonical path prefix that should never be used against ``api.paymos.io``.
	const legacy_api_path_prefix: string = cat("/", "api", "/v1/");

	## Non-canonical legacy time route under the wrong path prefix.
	const legacy_api_time_path: string = cat("/", "api", "/v1/time");

	## Non-canonical invented system-time path (canonical route is ``GET /v1/time``).
	const legacy_system_time_path: string = "/v1/system/time";

	## Allowed replay-window tolerance for Paymos ``X-Webhook-Signature`` timestamps.
	option webhook_replay_tolerance: interval = 300 secs;

	## Enable replay-window checks (``|network_time() - t| > webhook_replay_tolerance``).
	option check_webhook_replay_window: bool = T;

	## Enable ``Paymos::Plaintext_API_Traffic`` detection for unencrypted HTTP requests
	## targeting ``api.paymos.io``, ``checkout.paymos.io``, or ``pay.paymos.io``.
	## Operators inspecting TLS-decrypted mirrors may set this to ``F`` or add mirror
	## ports to ``plaintext_exempt_ports``.
	option detect_plaintext_api_traffic: bool = T;

	## Optional responder ports exempt from ``Paymos::Plaintext_API_Traffic`` (for example,
	## local TLS-decryption tap or reverse-proxy inspection ports).
	option plaintext_exempt_ports: set[port] = {};

	## Optional responder IPs exempt from ``Paymos::Plaintext_API_Traffic``.
	option plaintext_exempt_hosts: set[addr] = {};

	## Enable RFC 9457 ``application/problem+json`` and security-header checks on Paymos
	## API and webhook error responses (HTTP status ``>= 400``).
	option enforce_error_response_hygiene: bool = T;

	## Path pattern used to identify Paymos webhook endpoints on merchant servers.
	## Anchored at path end (optional trailing slash) to avoid false matches on
	## unrelated admin/docs routes; operators with custom paths may redef this
	## option or add receiver hostnames to ``monitored_webhook_hosts``.
	option webhook_path_pattern: pattern = /\/(paymos[-_]?webhooks?|webhooks?\/paymos|paymos\/webhooks?)\/?$/i;

	## Optional set of hostnames (normalized via ``normalize_host()`` at match time,
	## e.g. ``"hooks.merchant.example"``) whose incoming requests are treated as
	## Paymos webhook context regardless of URL path.
	option monitored_webhook_hosts: set[string] = {};

	## Maximum length of redacted URI/detail strings written to ``paymos.log`` and notices.
	## Redaction ALWAYS executes before truncation and never splits ``[REDACTED]``.
	option max_log_field_len: count = 256;
}
