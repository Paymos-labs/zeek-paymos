##! Pure validation, host normalization, path normalization, catalog helper,
##! and fail-closed pre-truncation secret redaction functions for Paymos
##! Merchant API v1 and webhooks.

module Paymos;

@load ./consts

export {
	## Validation result returned by ``validate_webhook_signature_header``.
	type WebhookSigResult: record {
		valid: bool;
		reason: string;
		timestamp: count &default=0;
		v1_count: count &default=0;
		delta_seconds: double &default=0.0;
	};

	## Validation result returned by ``validate_authorization_header``.
	type AuthHeaderResult: record {
		valid: bool;
		reason: string;
		key_kind: string &default="";
		key_env: string &default="";
	};

	## Normalize an HTTP ``Host`` header value: trim whitespace, lowercase,
	## strip a trailing ``:port`` suffix (including empty ``:``), and strip a
	## single trailing DNS root dot.
	global normalize_host: function(raw_host: string): string;

	## Extract and normalize a host from an absolute HTTP/HTTPS URI (e.g. proxy-form
	## ``http://api.paymos.io:80/v1/time``). Strips userinfo to the last ``@``.
	## Returns ``""`` for relative URIs.
	global extract_host_from_uri: function(uri: string): string;

	## Extract the path component of an HTTP request URI (stripping scheme/host if
	## absolute, plus any ``?query`` and ``#fragment``).
	global extract_uri_path: function(uri: string): string;

	## Extract the query component of an HTTP request URI (without leading ``?`` and
	## without ``#fragment``). Returns ``""`` if no query string is present.
	global extract_uri_query: function(uri: string): string;

	## Normalize an API request path for route classification: decode percent-encoding
	## (single + double), lowercase, collapse repeated slashes, and strip any trailing
	## slash (preserving ``"/"``).
	global normalize_api_path: function(raw_uri: string, unescaped_uri: string &default=""): string;

	## Decode single/double ``%XX`` percent-encoding and JSON ``\u00XX`` ASCII escapes
	## for security inspection (bounded to prevent excessive work on huge inputs).
	global decode_for_inspection: function(text: string): string;

	## Return ``T`` if ``raw_host`` normalizes to ``api.paymos.io``.
	global is_paymos_api_host: function(raw_host: string): bool;

	## Return ``T`` if ``raw_host`` normalizes to one of the plaintext-monitored hosts
	## (``api.paymos.io``, ``checkout.paymos.io``, or ``pay.paymos.io``).
	global is_plaintext_monitored_host: function(raw_host: string): bool;

	## Return ``T`` if ``raw_host`` normalizes to a non-canonical ``.paymos.io``
	## subdomain (such as legacy sandbox/testnet/staging prefixes).
	global is_non_canonical_paymos_host: function(raw_host: string): bool;

	## Return ``T`` if ``raw_host`` normalizes to ``paymos.io`` or any subdomain of ``paymos.io``.
	global is_any_paymos_host: function(raw_host: string): bool;

	## Return ``T`` if ``raw_host`` normalizes to an active Paymos app/API/checkout host.
	global is_paymos_flow_host: function(raw_host: string): bool;

	## Strictly validate a canonical Paymos Hosted Checkout URL:
	## - ``https://checkout.paymos.io/invoice/{id}``
	## - ``https://pay.paymos.io/i/{id}``
	## Rejects ``?``, ``#``, ``%``, ``..``, explicit ports (``:443``), trailing dots,
	## userinfo, non-HTTPS schemes, extra path segments, newlines, and unknown hosts.
	global is_valid_checkout_url: function(url: string): bool;

	## Strict asset/network/catalog classification helpers.
	global is_stablecoin: function(asset: string): bool;
	global is_gold_backed_asset: function(asset: string): bool;
	global is_supported_asset: function(asset: string): bool;
	global is_deposit_network: function(network: string): bool;
	global is_withdrawal_network: function(network: string): bool;
	global is_deposit_only_network: function(network: string): bool;
	global is_valid_invoice_status: function(status: string): bool;
	global is_valid_webhook_event: function(event_type: string): bool;

	## Validate a canonical positive Unix timestamp string (no leading zeros,
	## positive integer ``<= 253402300799``).
	global is_valid_unix_timestamp: function(ts_str: string): bool;

	## Validate a canonical ``X-Webhook-Signature`` header value
	## (``t=<digits>,v1=<64-lowercase-hex>[,v1=...]``) and optional replay window.
	global validate_webhook_signature_header: function(
		header_val: string,
		now_ts: double &default=0.0,
		tolerance: interval &default=webhook_replay_tolerance,
		check_replay: bool &default=check_webhook_replay_window
	): WebhookSigResult;

	## Validate a canonical ``Authorization: HMAC-SHA256 {api_key}:{base64}`` header.
	global validate_authorization_header: function(header_val: string): AuthHeaderResult;

	## Classify an API route on ``api.paymos.io`` (expects normalized lowercase path):
	## returns ``"anonymous"`` (``GET /v1/time``), ``"public"`` (``/``, ``/health``,
	## ``/robots.txt``, ``/openapi...``, ``/swagger...``, ``/scalar...``), ``"payment"``,
	## ``"payout"``, or ``""`` (unclassified authenticated route).
	global route_required_key_kind: function(method: string, path: string): string;

	## Check whether a Content-Type header carries media type ``application/problem+json``.
	global has_problem_json_content_type: function(content_type: string): bool;

	## Check whether a comma-separated Cache-Control header contains an exact directive
	## token outside of quoted strings (case-insensitive, e.g. ``no-store``; rejects
	## ``x-no-store``, ``no-store-extra``, and ``private="no-store"``).
	global has_cache_control_token: function(cache_control: string, target_token: string): bool;

	## Check whether a vector of Cache-Control headers contains an exact directive token.
	global has_cache_control_token_vec: function(headers: vector of string, target_token: string): bool;

	## Check whether an X-Content-Type-Options header vector enforces ``nosniff`` per the
	## Fetch specification (first token of the first header must equal ``nosniff``).
	global has_nosniff_header_vec: function(headers: vector of string): bool;

	## Check whether a string (raw or decoded) contains a Paymos secret token
	## (``sk_live_``, ``sk_test_``, ``rs_live_``, ``rs_test_``, or ``whsec_``).
	global contains_secret_leak: function(text: string): bool;

	## Check whether a string (raw or decoded) contains a Paymos API key prefix
	## (``pk_live_``, ``pk_test_``, ``rk_live_``, or ``rk_test_``).
	global contains_api_key_in_text: function(text: string): bool;

	## Alias for ``contains_api_key_in_text`` kept for query-string callers.
	global contains_api_key_in_query: function(query: string): bool;

	## Redact all Paymos secrets, API keys (including trailing ``:<hmac>``), HMAC
	## signatures, generic auth tokens, and webhook ``v1=`` signatures with
	## ``[REDACTED]``. Fails closed to full ``"[REDACTED]"`` if obfuscated secrets
	## remain detectable after decoding. Always call BEFORE any truncation.
	global redact_secrets: function(text: string): string;

	## Redact sensitive values FIRST, then truncate to ``max_len`` characters without
	## ever splitting a ``[REDACTED]`` marker.
	global safe_log_string: function(text: string, max_len: count &default=max_log_field_len): string;
}

const _max_decode_len: count = 8192;
const _redacted_marker: string = "[REDACTED]";

# Precompiled Flex-compatible patterns (avoid PCRE-only syntax like non-capturing groups or \d).
# Delimiter excludes [A-Za-z0-9_] and %5F so snake_case names (e.g. my_pk_live_flag) never FP,
# while allowing ASCII non-alnum-non-underscore delimiters and their %XX encodings (%3D, %20, etc.).
const _re_secret_raw: pattern = /(^|[^A-Za-z0-9_]|%(0[9aAdD]|2[0-9a-fA-F]|3[a-fA-F]|40|5[b-eB-E]|60|7[b-eB-E]))((sk|rs)(_|%5[fF]|%255[fF]|\\u005[fF])(live|test)(_|%5[fF]|%255[fF]|\\u005[fF])[A-Za-z0-9_%+=.-]+|whsec(_|%5[fF]|%255[fF]|\\u005[fF])[A-Za-z0-9_%+=.-]+)/i;
const _re_apikey_raw: pattern = /(^|[^A-Za-z0-9_]|%(0[9aAdD]|2[0-9a-fA-F]|3[a-fA-F]|40|5[b-eB-E]|60|7[b-eB-E]))(pk|rk)(_|%5[fF]|%255[fF]|\\u005[fF])(live|test)(_|%5[fF]|%255[fF]|\\u005[fF])[A-Za-z0-9_%+=.-]+((:|%3[aA])[A-Za-z0-9+\/_%=-]+)?/i;
const _re_secret_decoded: pattern = /(^|[^A-Za-z0-9_])((sk|rs)_(live|test)_[A-Za-z0-9_%+=.-]+|whsec_[A-Za-z0-9_%+=.-]+)/i;
const _re_apikey_decoded: pattern = /(^|[^A-Za-z0-9_])(pk|rk)_(live|test)_[A-Za-z0-9_%+=.-]+(:[A-Za-z0-9+\/_%=-]+)?/i;
const _re_auth_header_line: pattern = /Authorization[ \t]*:[ \t]*[^\r\n]+/i;
const _re_auth_hmac: pattern = /HMAC-SHA256([ \t]|%20|\+)+[^ \t\r\n,;&?#]+/i;
const _re_auth_generic: pattern = /(^|[^A-Za-z0-9_])((Bearer|Basic)([ \t]|%20|\+)+[^ \t\r\n,;&?#]+|Token([ \t]|%20|\+)+[A-Za-z0-9_.+\/-]{12,})/i;
const _re_webhook_v1: pattern = /(^|[^A-Za-z0-9_])v1(=|%3[dD])[0-9a-fA-F]+/i;
const _re_json_u00: pattern = /\\u00[0-7][0-9a-fA-F]/i;
const _re_alnum_underscore_start: pattern = /^[A-Za-z0-9_]/;
const _re_pct_delim_start: pattern = /^%(0[9aAdD]|2[0-9a-fA-F]|3[a-fA-F]|40|5[b-eB-E]|60|7[b-eB-E])/;
const _re_printable_ascii: pattern = /^[!-~]+$/;
const _re_unix_ts: pattern = /^[1-9][0-9]{0,11}$/;
const _re_v1_lower_hex: pattern = /^v1=[0-9a-f]{64}$/;
const _re_v1_any_hex: pattern = /^v1=[0-9a-fA-F]{64}$/;
const _re_api_key_strict: pattern = /^(pk|rk)_(live|test)_[A-Za-z0-9_-]{1,128}$/;
const _re_b64_hmac256: pattern = /^[A-Za-z0-9+\/]{43}=$/;
const _re_checkout_url: pattern = /^https:\/\/(checkout\.paymos\.io\/invoice|pay\.paymos\.io\/i)\/[A-Za-z0-9_-]{1,128}$/;

function _decode_json_u00(text: string): string
	{
	if ( ! (_re_json_u00 in text) )
		return text;

	local chunks = split_string_all(text, _re_json_u00);
	local out = "";
	for ( i in chunks )
		{
		local chunk = chunks[i];
		if ( i % 2 == 1 && |chunk| == 6 )
			{
			# Convert \u00XX to its single ASCII byte via unescape_URI("%XX").
			out = cat(out, unescape_URI(cat("%", chunk[4:6])));
			}
		else
			{
			out = cat(out, chunk);
			}
		}
	return out;
	}

function decode_for_inspection(text: string): string
	{
	if ( |text| == 0 )
		return "";

	local s = |text| > _max_decode_len ? text[0:_max_decode_len] : text;
	if ( ! ("%" in s) && ! ("\\u" in s) && ! ("\\U" in s) )
		return s;

	# Bounded fixed-point decode loop (up to 4 iterations) handling nested %XX
	# percent-encoding and JSON \u00XX escapes exposed in either order.
	local iter: count = 0;
	while ( iter < 4 )
		{
		local prev = s;
		if ( "%" in s )
			s = unescape_URI(s);
		if ( "\\u" in s || "\\U" in s )
			s = _decode_json_u00(s);
		if ( s == prev )
			break;
		++iter;
		}

	return s;
	}

function _redact_delimited_pattern(text: string, pat: pattern, replacement: string &default=_redacted_marker): string
	{
	if ( ! (pat in text) )
		return text;

	local chunks = split_string_all(text, pat);
	local out = "";
	for ( i in chunks )
		{
		local chunk = chunks[i];
		if ( i % 2 == 1 )
			{
			if ( |chunk| >= 3 && _re_pct_delim_start in chunk )
				out = cat(out, chunk[0:3], replacement);
			else if ( |chunk| > 0 && ! (_re_alnum_underscore_start in chunk) )
				out = cat(out, chunk[0], replacement);
			else
				out = cat(out, replacement);
			}
		else
			{
			out = cat(out, chunk);
			}
		}
	return out;
	}

function normalize_host(raw_host: string): string
	{
	local h = to_lower(strip(raw_host));
	if ( |h| == 0 )
		return "";

	# IPv6 literal host like "[::1]:8080": strip optional trailing :port and return.
	if ( h[0] == "[" )
		{
		local rb = strstr(h, "]");
		if ( rb > 0 )
			return h[0:rb];
		return h;
		}

	# Strip trailing ":port" (including empty port "host:" per RFC 9110).
	local colon_idx = strstr(h, ":");
	if ( colon_idx > 0 )
		{
		local port_part = h[colon_idx:|h|];
		if ( port_part == /^[0-9]{0,5}$/ )
			h = h[0:colon_idx - 1];
		else
			return h;
		}

	# Strip at most one trailing DNS root dot (e.g. "api.paymos.io." -> "api.paymos.io").
	if ( |h| > 1 && h[|h| - 1] == "." )
		h = h[0:|h| - 1];

	return h;
	}

function extract_host_from_uri(uri: string): string
	{
	local u = strip(uri);
	local lower_u = to_lower(u);
	local rest = "";

	if ( /^http:\/\// in lower_u )
		rest = u[7:|u|];
	else if ( /^https:\/\// in lower_u )
		rest = u[8:|u|];
	else
		return "";

	# Cut authority at first '/', '?', or '#'.
	local end_idx = |rest|;
	local p_slash = strstr(rest, "/");
	if ( p_slash > 0 && (p_slash - 1) < end_idx )
		end_idx = p_slash - 1;
	local p_q = strstr(rest, "?");
	if ( p_q > 0 && (p_q - 1) < end_idx )
		end_idx = p_q - 1;
	local p_h = strstr(rest, "#");
	if ( p_h > 0 && (p_h - 1) < end_idx )
		end_idx = p_h - 1;

	local authority = rest[0:end_idx];

	# Strip userinfo up to the LAST '@' (prevents user@foo@host confusion).
	if ( "@" in authority )
		{
		local at_parts = split_string(authority, /@/);
		authority = at_parts[|at_parts| - 1];
		}

	return normalize_host(authority);
	}

function extract_uri_path(uri: string): string
	{
	local u = uri;
	local lower_u = to_lower(u);

	if ( /^https?:\/\// in lower_u )
		{
		local scheme_end = strstr(u, "://");
		local after_scheme = u[scheme_end + 2:|u|];

		# Cut at '?' and '#' BEFORE searching for '/' so a '/' in query/fragment is never mistaken for path.
		local q_first = strstr(after_scheme, "?");
		if ( q_first > 0 )
			after_scheme = after_scheme[0:q_first - 1];
		local h_first = strstr(after_scheme, "#");
		if ( h_first > 0 )
			after_scheme = after_scheme[0:h_first - 1];

		local slash_idx = strstr(after_scheme, "/");
		if ( slash_idx == 0 )
			return "/";
		return after_scheme[slash_idx - 1:|after_scheme|];
		}

	local q_idx = strstr(u, "?");
	if ( q_idx > 0 )
		u = u[0:q_idx - 1];

	local h_idx = strstr(u, "#");
	if ( h_idx > 0 )
		u = u[0:h_idx - 1];

	return u;
	}

function extract_uri_query(uri: string): string
	{
	local q_idx = strstr(uri, "?");
	if ( q_idx == 0 )
		return "";

	local q = uri[q_idx:|uri|];
	local h_idx = strstr(q, "#");
	if ( h_idx > 0 )
		q = q[0:h_idx - 1];

	return q;
	}

function normalize_api_path(raw_uri: string, unescaped_uri: string): string
	{
	local p = |unescaped_uri| > 0 ? extract_uri_path(unescaped_uri) : extract_uri_path(raw_uri);
	p = decode_for_inspection(p);
	p = to_lower(p);
	if ( |p| == 0 )
		return "/";
	p = gsub(p, /\/+/, "/");
	if ( |p| > 1 && p[|p| - 1] == "/" )
		p = p[0:|p| - 1];
	return p;
	}

function is_paymos_api_host(raw_host: string): bool
	{
	return normalize_host(raw_host) == api_host;
	}

function is_plaintext_monitored_host(raw_host: string): bool
	{
	return normalize_host(raw_host) in plaintext_monitored_hosts;
	}

function is_non_canonical_paymos_host(raw_host: string): bool
	{
	local h = normalize_host(raw_host);
	local suffix = ".paymos.io";
	local slen = |suffix|;

	if ( |h| <= slen )
		return F;

	if ( h[|h| - slen:|h|] != suffix )
		return F;

	local sub_label = h[0:|h| - slen];
	return sub_label in non_canonical_api_subdomains;
	}

function is_any_paymos_host(raw_host: string): bool
	{
	local h = normalize_host(raw_host);
	if ( h == "paymos.io" )
		return T;

	local suffix = ".paymos.io";
	local slen = |suffix|;
	if ( |h| > slen && h[|h| - slen:|h|] == suffix )
		return T;

	return F;
	}

function is_paymos_flow_host(raw_host: string): bool
	{
	return normalize_host(raw_host) in paymos_flow_hosts;
	}

function is_valid_checkout_url(url: string): bool
	{
	if ( |url| == 0 || |url| > 200 )
		return F;
	if ( "\n" in url || "\r" in url || "?" in url || "#" in url || "%" in url || ".." in url || "@" in url )
		return F;
	return url == _re_checkout_url;
	}

function is_stablecoin(asset: string): bool
	{
	return asset in stablecoins;
	}

function is_gold_backed_asset(asset: string): bool
	{
	return asset in gold_backed_assets;
	}

function is_supported_asset(asset: string): bool
	{
	return asset in supported_assets;
	}

function is_deposit_network(network: string): bool
	{
	return network in deposit_networks;
	}

function is_withdrawal_network(network: string): bool
	{
	return network in withdrawal_networks;
	}

function is_deposit_only_network(network: string): bool
	{
	return network in deposit_only_networks;
	}

function is_valid_invoice_status(status: string): bool
	{
	return status in invoice_statuses;
	}

function is_valid_webhook_event(event_type: string): bool
	{
	return event_type in webhook_events;
	}

function is_valid_unix_timestamp(ts_str: string): bool
	{
	if ( |ts_str| == 0 || |ts_str| > 12 )
		return F;
	if ( "\n" in ts_str || "\r" in ts_str )
		return F;
	if ( ts_str != _re_unix_ts )
		return F;
	local val = to_count(ts_str);
	return val >= 1 && val <= max_unix_timestamp;
	}

function validate_webhook_signature_header(
	header_val: string,
	now_ts: double,
	tolerance: interval,
	check_replay: bool
): WebhookSigResult
	{
	if ( |header_val| == 0 )
		return WebhookSigResult($valid=F, $reason="empty_signature_header");

	if ( |header_val| > max_webhook_signature_length )
		return WebhookSigResult($valid=F, $reason="signature_header_too_large");

	if ( "\n" in header_val || "\r" in header_val || header_val != _re_printable_ascii )
		return WebhookSigResult($valid=F, $reason="invalid_signature_characters");

	local parts = split_string(header_val, /,/);
	if ( |parts| > max_webhook_signature_segments )
		return WebhookSigResult($valid=F, $reason="too_many_signature_segments");

	if ( |parts| < 2 )
		return WebhookSigResult($valid=F, $reason="malformed_signature_format");

	local t_count: count = 0;
	local v1_count: count = 0;
	local parsed_ts: count = 0;

	for ( idx in parts )
		{
		local seg = parts[idx];
		if ( |seg| == 0 )
			return WebhookSigResult($valid=F, $reason="empty_signature_segment");

		if ( /^t=/ in seg )
			{
			++t_count;
			if ( t_count > 1 )
				return WebhookSigResult($valid=F, $reason="duplicate_timestamp_token");

			local ts_part = seg[2:|seg|];
			if ( ! is_valid_unix_timestamp(ts_part) )
				return WebhookSigResult($valid=F, $reason="invalid_timestamp_value");

			parsed_ts = to_count(ts_part);
			}
		else if ( /^v1=/ in seg )
			{
			if ( seg == _re_v1_lower_hex )
				++v1_count;
			else if ( seg == _re_v1_any_hex )
				return WebhookSigResult($valid=F, $reason="uppercase_hex_signature");
			else
				return WebhookSigResult($valid=F, $reason="malformed_v1_signature");
			}
		else
			{
			return WebhookSigResult($valid=F, $reason="unexpected_signature_token");
			}
		}

	if ( t_count == 0 )
		return WebhookSigResult($valid=F, $reason="missing_timestamp_token");

	if ( v1_count == 0 )
		return WebhookSigResult($valid=F, $reason="missing_v1_signature");

	local delta = 0.0;
	if ( check_replay && now_ts > 0.0 )
		{
		local tol_secs = interval_to_double(tolerance);
		if ( tol_secs < 0.0 )
			tol_secs = 0.0;

		delta = now_ts - parsed_ts;
		if ( delta > tol_secs )
			return WebhookSigResult(
				$valid=F,
				$reason="stale_timestamp",
				$timestamp=parsed_ts,
				$v1_count=v1_count,
				$delta_seconds=delta
			);

		if ( -delta > tol_secs )
			return WebhookSigResult(
				$valid=F,
				$reason="future_timestamp",
				$timestamp=parsed_ts,
				$v1_count=v1_count,
				$delta_seconds=delta
			);
		}

	return WebhookSigResult(
		$valid=T,
		$reason="ok",
		$timestamp=parsed_ts,
		$v1_count=v1_count,
		$delta_seconds=delta
	);
	}

function validate_authorization_header(header_val: string): AuthHeaderResult
	{
	if ( |header_val| == 0 )
		return AuthHeaderResult($valid=F, $reason="empty_authorization_header");

	if ( "\n" in header_val || "\r" in header_val )
		return AuthHeaderResult($valid=F, $reason="malformed_authorization_header");

	local prefix = cat(auth_scheme, " ");
	if ( |header_val| <= |prefix| || header_val[0:|prefix|] != prefix )
		return AuthHeaderResult($valid=F, $reason="non_canonical_auth_scheme");

	local cred = header_val[|prefix|:|header_val|];
	local parts = split_string(cred, /:/);
	if ( |parts| != 2 )
		return AuthHeaderResult($valid=F, $reason="malformed_hmac_credential");

	local key_id = parts[0];
	local sig_b64 = parts[1];

	if ( key_id != _re_api_key_strict )
		return AuthHeaderResult($valid=F, $reason="invalid_api_key_format");

	if ( sig_b64 != _re_b64_hmac256 )
		return AuthHeaderResult($valid=F, $reason="invalid_hmac_signature_encoding");

	local kind = /^pk_/ in key_id ? "payment" : "payout";
	local env = /_live_/ in key_id ? "live" : "sandbox";

	return AuthHeaderResult($valid=T, $reason="ok", $key_kind=kind, $key_env=env);
	}

function route_required_key_kind(method: string, path: string): string
	{
	local m = to_upper(method);
	local p = to_lower(path);
	if ( |p| > 1 && p[|p| - 1] == "/" )
		p = p[0:|p| - 1];

	if ( m == "GET" && p == anonymous_time_path )
		return "anonymous";

	if ( (m == "GET" || m == "HEAD") &&
	     (p == "/" || p == "/health" || p == "/robots.txt" || /^\/(openapi|swagger|scalar)(\/|\.|$)/ in p) )
		return "public";

	if ( /^\/v1\/(invoices|payment-channels|payment-channel-deposits|refunds)(\/|$)/ in p )
		return "payment";

	if ( /^\/v1\/sandbox\/(invoices|payment-channels|refunds)(\/|$)/ in p )
		return "payment";

	if ( /^\/v1\/(withdrawals|balances)(\/|$)/ in p )
		return "payout";

	if ( /^\/v1\/sandbox\/withdrawals(\/|$)/ in p )
		return "payout";

	return "";
	}

function has_problem_json_content_type(content_type: string): bool
	{
	if ( |content_type| == 0 )
		return F;

	local semi = strstr(content_type, ";");
	local media = semi > 0 ? content_type[0:semi - 1] : content_type;
	return to_lower(strip(media)) == "application/problem+json";
	}

function has_cache_control_token(cache_control: string, target_token: string): bool
	{
	if ( |cache_control| == 0 || |target_token| == 0 )
		return F;

	local want = to_lower(strip(target_token));
	local n = |cache_control|;
	if ( n > _max_decode_len )
		n = _max_decode_len;

	# Quote-aware comma tokenizer per RFC 9111 §5.2: commas and values inside
	# quoted-strings ("...") are never split or treated as standalone directives.
	local inside_quotes = F;
	local escaped = F;
	local cur = "";
	local i: count = 0;

	while ( i < n )
		{
		local ch = cache_control[i];
		if ( inside_quotes )
			{
			if ( escaped )
				escaped = F;
			else if ( ch == "\\" )
				escaped = T;
			else if ( ch == "\"" )
				inside_quotes = F;
			cur = cat(cur, ch);
			}
		else
			{
			if ( ch == "\"" )
				{
				inside_quotes = T;
				cur = cat(cur, ch);
				}
			else if ( ch == "," )
				{
				if ( to_lower(strip(cur)) == want )
					return T;
				cur = "";
				}
			else
				{
				cur = cat(cur, ch);
				}
			}
		++i;
		}

	if ( ! inside_quotes && to_lower(strip(cur)) == want )
		return T;

	return F;
	}

function has_cache_control_token_vec(headers: vector of string, target_token: string): bool
	{
	for ( idx in headers )
		{
		if ( has_cache_control_token(headers[idx], target_token) )
			return T;
		}
	return F;
	}

function has_nosniff_header_vec(headers: vector of string): bool
	{
	if ( |headers| == 0 )
		return F;

	# Per Fetch spec, browsers evaluate the first value (first comma-separated token).
	local first_hdr = headers[0];
	local parts = split_string(first_hdr, /,/);
	if ( |parts| == 0 )
		return F;

	return to_lower(strip(parts[0])) == "nosniff";
	}

function contains_secret_leak(text: string): bool
	{
	if ( |text| == 0 )
		return F;
	if ( _re_secret_raw in text )
		return T;
	local decoded = decode_for_inspection(text);
	return _re_secret_decoded in decoded;
	}

function contains_api_key_in_text(text: string): bool
	{
	if ( |text| == 0 )
		return F;
	if ( _re_apikey_raw in text )
		return T;
	local decoded = decode_for_inspection(text);
	return _re_apikey_decoded in decoded;
	}

function contains_api_key_in_query(query: string): bool
	{
	return contains_api_key_in_text(query);
	}

function redact_secrets(text: string): string
	{
	if ( |text| == 0 )
		return "";

	local out = text;
	out = gsub(out, _re_auth_header_line, "Authorization: [REDACTED]");
	out = gsub(out, _re_auth_hmac, "HMAC-SHA256 [REDACTED]");
	out = _redact_delimited_pattern(out, _re_auth_generic, _redacted_marker);
	out = _redact_delimited_pattern(out, _re_secret_raw, _redacted_marker);
	out = _redact_delimited_pattern(out, _re_apikey_raw, _redacted_marker);
	out = _redact_delimited_pattern(out, _re_webhook_v1, "v1=[REDACTED]");

	# Fail-closed check: decode remaining text (single/double %XX and JSON \u00XX).
	# If ANY obfuscated secret, API key, HMAC, or auth credential survives (or an
	# oversized string still contains escape sequences), fail closed to full [REDACTED].
	if ( |out| > _max_decode_len && ("%" in out || "\\u" in out || "\\U" in out) )
		return _redacted_marker;

	local decoded_out = decode_for_inspection(out);
	local verify_str = gsub(decoded_out, /Authorization: \[REDACTED\]/, "");
	verify_str = gsub(verify_str, /HMAC-SHA256 \[REDACTED\]/, "");
	verify_str = gsub(verify_str, /v1=\[REDACTED\]/, "");
	if ( _re_secret_decoded in verify_str ||
	     _re_apikey_decoded in verify_str ||
	     _re_auth_hmac in verify_str ||
	     _re_auth_generic in verify_str ||
	     _re_auth_header_line in verify_str ||
	     _re_webhook_v1 in verify_str )
		return _redacted_marker;

	return out;
	}

function safe_log_string(text: string, max_len: count): string
	{
	# CRITICAL: ALWAYS redact BEFORE any truncation so partial secrets can never leak.
	local redacted = redact_secrets(text);
	if ( max_len == 0 || |redacted| <= max_len )
		return redacted;

	if ( max_len <= 3 )
		{
		if ( |redacted| >= |_redacted_marker| && redacted[0:|_redacted_marker|] == _redacted_marker )
			return _redacted_marker;
		return redacted[0:max_len];
		}

	local cut = max_len - 3;
	local mlen = |_redacted_marker|;

	# Never split a [REDACTED] token across the truncation boundary: if cut falls
	# inside [REDACTED], back up cut immediately before '['.
	local scan_start = cut >= mlen ? cut - (mlen - 1) : 0;
	local pos = scan_start;
	while ( pos < cut )
		{
		if ( pos + mlen <= |redacted| && redacted[pos:pos + mlen] == _redacted_marker )
			{
			cut = pos;
			break;
			}
		++pos;
		}

	if ( cut == 0 )
		{
		if ( |redacted| >= mlen && redacted[0:mlen] == _redacted_marker )
			return _redacted_marker;
		return "...";
		}

	return cat(redacted[0:cut], "...");
	}
