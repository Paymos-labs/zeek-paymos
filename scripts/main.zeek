##! Passive HTTP security monitor for Paymos Merchant API v1 and Paymos
##! merchant webhook traffic. Logs structured findings to ``paymos.log`` and
##! raises targeted ``Notice::Type`` alerts with zero third-party false positives.

module Paymos;

@load base/frameworks/logging
@load base/frameworks/notice
@load base/protocols/http
@load ./consts
@load ./validators

export {
	## Structured log stream ID for Paymos security observations (``paymos.log``).
	redef enum Log::ID += { LOG };

	## Log file path prefix.
	const log_path = "paymos" &redef;

	## Optional logging filter policy hook.
	global log_policy: Log::PolicyHook;

	## Notice types raised by the Paymos passive monitor.
	redef enum Notice::Type += {
		## Unencrypted HTTP request targeting ``api.paymos.io``, ``checkout.paymos.io``,
		## or ``pay.paymos.io``.
		Plaintext_API_Traffic,

		## Incoming webhook request carrying a deprecated Paymos-prefixed signature
		## header instead of canonical ``X-Webhook-Signature``.
		Deprecated_Webhook_Header,

		## Malformed, duplicate, missing, or out-of-window ``X-Webhook-Signature``
		## header on a Paymos webhook request.
		Malformed_Webhook_Signature,

		## Paymos secret (``sk_live_``, ``sk_test_``, ``rs_live_``, ``rs_test_``,
		## ``whsec_``) in a URI/query/header or API key (``pk_*``/``rk_*``) in a
		## URI or non-canonical header on Paymos traffic.
		Credential_Leak,

		## Outgoing ``api.paymos.io`` authentication/route hygiene violation or
		## request to a non-canonical ``.paymos.io`` host.
		Invalid_API_Request_Hygiene,

		## Paymos API or webhook HTTP error response (status ``>= 400``) missing
		## RFC 9457 ``application/problem+json``, ``Cache-Control: no-store``, or
		## ``X-Content-Type-Options: nosniff``.
		Error_Response_Hygiene,
	};

	## Schema for ``paymos.log``.
	type Info: record {
		## Timestamp of the observation.
		ts: time &log;
		## Connection unique identifier.
		uid: string &log &optional;
		## Connection 4-tuple.
		id: conn_id &log &optional;
		## Machine-readable event category.
		event_type: string &log;
		## Notice::Type string associated with this finding.
		notice_type: string &log &optional;
		## Normalized HTTP target host.
		host: string &log &optional;
		## HTTP request method.
		method: string &log &optional;
		## Redacted and bounded HTTP request URI.
		uri: string &log &optional;
		## HTTP response status code (populated for response hygiene findings).
		status_code: count &log &optional;
		## Machine-readable diagnostic reason code.
		reason: string &log;
		## Redacted human-readable diagnostic summary.
		detail: string &log &optional;
	};

	## Log event emitted for every ``paymos.log`` entry.
	global log_paymos: event(rec: Info);
}

type _RawHeader: record {
	name: string;
	value: string;
};

# Internal per-transaction request tracking state (created ONLY in http_request).
type _ReqState: record {
	method: string &default="";
	original_uri: string &default="";
	unescaped_uri: string &default="";
	host_headers: vector of string &default=vector();
	user_agents: vector of string &default=vector();
	referers: vector of string &default=vector();
	origins: vector of string &default=vector();
	auth_headers: vector of string &default=vector();
	ts_headers: vector of string &default=vector();
	webhook_sig_headers: vector of string &default=vector();
	all_headers: vector of _RawHeader &default=vector();
	has_deprecated_webhook_header: bool &default=F;
	has_deprecated_paymos_auth_header: bool &default=F;
	has_deprecated_api_auth_header: bool &default=F;
	has_paymos_auth_prefix: bool &default=F;
};

# Internal paired request context kept in a FIFO queue for response-hygiene correlation.
type _TxContext: record {
	is_paymos_api: bool &default=F;
	is_paymos_webhook: bool &default=F;
	host: string &default="";
	method: string &default="";
	safe_uri: string &default="";
};

# Internal per-response header accumulator (created ONLY in http_reply).
type _RespState: record {
	status_code: count &default=0;
	content_types: vector of string &default=vector();
	cache_controls: vector of string &default=vector();
	x_content_type_options: vector of string &default=vector();
};

redef record connection += {
	_paymos_req: _ReqState &optional;
	_paymos_resp: _RespState &optional;
	_paymos_tx_queue: vector of _TxContext &optional;
};

const _max_pending_tx: count = 64;
const _max_tracked_headers: count = 16;
const _max_all_headers: count = 64;
const _re_paymos_webhook_ua: pattern = /^paymos[-_ ]?webhooks?([-\/ ]|$)/i;
const _re_paymos_word: pattern = /paymos/i;
const _re_hmac_paymos_key: pattern = /^HMAC-SHA256[ \t]+(pk|rk|sk|rs)_(live|test)_/i;

function _emit_finding(
	c: connection,
	note: Notice::Type,
	event_type: string,
	host: string,
	method: string,
	uri: string,
	reason: string,
	detail: string,
	status_code: count &default=0
)
	{
	local safe_uri = safe_log_string(uri);
	local safe_detail = safe_log_string(detail);
	local safe_host = safe_log_string(host, 128);
	local method_upper = to_upper(method);
	local note_name = fmt("%s", note);

	local rec = Info(
		$ts=network_time(),
		$uid=c$uid,
		$id=c$id,
		$event_type=event_type,
		$notice_type=note_name,
		$reason=reason
	);

	if ( |safe_host| > 0 )
		rec$host = safe_host;
	if ( |method_upper| > 0 )
		rec$method = method_upper;
	if ( |safe_uri| > 0 )
		rec$uri = safe_uri;
	if ( status_code > 0 )
		rec$status_code = status_code;
	if ( |safe_detail| > 0 )
		rec$detail = safe_detail;

	Log::write(Paymos::LOG, rec);

	# Build Notice::$sub with mandatory metadata FIRST so reason/status are never
	# truncated away, and budget remaining space for uri without double truncation.
	local sub_prefix = fmt("host=%s method=%s reason=%s", safe_host, method_upper, reason);
	if ( status_code > 0 )
		sub_prefix = fmt("%s status=%d", sub_prefix, status_code);

	local sub_msg = sub_prefix;
	if ( |safe_uri| > 0 )
		{
		local sub_limit = max_log_field_len;
		if ( sub_limit == 0 )
			sub_msg = fmt("%s uri=%s", sub_prefix, safe_uri);
		else if ( |sub_prefix| + 5 < sub_limit )
			{
			local uri_budget = sub_limit - |sub_prefix| - 5;
			if ( uri_budget >= 16 )
				sub_msg = fmt("%s uri=%s", sub_prefix, safe_log_string(safe_uri, uri_budget));
			}
		}

	NOTICE([
		$note=note,
		$conn=c,
		$msg=safe_detail,
		$sub=sub_msg,
	]);
	}

function _is_monitored_webhook_host(norm_host: string): bool
	{
	if ( |norm_host| == 0 )
		return F;
	for ( mh in monitored_webhook_hosts )
		{
		if ( normalize_host(mh) == norm_host )
			return T;
		}
	return F;
	}

function _has_paymos_webhook_ua(uas: vector of string): bool
	{
	for ( idx in uas )
		{
		if ( _re_paymos_webhook_ua in uas[idx] )
			return T;
		}
	return F;
	}

function _has_paymos_flow_origin_or_referer(req: _ReqState): bool
	{
	for ( ri in req$referers )
		{
		if ( is_paymos_flow_host(extract_host_from_uri(req$referers[ri])) )
			return T;
		}
	for ( oi in req$origins )
		{
		if ( is_paymos_flow_host(extract_host_from_uri(req$origins[oi])) )
			return T;
		}
	return F;
	}

function _has_any_paymos_origin_or_referer(req: _ReqState): bool
	{
	for ( ri in req$referers )
		{
		if ( is_any_paymos_host(extract_host_from_uri(req$referers[ri])) )
			return T;
		}
	for ( oi in req$origins )
		{
		if ( is_any_paymos_host(extract_host_from_uri(req$origins[oi])) )
			return T;
		}
	return F;
	}

function _is_paymos_webhook_context(req: _ReqState, norm_host: string, norm_path: string): bool
	{
	# Paymos's own hosts (api.paymos.io, checkout.paymos.io, pay.paymos.io, etc.)
	# are NEVER incoming merchant webhook receivers.
	if ( is_any_paymos_host(norm_host) )
		return F;

	if ( req$has_deprecated_webhook_header )
		return T;
	if ( _is_monitored_webhook_host(norm_host) )
		return T;
	if ( webhook_path_pattern in norm_path )
		return T;
	if ( _has_paymos_webhook_ua(req$user_agents) )
		return T;
	if ( |req$webhook_sig_headers| > 0 )
		{
		if ( _re_paymos_word in norm_path || _has_any_paymos_origin_or_referer(req) )
			return T;
		}
	return F;
	}

function _is_plaintext_exempt(c: connection): bool
	{
	if ( c$id$resp_p in plaintext_exempt_ports )
		return T;
	if ( c$id$resp_h in plaintext_exempt_hosts )
		return T;
	return F;
	}

function _enqueue_tx(c: connection, ctx: _TxContext)
	{
	if ( ! c?$_paymos_tx_queue )
		c$_paymos_tx_queue = vector();
	if ( |c$_paymos_tx_queue| >= _max_pending_tx )
		c$_paymos_tx_queue = c$_paymos_tx_queue[1:|c$_paymos_tx_queue|];
	c$_paymos_tx_queue += ctx;
	}

function _join_sorted_set(s: set[string]): string
	{
	local vec: vector of string = vector();
	for ( item in s )
		vec += item;
	sort(vec, strcmp);
	return join_string_vec(vec, ",");
	}

event zeek_init() &priority=5
	{
	Log::create_stream(Paymos::LOG, [
		$columns=Info,
		$ev=log_paymos,
		$path=log_path,
		$policy=log_policy,
	]);
	}

event connection_state_remove(c: connection) &priority=3
	{
	if ( c?$_paymos_req )
		delete c$_paymos_req;
	if ( c?$_paymos_resp )
		delete c$_paymos_resp;
	if ( c?$_paymos_tx_queue )
		delete c$_paymos_tx_queue;
	}

event http_request(c: connection, method: string, original_URI: string, unescaped_URI: string, version: string) &priority=3
	{
	c$_paymos_req = _ReqState(
		$method=method,
		$original_uri=original_URI,
		$unescaped_uri=unescaped_URI
	);
	}

event http_header(c: connection, is_orig: bool, original_name: string, name: string, value: string) &priority=3
	{
	if ( is_orig )
		{
		# Only collect headers for an active HTTP request (ignore MIME parts and trailers).
		if ( ! c?$_paymos_req )
			return;

		local req = c$_paymos_req;

		if ( name == host_header_upper )
			{
			if ( |req$host_headers| < _max_tracked_headers )
				req$host_headers += value;
			}
		else if ( name == user_agent_header_upper )
			{
			if ( |req$user_agents| < _max_tracked_headers )
				req$user_agents += value;
			}
		else if ( name == referer_header_upper )
			{
			if ( |req$referers| < _max_tracked_headers )
				req$referers += value;
			}
		else if ( name == origin_header_upper )
			{
			if ( |req$origins| < _max_tracked_headers )
				req$origins += value;
			}
		else if ( name == auth_header_upper )
			{
			if ( |req$auth_headers| < _max_tracked_headers )
				req$auth_headers += value;
			if ( _re_hmac_paymos_key in value )
				req$has_paymos_auth_prefix = T;
			}
		else if ( name == request_timestamp_header_upper )
			{
			if ( |req$ts_headers| < _max_tracked_headers )
				req$ts_headers += value;
			}
		else if ( name == webhook_signature_header_upper )
			{
			if ( |req$webhook_sig_headers| < _max_tracked_headers )
				req$webhook_sig_headers += value;
			}
		else if ( name in deprecated_webhook_headers )
			req$has_deprecated_webhook_header = T;
		else if ( name in deprecated_paymos_auth_headers )
			{
			req$has_deprecated_paymos_auth_header = T;
			req$has_deprecated_api_auth_header = T;
			}
		else if ( name in deprecated_api_auth_headers )
			req$has_deprecated_api_auth_header = T;

		# Defer regex credential scanning to http_all_headers ONLY when in Paymos scope.
		if ( |req$all_headers| < _max_all_headers )
			req$all_headers += _RawHeader($name=name, $value=value);
		}
	else
		{
		# Only collect headers for an active HTTP response (ignore MIME parts and trailers).
		if ( ! c?$_paymos_resp )
			return;

		local resp = c$_paymos_resp;
		if ( name == content_type_header_upper && |resp$content_types| < _max_tracked_headers )
			resp$content_types += value;
		else if ( name == cache_control_header_upper && |resp$cache_controls| < _max_tracked_headers )
			resp$cache_controls += value;
		else if ( name == x_content_type_options_header_upper && |resp$x_content_type_options| < _max_tracked_headers )
			resp$x_content_type_options += value;
		}
	}

event http_all_headers(c: connection, is_orig: bool, hlist: mime_header_list) &priority=3
	{
	if ( is_orig )
		{
		if ( ! c?$_paymos_req )
			return;

		local req = c$_paymos_req;
		delete c$_paymos_req;

		local method_upper = to_upper(req$method);

		# Handle CONNECT tunnels cleanly: enqueue neutral FIFO entry so proxy 407/403/502
		# replies stay synchronized without triggering HTTP-level Paymos alerts.
		if ( method_upper == "CONNECT" )
			{
			_enqueue_tx(c, _TxContext($is_paymos_api=F, $is_paymos_webhook=F));
			return;
			}

		# Per RFC 9112 §3.2.2, absolute-form request-target host takes precedence over Host header.
		local uri_host = extract_host_from_uri(req$original_uri);
		local hdr_host = |req$host_headers| > 0 ? normalize_host(req$host_headers[0]) : "";
		local norm_host = |uri_host| > 0 ? uri_host : hdr_host;

		# Check all Host headers in case a secondary Host targets Paymos.
		local any_paymos_host = is_any_paymos_host(norm_host);
		local is_api_host = is_paymos_api_host(norm_host);
		local is_non_canon_host = is_non_canonical_paymos_host(norm_host);
		local is_plaintext_host = is_plaintext_monitored_host(norm_host);
		local matched_pt_host = is_plaintext_host ? norm_host : "";
		local matched_non_canon_host = is_non_canon_host ? norm_host : "";

		for ( hi in req$host_headers )
			{
			local h_cand = normalize_host(req$host_headers[hi]);
			if ( is_any_paymos_host(h_cand) )
				any_paymos_host = T;
			if ( is_paymos_api_host(h_cand) )
				is_api_host = T;
			if ( is_non_canonical_paymos_host(h_cand) )
				{
				is_non_canon_host = T;
				if ( |matched_non_canon_host| == 0 )
					matched_non_canon_host = h_cand;
				}
			if ( is_plaintext_monitored_host(h_cand) )
				{
				is_plaintext_host = T;
				if ( |matched_pt_host| == 0 )
					matched_pt_host = h_cand;
				}
			}

		local norm_path = normalize_api_path(req$original_uri, req$unescaped_uri);
		local is_webhook = _is_paymos_webhook_context(req, norm_host, norm_path);

		# Strict Paymos scope: zero regex scans on third-party traffic.
		local has_paymos_flow_ref = ! any_paymos_host && ! is_webhook && _has_paymos_flow_origin_or_referer(req);
		local strict_paymos_scope = any_paymos_host || is_webhook || req$has_paymos_auth_prefix || req$has_deprecated_paymos_auth_header;

		if ( ! strict_paymos_scope && ! has_paymos_flow_ref && ! req$has_deprecated_webhook_header )
			{
			_enqueue_tx(c, _TxContext($is_paymos_api=F, $is_paymos_webhook=F));
			return;
			}

		# Enqueue transaction context for response hygiene correlation.
		local safe_uri_for_tx = (is_api_host || is_non_canon_host || is_webhook) ? safe_log_string(req$original_uri) : "";
		_enqueue_tx(c, _TxContext(
			$is_paymos_api=(is_api_host || is_non_canon_host),
			$is_paymos_webhook=is_webhook,
			$host=norm_host,
			$method=method_upper,
			$safe_uri=safe_uri_for_tx
		));

		# 1. Plaintext API / Hosted Checkout Traffic Detector
		if ( detect_plaintext_api_traffic && ! _is_plaintext_exempt(c) && is_plaintext_host )
			{
			_emit_finding(
				c,
				Plaintext_API_Traffic,
				"plaintext_api_traffic",
				matched_pt_host,
				method_upper,
				req$original_uri,
				"unencrypted_http_to_paymos_host",
				fmt("Unencrypted HTTP request observed targeting %s; Paymos requires HTTPS/TLS", matched_pt_host)
			);
			}

		# 2. Deprecated/Wrong Webhook Signature Header Detector
		if ( req$has_deprecated_webhook_header )
			{
			_emit_finding(
				c,
				Deprecated_Webhook_Header,
				"deprecated_webhook_header",
				norm_host,
				method_upper,
				req$original_uri,
				"deprecated_webhook_signature_header",
				"Legacy Paymos-prefixed webhook header detected; Paymos uses canonical X-Webhook-Signature"
			);
			}

		# 3. Malformed, Duplicate, Missing, or Replayed X-Webhook-Signature Detector
		if ( is_webhook )
			{
			local sig_count = |req$webhook_sig_headers|;
			if ( sig_count > 1 )
				{
				_emit_finding(
					c,
					Malformed_Webhook_Signature,
					"malformed_webhook_signature",
					norm_host,
					method_upper,
					req$original_uri,
					"duplicate_signature_header",
					fmt("Duplicate X-Webhook-Signature headers (%d) on Paymos webhook request", sig_count)
				);
				}
			else if ( sig_count == 1 )
				{
				local sig_res = validate_webhook_signature_header(
					req$webhook_sig_headers[0],
					time_to_double(network_time()),
					webhook_replay_tolerance,
					check_webhook_replay_window
				);
				if ( ! sig_res$valid )
					{
					local sig_detail = fmt("Invalid X-Webhook-Signature header on Paymos webhook request (%s)", sig_res$reason);
					if ( sig_res$reason == "stale_timestamp" || sig_res$reason == "future_timestamp" )
						sig_detail = fmt("Paymos webhook X-Webhook-Signature timestamp outside replay tolerance (%s, delta=%.0fs)", sig_res$reason, sig_res$delta_seconds);

					_emit_finding(
						c,
						Malformed_Webhook_Signature,
						"malformed_webhook_signature",
						norm_host,
						method_upper,
						req$original_uri,
						sig_res$reason,
						sig_detail
					);
					}
				}
			else if ( method_upper == "POST" && ! req$has_deprecated_webhook_header )
				{
				_emit_finding(
					c,
					Malformed_Webhook_Signature,
					"malformed_webhook_signature",
					norm_host,
					method_upper,
					req$original_uri,
					"missing_signature_header",
					"POST request to Paymos webhook endpoint missing canonical X-Webhook-Signature header"
				);
				}
			}

		# 4. Credential Leakage Detector (strictly scoped to Paymos traffic; ALWAYS redacts before truncation)
		local uri_query_raw = extract_uri_query(req$original_uri);
		local uri_query_unesc = extract_uri_query(req$unescaped_uri);

		if ( strict_paymos_scope || has_paymos_flow_ref )
			{
			local uri_has_secret = contains_secret_leak(req$original_uri) || contains_secret_leak(req$unescaped_uri);
			local uri_has_query_key = contains_api_key_in_text(uri_query_raw) || contains_api_key_in_text(uri_query_unesc);
			local uri_has_path_key = ! uri_has_query_key &&
				(contains_api_key_in_text(extract_uri_path(req$original_uri)) ||
				 contains_api_key_in_text(extract_uri_path(req$unescaped_uri)));

			if ( uri_has_secret || uri_has_query_key || uri_has_path_key )
				{
				# Fail-closed invariant: if unescaped_uri or original_uri triggered a
				# URI credential leak yet redact_secrets(original_uri) did not alter
				# original_uri (e.g. arbitrary multi-layer encoding), log "[REDACTED]".
				local leak_uri_safe = redact_secrets(req$original_uri);
				if ( leak_uri_safe == req$original_uri )
					{
					leak_uri_safe = "[REDACTED]";
					if ( c?$_paymos_tx_queue && |c$_paymos_tx_queue| > 0 )
						c$_paymos_tx_queue[|c$_paymos_tx_queue| - 1]$safe_uri = "[REDACTED]";
					}

				if ( uri_has_secret )
					{
					_emit_finding(
						c,
						Credential_Leak,
						"credential_leak",
						norm_host,
						method_upper,
						leak_uri_safe,
						"secret_in_uri",
						"Paymos secret token detected in HTTP request URI/query string (value redacted)"
					);
					}

				if ( uri_has_query_key )
					{
					_emit_finding(
						c,
						Credential_Leak,
						"credential_leak",
						norm_host,
						method_upper,
						leak_uri_safe,
						"api_key_in_query_string",
						"Paymos API key detected in HTTP query string; pass keys only via the Authorization header (HMAC-SHA256)"
					);
					}
				else if ( uri_has_path_key )
					{
					_emit_finding(
						c,
						Credential_Leak,
						"credential_leak",
						norm_host,
						method_upper,
						leak_uri_safe,
						"api_key_in_uri_path",
						"Paymos API key detected in HTTP URI path; pass keys only via the Authorization header (HMAC-SHA256)"
					);
					}
				}
			}

		# Scan request headers ONLY in strict Paymos scope (never scans 3P Bearer tokens on external hosts).
		if ( strict_paymos_scope )
			{
			local secret_hdr_set: set[string] = set();
			local apikey_hdr_set: set[string] = set();

			for ( hdr_i in req$all_headers )
				{
				local h_entry = req$all_headers[hdr_i];
				if ( contains_secret_leak(h_entry$value) && |secret_hdr_set| < _max_tracked_headers )
					add secret_hdr_set[h_entry$name];

				if ( contains_api_key_in_text(h_entry$value) )
					{
					# Only exempt Authorization when targeting api.paymos.io with valid canonical HMAC-SHA256 format.
					local is_canon_api_auth = (
						h_entry$name == auth_header_upper &&
						is_api_host &&
						validate_authorization_header(h_entry$value)$valid
					);
					if ( ! is_canon_api_auth && |apikey_hdr_set| < _max_tracked_headers )
						add apikey_hdr_set[h_entry$name];
					}
				}

			if ( |secret_hdr_set| > 0 )
				{
				_emit_finding(
					c,
					Credential_Leak,
					"credential_leak",
					norm_host,
					method_upper,
					req$original_uri,
					"secret_in_http_header",
					fmt("Paymos secret token transmitted in HTTP header(s): %s (value redacted)", _join_sorted_set(secret_hdr_set))
				);
				}

			if ( |apikey_hdr_set| > 0 )
				{
				_emit_finding(
					c,
					Credential_Leak,
					"credential_leak",
					norm_host,
					method_upper,
					req$original_uri,
					"api_key_in_unexpected_header",
					fmt("Paymos API key transmitted in non-canonical HTTP header(s): %s (value redacted)", _join_sorted_set(apikey_hdr_set))
				);
				}
			}

		# 5. Outgoing API Auth & Route Hygiene Detector
		if ( (any_paymos_host || is_webhook) && |req$host_headers| > 1 )
			{
			_emit_finding(
				c,
				Invalid_API_Request_Hygiene,
				"invalid_api_request_hygiene",
				norm_host,
				method_upper,
				req$original_uri,
				"duplicate_host_header",
				fmt("Duplicate Host headers (%d) observed on Paymos HTTP request", |req$host_headers|)
			);
			}

		if ( is_non_canon_host )
			{
			_emit_finding(
				c,
				Invalid_API_Request_Hygiene,
				"invalid_api_request_hygiene",
				matched_non_canon_host,
				method_upper,
				req$original_uri,
				"non_canonical_paymos_host",
				"Request targets non-canonical Paymos host; both Production and Sandbox use https://api.paymos.io"
			);
			}

		if ( is_api_host )
			{
			local is_legacy_time = F;

			# Detect non-canonical route prefixes/paths (case- and encoding-normalized).
			if ( |norm_path| >= |legacy_api_path_prefix| && norm_path[0:|legacy_api_path_prefix|] == legacy_api_path_prefix )
				{
				_emit_finding(
					c,
					Invalid_API_Request_Hygiene,
					"invalid_api_request_hygiene",
					norm_host,
					method_upper,
					req$original_uri,
					"non_canonical_api_prefix",
					"Non-canonical API path prefix on api.paymos.io; Paymos routes use /v1/..."
				);
				if ( norm_path == legacy_api_time_path )
					is_legacy_time = T;
				}
			else if ( norm_path == legacy_system_time_path )
				{
				_emit_finding(
					c,
					Invalid_API_Request_Hygiene,
					"invalid_api_request_hygiene",
					norm_host,
					method_upper,
					req$original_uri,
					"non_canonical_time_route",
					"Non-canonical system time route on api.paymos.io; canonical endpoint is GET /v1/time"
				);
				is_legacy_time = T;
				}

			# Detect deprecated API auth headers on api.paymos.io.
			if ( req$has_deprecated_api_auth_header )
				{
				_emit_finding(
					c,
					Invalid_API_Request_Hygiene,
					"invalid_api_request_hygiene",
					norm_host,
					method_upper,
					req$original_uri,
					"deprecated_api_auth_header",
					"Non-canonical auth header on api.paymos.io; use the Authorization header (HMAC-SHA256) and X-Request-Timestamp"
				);
				}

			local req_key_kind = route_required_key_kind(method_upper, norm_path);

			if ( req_key_kind == "anonymous" )
				{
				# GET /v1/time is anonymous (.AllowAnonymous()) — auth headers should not be attached.
				if ( |req$auth_headers| > 0 || |req$ts_headers| > 0 )
					{
					_emit_finding(
						c,
						Invalid_API_Request_Hygiene,
						"invalid_api_request_hygiene",
						norm_host,
						method_upper,
						req$original_uri,
						"auth_headers_on_anonymous_time_route",
						"GET /v1/time is anonymous; Authorization and X-Request-Timestamp headers should not be attached"
					);
					}
				}
			else if ( req_key_kind != "public" && ! is_legacy_time )
				{
				# Authenticated api.paymos.io request checks.
				if ( |req$auth_headers| == 0 )
					{
					_emit_finding(
						c,
						Invalid_API_Request_Hygiene,
						"invalid_api_request_hygiene",
						norm_host,
						method_upper,
						req$original_uri,
						"missing_authorization_header",
						"Authenticated api.paymos.io request missing canonical Authorization header (HMAC-SHA256)"
					);
					}
				else if ( |req$auth_headers| > 1 )
					{
					_emit_finding(
						c,
						Invalid_API_Request_Hygiene,
						"invalid_api_request_hygiene",
						norm_host,
						method_upper,
						req$original_uri,
						"duplicate_authorization_header",
						fmt("Duplicate Authorization headers (%d) on api.paymos.io request", |req$auth_headers|)
					);
					}
				else
					{
					local auth_res = validate_authorization_header(req$auth_headers[0]);
					if ( ! auth_res$valid )
						{
						_emit_finding(
							c,
							Invalid_API_Request_Hygiene,
							"invalid_api_request_hygiene",
							norm_host,
							method_upper,
							req$original_uri,
							auth_res$reason,
							fmt("Invalid Authorization header on api.paymos.io request (%s)", auth_res$reason)
						);
						}
					else
						{
						if ( |req_key_kind| > 0 && auth_res$key_kind != req_key_kind )
							{
							_emit_finding(
								c,
								Invalid_API_Request_Hygiene,
								"invalid_api_request_hygiene",
								norm_host,
								method_upper,
								req$original_uri,
								"wrong_key_scope_for_route",
								fmt("API key scope mismatch on api.paymos.io: %s key used on %s route", auth_res$key_kind, req_key_kind)
							);
							}
						if ( /^\/v1\/sandbox(\/|$)/ in norm_path && auth_res$key_env == "live" )
							{
							_emit_finding(
								c,
								Invalid_API_Request_Hygiene,
								"invalid_api_request_hygiene",
								norm_host,
								method_upper,
								req$original_uri,
								"live_key_on_sandbox_route",
								"Live API key used against /v1/sandbox/ simulation route on api.paymos.io"
							);
							}
						}
					}

				# Validate X-Request-Timestamp header.
				if ( |req$ts_headers| == 0 )
					{
					_emit_finding(
						c,
						Invalid_API_Request_Hygiene,
						"invalid_api_request_hygiene",
						norm_host,
						method_upper,
						req$original_uri,
						"missing_request_timestamp",
						"Authenticated api.paymos.io request missing canonical X-Request-Timestamp header"
					);
					}
				else if ( |req$ts_headers| > 1 )
					{
					_emit_finding(
						c,
						Invalid_API_Request_Hygiene,
						"invalid_api_request_hygiene",
						norm_host,
						method_upper,
						req$original_uri,
						"duplicate_request_timestamp",
						fmt("Duplicate X-Request-Timestamp headers (%d) on api.paymos.io request", |req$ts_headers|)
					);
					}
				else if ( ! is_valid_unix_timestamp(req$ts_headers[0]) )
					{
					_emit_finding(
						c,
						Invalid_API_Request_Hygiene,
						"invalid_api_request_hygiene",
						norm_host,
						method_upper,
						req$original_uri,
						"malformed_request_timestamp",
						"Malformed or non-positive X-Request-Timestamp header on api.paymos.io request"
					);
					}
				}
			}
		}
	else
		{
		# 6. RFC 9457 application/problem+json Error Response Hygiene Detector
		if ( ! c?$_paymos_resp )
			return;

		local resp = c$_paymos_resp;
		delete c$_paymos_resp;

		# Interim 1xx responses (e.g. 100 Continue) do not conclude the HTTP transaction.
		if ( resp$status_code >= 100 && resp$status_code < 200 )
			return;

		# Pop matching transaction context from FIFO queue and free queue when empty.
		if ( ! c?$_paymos_tx_queue || |c$_paymos_tx_queue| == 0 )
			return;

		local tx = c$_paymos_tx_queue[0];
		if ( |c$_paymos_tx_queue| == 1 )
			delete c$_paymos_tx_queue;
		else
			c$_paymos_tx_queue = c$_paymos_tx_queue[1:|c$_paymos_tx_queue|];

		if ( ! enforce_error_response_hygiene )
			return;
		if ( ! tx$is_paymos_api && ! tx$is_paymos_webhook )
			return;
		if ( resp$status_code < 400 )
			return;

		local issues: vector of string = vector();

		# Require unambiguous application/problem+json across all Content-Type headers.
		local has_problem_ct = |resp$content_types| > 0;
		for ( ct_idx in resp$content_types )
			{
			if ( ! has_problem_json_content_type(resp$content_types[ct_idx]) )
				has_problem_ct = F;
			}
		if ( ! has_problem_ct )
			issues += "missing_problem_json";

		if ( ! has_cache_control_token_vec(resp$cache_controls, "no-store") )
			issues += "missing_no_store";

		if ( ! has_nosniff_header_vec(resp$x_content_type_options) )
			issues += "missing_nosniff";

		if ( |issues| > 0 )
			{
			local reasons = join_string_vec(issues, ",");
			_emit_finding(
				c,
				Error_Response_Hygiene,
				"error_response_hygiene",
				tx$host,
				tx$method,
				tx$safe_uri,
				reasons,
				fmt("Paymos HTTP %d error response failed RFC 9457 / header hygiene (%s)", resp$status_code, reasons),
				resp$status_code
			);
			}
		}
	}

event http_reply(c: connection, version: string, code: count, reason: string) &priority=3
	{
	c$_paymos_resp = _RespState($status_code=code);
	}
