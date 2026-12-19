# @TEST-DOC: Verify all pure validators (checkout URL, host/path normalization, webhook signature, auth header, RFC 9457 headers, encoded secret fail-closed redaction, non-splitting truncation).
# @TEST-EXEC: zeek $PACKAGE %INPUT > output
# @TEST-EXEC: btest-diff output

global failures: count = 0;

function check(cond: bool, label: string)
	{
	if ( ! cond )
		{
		++failures;
		print fmt("FAIL: %s", label);
		}
	}

event zeek_init()
	{
	# --- Host & URI normalization and classification (H5, L2) ---
	check(Paymos::normalize_host("api.paymos.io") == "api.paymos.io", "norm basic");
	check(Paymos::normalize_host("API.PAYMOS.IO.") == "api.paymos.io", "norm upper + trailing dot");
	check(Paymos::normalize_host("api.paymos.io:80") == "api.paymos.io", "norm port");
	check(Paymos::normalize_host("api.paymos.io:") == "api.paymos.io", "norm empty port (RFC 9110)");
	check(Paymos::normalize_host("api.paymos.io.:8080") == "api.paymos.io", "norm trailing dot + port");
	check(Paymos::normalize_host("  checkout.paymos.io:443 ") == "checkout.paymos.io", "norm whitespace + port");
	check(Paymos::extract_host_from_uri("http://a@b@api.paymos.io:80/v1/time") == "api.paymos.io", "extract host strips to last @");
	check(Paymos::extract_host_from_uri("https://evil.example/https://paymos.io/") == "evil.example", "extract host ignores path URL");
	check(Paymos::extract_uri_path("http://api.paymos.io?secret=abc/foo") == "/", "extract_uri_path cuts ? before /");
	check(Paymos::extract_uri_path("http://api.paymos.io#frag/bar") == "/", "extract_uri_path cuts # before /");
	check(Paymos::normalize_api_path("/V1//%73andbox/invoices/inv_1/") == "/v1/sandbox/invoices/inv_1", "normalize_api_path case + pct + slashes");
	check(Paymos::is_plaintext_monitored_host("api.paymos.io."), "plaintext api trailing dot");
	check(Paymos::is_plaintext_monitored_host("api.paymos.io:"), "plaintext api empty port");
	check(Paymos::is_plaintext_monitored_host("checkout.paymos.io:80"), "plaintext checkout port");
	check(Paymos::is_plaintext_monitored_host("pay.paymos.io.:8080"), "plaintext pay trailing dot + port");
	check(! Paymos::is_plaintext_monitored_host("api.paymos.io.evil.com"), "reject lookalike");
	check(! Paymos::is_plaintext_monitored_host("app.paymos.io"), "app not in api/checkout set");

	local legacy_host = cat("sandbox", ".paymos.io");
	check(Paymos::is_non_canonical_paymos_host(legacy_host), "detect non-canonical sandbox subdomain");
	check(Paymos::is_non_canonical_paymos_host(cat(legacy_host, ".:443")), "detect non-canonical trailing dot + port");
	check(Paymos::is_non_canonical_paymos_host(cat("sandbox.api", ".paymos.io")), "detect sandbox.api subdomain");
	check(Paymos::is_non_canonical_paymos_host(cat("test", ".paymos.io")), "detect test subdomain");
	check(Paymos::is_non_canonical_paymos_host(cat("testnet", ".paymos.io")), "detect non-canonical testnet subdomain");
	check(! Paymos::is_non_canonical_paymos_host("api.paymos.io"), "api.paymos.io is canonical");
	check(! Paymos::is_non_canonical_paymos_host("checkout.paymos.io"), "checkout.paymos.io is canonical");

	# --- Route classification (H3) ---
	check(Paymos::route_required_key_kind("GET", "/v1/time") == "anonymous", "GET /v1/time anonymous");
	check(Paymos::route_required_key_kind("GET", "/") == "public", "GET / public");
	check(Paymos::route_required_key_kind("GET", "/health") == "public", "GET /health public");
	check(Paymos::route_required_key_kind("HEAD", "/health") == "public", "HEAD /health public");
	check(Paymos::route_required_key_kind("GET", "/robots.txt") == "public", "GET /robots.txt public");
	check(Paymos::route_required_key_kind("GET", "/openapi/v1.json") == "public", "GET /openapi/v1.json public");
	check(Paymos::route_required_key_kind("GET", "/swagger/index.html") == "public", "GET /swagger public");
	check(Paymos::route_required_key_kind("GET", "/scalar") == "public", "GET /scalar public");
	check(Paymos::route_required_key_kind("POST", "/v1/invoices") == "payment", "POST /v1/invoices payment");
	check(Paymos::route_required_key_kind("POST", "/v1/withdrawals") == "payout", "POST /v1/withdrawals payout");

	# --- Strict Hosted Checkout URL validator ---
	check(Paymos::is_valid_checkout_url("https://checkout.paymos.io/invoice/inv_74BPZFhr9qy9Uz2fbRkdJX"), "valid checkout.paymos.io");
	check(Paymos::is_valid_checkout_url("https://pay.paymos.io/i/inv_prod_1"), "valid pay.paymos.io");
	check(! Paymos::is_valid_checkout_url("http://checkout.paymos.io/invoice/inv_1"), "reject http checkout");
	check(! Paymos::is_valid_checkout_url("https://checkout.paymos.io/invoice/inv_1?a=1"), "reject query ?");
	check(! Paymos::is_valid_checkout_url("https://checkout.paymos.io/invoice/inv_1#frag"), "reject fragment #");
	check(! Paymos::is_valid_checkout_url("https://checkout.paymos.io/invoice/inv%2f1"), "reject percent %");
	check(! Paymos::is_valid_checkout_url("https://checkout.paymos.io/invoice/../inv_1"), "reject traversal ..");
	check(! Paymos::is_valid_checkout_url("https://checkout.paymos.io/invoice/inv..1"), "reject inline ..");
	check(! Paymos::is_valid_checkout_url("https://checkout.paymos.io:443/invoice/inv_1"), "reject explicit :443");
	check(! Paymos::is_valid_checkout_url("https://checkout.paymos.io./invoice/inv_1"), "reject trailing dot");
	check(! Paymos::is_valid_checkout_url("https://user@checkout.paymos.io/invoice/inv_1"), "reject userinfo");
	check(! Paymos::is_valid_checkout_url("https://checkout.paymos.io@evil.com/invoice/inv_1"), "reject userinfo host spoof");
	check(! Paymos::is_valid_checkout_url(cat("https://paymos.io", "/pay/inv_1")), "reject wrong host /pay");
	check(! Paymos::is_valid_checkout_url(cat("https://paymos.io", "/i/inv_1")), "reject wrong host /i");
	check(! Paymos::is_valid_checkout_url("https://api.paymos.io/invoice/inv_1"), "reject api host");
	check(! Paymos::is_valid_checkout_url("https://evil.example/invoice/inv_1"), "reject unknown host");
	check(! Paymos::is_valid_checkout_url("https://checkout.paymos.io/i/inv_1"), "reject wrong path on checkout host");
	check(! Paymos::is_valid_checkout_url("https://pay.paymos.io/invoice/inv_1"), "reject wrong path on pay host");
	check(! Paymos::is_valid_checkout_url("https://checkout.paymos.io/invoice/"), "reject empty id");
	check(! Paymos::is_valid_checkout_url("https://checkout.paymos.io/invoice/inv_1/extra"), "reject extra path");
	check(! Paymos::is_valid_checkout_url("https://checkout.paymos.io/invoice/inv_1\n"), "reject newline");

	# --- Unix timestamp validator ---
	check(Paymos::is_valid_unix_timestamp("1700000000"), "valid unix ts");
	check(Paymos::is_valid_unix_timestamp("253402300799"), "valid max unix ts");
	check(! Paymos::is_valid_unix_timestamp("253402300800"), "reject overflow unix ts");
	check(! Paymos::is_valid_unix_timestamp("0"), "reject zero ts");
	check(! Paymos::is_valid_unix_timestamp("-1"), "reject negative ts");
	check(! Paymos::is_valid_unix_timestamp("01700000000"), "reject leading zero ts");
	check(! Paymos::is_valid_unix_timestamp("1700000000000"), "reject millis 13-digit ts");
	check(! Paymos::is_valid_unix_timestamp("abc"), "reject alpha ts");
	check(! Paymos::is_valid_unix_timestamp("1700000000 "), "reject trailing space ts");

	# --- Webhook signature header validator ---
	local good_hex = "8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b";
	local rot_hex = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";
	local upper_hex = "8F62822925C2D12AF1B822EDCC1E9392CE064C20D003CBBC11F131485348005B";

	local r = Paymos::validate_webhook_signature_header(fmt("t=1700000000,v1=%s", good_hex), 1700000000.0, 300secs, T);
	check(r$valid && r$v1_count == 1 && r$timestamp == 1700000000, "valid single v1");

	r = Paymos::validate_webhook_signature_header(fmt("t=1700000000,v1=%s,v1=%s", rot_hex, good_hex), 1700000300.0, 300secs, T);
	check(r$valid && r$v1_count == 2, "valid rotation v1 at exact +300s boundary");

	r = Paymos::validate_webhook_signature_header(fmt("t=1700000000,v1=%s", good_hex), 1699999700.0, 300secs, T);
	check(r$valid, "valid at exact -300s boundary");

	r = Paymos::validate_webhook_signature_header(fmt("t=1700000000,v1=%s", good_hex), 1700000301.0, 300secs, T);
	check(! r$valid && r$reason == "stale_timestamp", "reject stale +301s");

	r = Paymos::validate_webhook_signature_header(fmt("t=1700000000,v1=%s", good_hex), 1699999699.0, 300secs, T);
	check(! r$valid && r$reason == "future_timestamp", "reject future -301s");

	r = Paymos::validate_webhook_signature_header(fmt("t=1700000000,v1=%s", upper_hex), 1700000000.0, 300secs, T);
	check(! r$valid && r$reason == "uppercase_hex_signature", "reject uppercase hex");

	r = Paymos::validate_webhook_signature_header(fmt("t=1700000000,v1=%s,extra=1", good_hex), 1700000000.0, 300secs, T);
	check(! r$valid && r$reason == "unexpected_signature_token", "reject extra token");

	r = Paymos::validate_webhook_signature_header(fmt("t=abc,v1=%s", good_hex), 1700000000.0, 300secs, T);
	check(! r$valid && r$reason == "invalid_timestamp_value", "reject non-numeric timestamp");

	r = Paymos::validate_webhook_signature_header(fmt("t=0,v1=%s", good_hex), 1700000000.0, 300secs, T);
	check(! r$valid && r$reason == "invalid_timestamp_value", "reject zero timestamp");

	r = Paymos::validate_webhook_signature_header(fmt("t=-5,v1=%s", good_hex), 1700000000.0, 300secs, T);
	check(! r$valid && r$reason == "invalid_timestamp_value", "reject negative timestamp");

	r = Paymos::validate_webhook_signature_header(fmt("t=1700000000,t=1700000001,v1=%s", good_hex), 1700000000.0, 300secs, T);
	check(! r$valid && r$reason == "duplicate_timestamp_token", "reject duplicate t=");

	r = Paymos::validate_webhook_signature_header(fmt("t=1700000000,,v1=%s", good_hex), 1700000000.0, 300secs, T);
	check(! r$valid && r$reason == "empty_signature_segment", "reject empty comma segment");

	r = Paymos::validate_webhook_signature_header("t=1700000000,v1=deadbeef", 1700000000.0, 300secs, T);
	check(! r$valid && r$reason == "malformed_v1_signature", "reject short hex");

	# --- Authorization header validator ---
	local valid_b64 = "AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=";
	local ar = Paymos::validate_authorization_header(fmt("HMAC-SHA256 pk_test_key:%s", valid_b64));
	check(ar$valid && ar$key_kind == "payment" && ar$key_env == "sandbox", "valid payment test auth");

	ar = Paymos::validate_authorization_header(fmt("HMAC-SHA256 rk_live_key1:%s", valid_b64));
	check(ar$valid && ar$key_kind == "payout" && ar$key_env == "live", "valid payout live auth");

	ar = Paymos::validate_authorization_header(cat("Bear", "er ", "pk_test_key"));
	check(! ar$valid && ar$reason == "non_canonical_auth_scheme", "reject non-HMAC scheme");

	ar = Paymos::validate_authorization_header(fmt("HMAC-SHA256 %s:%s", cat("sk_", "live_", "abc"), valid_b64));
	check(! ar$valid && ar$reason == "invalid_api_key_format", "reject secret prefix in auth key id");

	ar = Paymos::validate_authorization_header("HMAC-SHA256 pk_test_key:notvalidb64");
	check(! ar$valid && ar$reason == "invalid_hmac_signature_encoding", "reject malformed base64");

	# --- RFC 9457 Content-Type, quote-aware Cache-Control, Fetch nosniff (M1) ---
	check(Paymos::has_problem_json_content_type("application/problem+json"), "problem+json bare");
	check(Paymos::has_problem_json_content_type("application/problem+json; charset=utf-8"), "problem+json charset");
	check(Paymos::has_problem_json_content_type("  APPLICATION/PROBLEM+JSON ; charset=utf-8"), "problem+json case-insensitive");
	check(! Paymos::has_problem_json_content_type("application/json"), "reject application/json");
	check(! Paymos::has_problem_json_content_type("application/problem+json-extra"), "reject suffix spoof");

	check(Paymos::has_cache_control_token("no-store", "no-store"), "cc exact no-store");
	check(Paymos::has_cache_control_token("private, no-store", "no-store"), "cc private, no-store");
	check(Paymos::has_cache_control_token("no-cache, NO-STORE, max-age=0", "no-store"), "cc mixed case");
	check(Paymos::has_cache_control_token("ext=\"quoted\\\",no-store\", no-store", "no-store"), "cc escaped quote then real no-store");
	check(! Paymos::has_cache_control_token("private=\"no-store\", max-age=60", "no-store"), "cc reject quoted value no-store");
	check(! Paymos::has_cache_control_token("ext=\"a, no-store, b\", max-age=0", "no-store"), "cc reject comma inside quoted string");
	check(! Paymos::has_cache_control_token("x-no-store", "no-store"), "cc reject prefix spoof");
	check(! Paymos::has_cache_control_token("no-store-extra", "no-store"), "cc reject suffix spoof");
	check(! Paymos::has_cache_control_token("no-store=1", "no-store"), "cc reject param token");
	check(! Paymos::has_cache_control_token("private, no-cache", "no-store"), "cc reject no-cache only");

	check(Paymos::has_nosniff_header_vec(vector("nosniff")), "nosniff single");
	check(Paymos::has_nosniff_header_vec(vector("NOSNIFF, extra")), "nosniff first token");
	check(! Paymos::has_nosniff_header_vec(vector("bogus, nosniff")), "nosniff reject second token");
	check(! Paymos::has_nosniff_header_vec(vector("bogus", "nosniff")), "nosniff reject second header");
	check(! Paymos::has_nosniff_header_vec(vector()), "nosniff reject empty");

	# --- Encoded secrets, fail-closed redaction, snake_case isolation, non-splitting truncation (C1, C3, H4, M3) ---
	local fake_sk = cat("sk_", "live_", "sentinel_987654321");
	local fake_rs = cat("rs_", "test_", "payout_987654321");
	local fake_wh = cat("whsec_", "webhook_987654321");
	local fake_pk = cat("pk_", "live_", "pub_987654321");
	local fake_rk = cat("rk_", "live_", "pay_987654321");

	check(Paymos::contains_secret_leak(cat("/v1/invoices?secret=", fake_sk)), "detect sk_live_");
	check(Paymos::contains_secret_leak(cat("X=", fake_rs)), "detect rs_test_");
	check(Paymos::contains_secret_leak(cat("token=", fake_wh)), "detect whsec_");
	check(Paymos::contains_secret_leak(cat("/v1/invoices?q=%3D", fake_sk)), "detect %3Dsk_live_");
	check(Paymos::contains_secret_leak(cat("/v1/invoices?q=%73k_", "live_enc123")), "detect %73k_live_");
	check(Paymos::contains_secret_leak(cat("/v1/invoices?q=sk%255F", "live%255Fdbl123")), "detect double-encoded sk%255Flive%255F");
	check(Paymos::contains_secret_leak(cat("/v1/invoices?q=sk\\u005f", "live\\u005fjson123")), "detect json \\u005f");
	check(Paymos::contains_secret_leak(cat("/v1/invoices?q=\\u0073k_", "live_json234")), "detect json \\u0073");
	check(! Paymos::contains_secret_leak("/v1/invoices?task_live_mode=1&cors_test_1=ok&foo_sk_test_mode=1"), "no FP on English & snake_case");
	check(Paymos::contains_api_key_in_query(cat("api_key=", fake_pk)), "detect pk_live_ in query");
	check(Paymos::contains_api_key_in_query(cat("key=", fake_rk)), "detect rk_live_ in query");
	check(! Paymos::contains_api_key_in_query("spark_live_1=ok&my_pk_live_flag=1&my%5Fpk_live_flag=1"), "no FP on spark_live_ or snake_case");

	# Verify fail-closed redaction on every C1/H4 obfuscated payload.
	local r_pct3d = Paymos::redact_secrets(cat("/v1/invoices?q=%3D", fake_sk));
	check(! ("sentinel_" in r_pct3d) && "[REDACTED]" in r_pct3d, "redact %3Dsk_live_");

	local r_pct73 = Paymos::redact_secrets(cat("/v1/invoices?q=%73k_", "live_OBF_73"));
	check(r_pct73 == "[REDACTED]", "fail-closed redact %73k_live_");

	local r_pct20_hmac = Paymos::redact_secrets(cat("/v1/invoices?q=%20", fake_pk, ":", valid_b64));
	check(! ("pub_987654321" in r_pct20_hmac) && ! (valid_b64 in r_pct20_hmac) && "[REDACTED]" in r_pct20_hmac, "redact %20pk_live_:<b64>");

	local r_dbl = Paymos::redact_secrets(cat("/v1/invoices?q=sk%255F", "live%255FDBL_99"));
	check(! ("DBL_99" in r_dbl) && "[REDACTED]" in r_dbl, "redact double-encoded sk%255Flive%255F");

	local r_u5f = Paymos::redact_secrets(cat("/v1/invoices?q=sk\\u005f", "live\\u005fU5F_99"));
	check(! ("U5F_99" in r_u5f) && "[REDACTED]" in r_u5f, "redact json \\u005f");

	local r_u73 = Paymos::redact_secrets(cat("/v1/invoices?q=\\u0073k_", "live_U73_99"));
	check(r_u73 == "[REDACTED]", "fail-closed redact json \\u0073");

	local r_h48 = Paymos::redact_secrets(cat("%48MAC-SHA256%20tok:", valid_b64));
	check(r_h48 == "[REDACTED]", "fail-closed redact %48MAC-SHA256");

	local r_nested_u73 = Paymos::redact_secrets(cat("/v1/invoices?q=%255Cu0073k_", "live_NEST_U73"));
	check(r_nested_u73 == "[REDACTED]", "fail-closed redact %255Cu0073k_live_");
	check(Paymos::contains_secret_leak(cat("/v1/invoices?q=%255Cu0073k_", "live_NEST_U73")), "detect %255Cu0073k_live_");

	local r_triple_u = Paymos::redact_secrets(cat("/v1/invoices?q=sk%25255F", "live%25255FTRIPLE_U"));
	check(r_triple_u == "[REDACTED]", "fail-closed redact sk%25255Flive%25255F");
	check(Paymos::contains_secret_leak(cat("/v1/invoices?q=sk%25255F", "live%25255FTRIPLE_U")), "detect sk%25255Flive%25255F");

	local r_triple_73 = Paymos::redact_secrets(cat("/v1/invoices?q=%252573k_", "live_TRIPLE_73"));
	check(r_triple_73 == "[REDACTED]", "fail-closed redact %252573k_live_");
	check(Paymos::contains_secret_leak(cat("/v1/invoices?q=%252573k_", "live_TRIPLE_73")), "detect %252573k_live_");

	local r_b42 = Paymos::redact_secrets("%42earer%20SECRET_BEARER_42");
	check(r_b42 == "[REDACTED]", "fail-closed redact %42earer%20");

	local r_a41 = Paymos::redact_secrets("%41uthorization:%20SECRET_AUTH_41");
	check(r_a41 == "[REDACTED]", "fail-closed redact %41uthorization:%20");

	local r_v1_pct = Paymos::redact_secrets(fmt("t=1700000000,V1%%3D%s", good_hex));
	check(! (good_hex in r_v1_pct) && "[REDACTED]" in r_v1_pct, "redact case-insensitive v1%3D");

	# Verify C3: safe_log_string NEVER splits [REDACTED] at any truncation boundary.
	local boundary_src = cat("/v1/invoices?secret=", fake_sk, "&tail=end");
	local lens: vector of count = vector(24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34);
	for ( li in lens )
		{
		local lim = lens[li];
		local truncated = Paymos::safe_log_string(boundary_src, lim);
		check(! ("sentinel_" in truncated), fmt("no secret at len %d", lim));
		check(! (/\[R(E(D(A(C(T(E(D)?)?)?)?)?)?)?\.\.\.$/ in truncated), fmt("never split [REDACTED] at len %d (%s)", lim, truncated));
		check(|truncated| <= lim, fmt("bounded at len %d", lim));
		}

	# Verify HMAC and v1 signatures are also redacted cleanly.
	local sig_line = fmt("Authorization: HMAC-SHA256 pk_live_abc:%s", valid_b64);
	local safe_sig = Paymos::safe_log_string(sig_line, 128);
	check(! (valid_b64 in safe_sig) && "[REDACTED]" in safe_sig, "HMAC auth header redacted");

	local wh_line = fmt("t=1700000000,v1=%s", good_hex);
	local safe_wh = Paymos::safe_log_string(wh_line, 128);
	check(! (good_hex in safe_wh) && "v1=[REDACTED]" in safe_wh, "v1 webhook signature redacted");

	print fmt("validator_failures=%d", failures);
	if ( failures > 0 )
		exit(1);
	}
