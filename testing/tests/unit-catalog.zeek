# @TEST-DOC: Verify canonical Paymos catalog constants (assets, networks, statuses, webhook events, hosts).
# @TEST-EXEC: zeek $PACKAGE %INPUT > output
# @TEST-EXEC: btest-diff output

event zeek_init()
	{
	local failures: count = 0;

	if ( Paymos::api_host != "api.paymos.io" ) ++failures;
	if ( Paymos::api_base_url != "https://api.paymos.io" ) ++failures;
	if ( Paymos::dashboard_host != "app.paymos.io" ) ++failures;
	if ( |Paymos::checkout_hosts| != 2 || "checkout.paymos.io" !in Paymos::checkout_hosts || "pay.paymos.io" !in Paymos::checkout_hosts ) ++failures;

	# Strict separation: 4 stablecoins (2 decimals) + 1 gold-backed XAUT (6 decimals).
	if ( |Paymos::stablecoins| != 4 ) ++failures;
	if ( ! Paymos::is_stablecoin("USDT") || ! Paymos::is_stablecoin("USDC") || ! Paymos::is_stablecoin("USD1") || ! Paymos::is_stablecoin("DAI") ) ++failures;
	local gold_asset = "XAUT";
	if ( Paymos::is_stablecoin(gold_asset) ) ++failures;

	if ( |Paymos::gold_backed_assets| != 1 ) ++failures;
	if ( ! Paymos::is_gold_backed_asset("XAUT") || Paymos::is_gold_backed_asset("USDT") ) ++failures;

	if ( |Paymos::supported_assets| != 5 ) ++failures;
	if ( Paymos::asset_invoice_decimals["USDT"] != 2 || Paymos::asset_invoice_decimals["XAUT"] != 6 ) ++failures;

	# 13 deposit networks vs 11 withdrawal networks (NEAR and SUI deposit-only).
	if ( |Paymos::deposit_networks| != 13 ) ++failures;
	if ( |Paymos::withdrawal_networks| != 11 ) ++failures;
	if ( |Paymos::deposit_only_networks| != 2 ) ++failures;
	if ( ! Paymos::is_deposit_network("NEAR") || ! Paymos::is_deposit_network("SUI") ) ++failures;
	if ( Paymos::is_withdrawal_network("NEAR") || Paymos::is_withdrawal_network("SUI") ) ++failures;
	if ( ! Paymos::is_deposit_only_network("NEAR") || ! Paymos::is_deposit_only_network("SUI") ) ++failures;
	if ( ! Paymos::is_withdrawal_network("TRC20") || ! Paymos::is_withdrawal_network("PLASMA") ) ++failures;
	if ( Paymos::is_deposit_only_network("TON") ) ++failures;

	# 9 canonical InvoiceStatus values.
	if ( |Paymos::invoice_statuses| != 9 ) ++failures;
	for ( st in set("awaiting_client", "awaiting_payment", "confirming", "underpaid_waiting", "paid", "paid_over", "underpaid", "expired", "cancelled") )
		{
		if ( ! Paymos::is_valid_invoice_status(st) ) ++failures;
		}
	if ( Paymos::is_valid_invoice_status("pending") ) ++failures;

	# 18 canonical webhook events (9 invoice + 6 withdrawal + 3 payment channel deposit).
	if ( |Paymos::webhook_events| != 18 ) ++failures;
	for ( ev in set(
		"invoice.awaiting_payment",
		"invoice.confirming",
		"invoice.underpaid_waiting",
		"invoice.paid",
		"invoice.paid_over",
		"invoice.underpaid",
		"invoice.expired",
		"invoice.cancelled",
		"invoice.paid_late",
		"withdrawal.created",
		"withdrawal.processing",
		"withdrawal.completed",
		"withdrawal.failed",
		"withdrawal.cancelled",
		"withdrawal.completion_rewound",
		"payment_channel.deposit.confirming",
		"payment_channel.deposit.reorged",
		"payment_channel.deposit.confirmed"
	) )
		{
		if ( ! Paymos::is_valid_webhook_event(ev) ) ++failures;
		}
	if ( Paymos::is_valid_webhook_event("invoice.unknown") ) ++failures;

	print fmt("catalog_failures=%d stablecoins=%d gold=%d deposit_nets=%d withdrawal_nets=%d statuses=%d events=%d",
		failures,
		|Paymos::stablecoins|,
		|Paymos::gold_backed_assets|,
		|Paymos::deposit_networks|,
		|Paymos::withdrawal_networks|,
		|Paymos::invoice_statuses|,
		|Paymos::webhook_events|);

	if ( failures > 0 )
		exit(1);
	}
