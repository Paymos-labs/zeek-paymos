##! Paymos Merchant API v1 and webhook passive security monitor for Zeek.
##!
##! Loads canonical Paymos catalog constants, strict validators, and passive HTTP
##! detectors that emit structured telemetry to ``paymos.log`` and raise targeted
##! ``Notice::Type`` alerts scoped strictly to Paymos traffic.

@load ./consts
@load ./validators
@load ./main
