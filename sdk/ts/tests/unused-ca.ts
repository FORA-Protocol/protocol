// A trust root no server presents, for the suites that set `ca` on a leg that must never
// reach a handshake with it.

/** A well-formed root that no server presents: the `ca` of a leg that must refuse, or must
 * never be used, before any handshake. Only its certificate is kept; its key was discarded. */
export const UNUSED_CA = `-----BEGIN CERTIFICATE-----
MIIBvjCCAWWgAwIBAgIUBSal3FqT6isDk/IkQYpVcIBt23IwCgYIKoZIzj0EAwIw
NDEyMDAGA1UEAwwpRk9SQSBTREsgdGVzdCByb290LCBubyBzZXJ2ZXIgcHJlc2Vu
dHMgaXQwIBcNMjYxMTI5MjMzOTU5WhgPMjEyNjExMDUyMzM5NTlaMDQxMjAwBgNV
BAMMKUZPUkEgU0RLIHRlc3Qgcm9vdCwgbm8gc2VydmVyIHByZXNlbnRzIGl0MFkw
EwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAETz+8yXu4ic9TxUZ3YRP9UzyGOfaB35S5
aMW+3HVhOcg9VfzpzTEEhBT0KhlNRLGRaF8JWlDO/iETWM1kY/2CSqNTMFEwHQYD
VR0OBBYEFMleu1CK+dbI/FE4KeIvNnP4/sbIMB8GA1UdIwQYMBaAFMleu1CK+dbI
/FE4KeIvNnP4/sbIMA8GA1UdEwEB/wQFMAMBAf8wCgYIKoZIzj0EAwIDRwAwRAIg
ExmQWXEmUJbj2VL1X7bEQB+8C8XF+U5Fz8C2hwo+EOICIDTssHP06B/H52z2GaBr
ugOvDSerQL0zU5E7bnxsh20m
-----END CERTIFICATE-----
`;
