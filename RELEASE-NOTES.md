# 0.2.11

- fix(security): CWE-345 — prior-owner confirmations cryptographically verified against the EIP-712 SafeTx digest (ECDSA recovery must match claimed owner; ≥1 verified confirmation required, fail closed)
- fix(tool): cosign_detail execute signature aligned to SDK convention (toolCallId, params) with agent guard
- test: 4 regression tests for verification primitive (forged rejection, field-sensitivity, malformed-sig, real-owner recovery)
