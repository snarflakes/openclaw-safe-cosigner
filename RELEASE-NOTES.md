# 0.2.13

- fix(security): re-audit round — DRAIN RISK refund flag carries full gasToken + refundReceiver identities (never abbreviated) plus exact safeTxGas/baseGas/gasPrice; approve-note trimmed so full-identity refund flags fit the display budget fail-closed; regression tests for token and native refunds
