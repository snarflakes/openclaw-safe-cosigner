# 0.2.14

- fix(security): CWE-451 — completeness claims scoped to ABI parse: Decode lines read 'complete ✓; dest behavior unverified' (and no-args/no-calldata variants), never claiming full behavioral review of the destination contract
- fix(security): CWE-863 — a cryptographically verified prior-owner confirmation must still be in the CURRENT on-chain owner set; a removed owner's historical signature no longer satisfies the threshold precondition (fail closed)
- test: unknown-selector never marked decode-complete; 46/46
