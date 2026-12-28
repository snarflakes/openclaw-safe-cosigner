# 0.2.12

- fix(security): CWE-451 audit round — cosign_detail emits full unabbreviated detail (imported buildTxSummary, stored-txSummary fallback, complete calldata, verbatim decoded args, all refund fields); exact wei always (no head+count); exact fractional ETH (no ~ marker); card ladder now measured exact-first (abbreviation only when exact set exceeds budget, never merely because a value is long)
- fix(manifest): signerBackend + optiga config schema declared (additionalProperties:false no longer rejects live config)
- docs(README): tool-exposure checklist updated to six tools incl. cosign_detail — agent-allowlisting reminder after install
- docs: hot-sync checklist (manifest ships with code)
