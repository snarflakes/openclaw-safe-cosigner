# 0.2.8

- fix(security): MCP07 — decode args exact-first; budget-driven abbreviation shows head+tail+truthful count with ~ marker AND downgrades the Decode line (abbreviated review never passes as complete ✓)
- fix(card): Decode line restored on no-calldata (plain ETH transfer) cards
- feat(security): self-call annotation (to == Safe flagged)
- fix(security): 0.2.6 scan remediations — full selector on unknown calls, Nonce line, cancel-race expected-state guards
