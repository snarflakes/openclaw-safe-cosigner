# DECODER-MODULES.md — pluggable transaction decoders

Status: **design doc, not implemented** (2026-12-27). No integration code exists
yet; this captures the agreed architecture before any scaffold lands.

## Motivation

The built-in selector registry (src/validate.js) is deliberately small: Safe
governance ops, ERC-20 basics, ERC-721 transfer, WETH deposit/withdraw (~16
selectors). We do **not** want to grow it per-protocol — that scales badly and
every added entry is permanent maintenance. Instead, in-depth decoding becomes a
**modular feature**: users (and third parties) can provide decoders ranging from
100% deterministic to purely LLM-driven, without touching card-generation, card
budget, or fail-closed guarantees.

## Core invariants (unaffected by any decoder)

- The card's `Decode: complete ✓` assertion can only ever be minted by the
  deterministic tier (see trust tiers below).
- LLM output renders as clearly-labeled commentary; it NEVER satisfies
  completeness and NEVER mints a `complete ✓`.
- Card budget stays 512 chars, mandatory-first, overflow = fail closed.
- Flag screening (self-call, drain vector, DELEGATECALL, authority ops) runs in
  core regardless of which decoder produced the reading.

## Decoder contract

A decoder is a module (file, directory, or ClawHub package) exporting:

```js
export default {
  name: "aave-v3",                  // unique provider id
  trust: "deterministic",           // see tiers below
  chains: "*",                      // chainId allowlist, "*" or array like [1, 11155111]
  canDecode: (selector, to, chainId) => boolean | Promise<boolean>,
  decode: async (tx, ctx) => ({
    label: "Aave Pool supply",
    args: [{ name: "asset", value: "0x…" }, …],   // named-args form
    complete: true | false,
    annotations: [ /* same shape as core flags; rendered as ⚠ lines */ ],
    commentary: "…llm-tier text only…",
    notes: "free-form explanation for the human, never parsed",
  }),
};
```

`ctx` carries provider-claimed decode context (raw calldata split by core,
txSummary-so-far, chain metadata, optional network access only if the plugin
config grants it).

**Key design choice (deterministic tier):** providers in the deterministic tier
contribute **ABI/schema data, not decode logic**. The core still performs the
byte-splitting with its own canonical ABI code, so a third-party "decoder"
cannot alter decode mechanics — it can only contribute known selectors and
argument names. LLM-tier providers may run arbitrary code/text but can only
produce labeled commentary.

## Trust tiers

| Tier | What it may assert | Card rendering |
|---|---|---|
| `deterministic` | `complete: true` (schema-verified, byte-exact) | Normal: `Decode: complete ✓` + named args |
| `llm-assisted` | Deterministic skeleton (core splits arg words; LLM fills labels only) | `Decode: complete (llm-assisted names)` + small annotation marker |
| `llm-only` | Nothing — describes only | `Decode: INCOMPLETE — llm interpretation below (NOT machine-verified)` + commentary block |

Rationale: the safety value of the card comes from the machine-verified decode.
LLM text is a convenience voice on top of a completed (or absent) computation;
if the LLM misdescribes, the human re-verifies independently — the same
layering as the bundled `safe-cosign-review` skill (model interprets, never
fabricates).

## Bundling & distribution

- **Bundled by default (inside this plugin):**
  - `decoders/evm-basics/` — any future core-adjacent deterministic additions,
    shipped disabled-by-default unless trivially safe (e.g. zero-arg ERC-4626
    entry points).
  - `decoders/sample-llm/` — reference implementation of the LLM-tier contract.
    **Ships present but disabled**; activation is an explicit config step (aligns
    with install-first-run philosophy and scan reviewer expectations: an inert
    example, not a default-on LLM dependency).
- **External packages:** third parties ship e.g. `cosign-decoder-aave` on
  ClawHub; users opt in via config.
- **Local files:** private/personal decoders via absolute path, no registry.

## Config (illustrative, non-final)

```jsonc
"cosign-gate": {
  "decoders": [
    { "source:": "bundled", "name": "evm-basics" },           // deterministic
    { "source": "clawhub:cosign-decoder-aave" },               // third-party
    { "source": "/home/me/decoders/my-vault", "trust": "deterministic" },
    { "source": "bundled", "name": "sample-llm", "enabled": false }
  ]
}
```

Config changes require gateway restart (existing behavior). Resolution order:
built-in core registry → user list in config order → first `canDecode` win.

## Approval-message sequencing

The plugin's approval pipeline is: gate hook → `requireApproval` payload with a
**single** `description` field → upstream exec-approval registration renders
**one** approval message with an approve/deny affordance. There is **no
separate pre-card message slot** in the hook contract today.

To get the "decoder output message BEFORE the button card" UX, two options:

1. **Inline in card (recommended, current model):** decode results ARE the card
   lines — deterministic tiers fit within the 512 budget; llm-tier commentary
   renders compressed or as a follow-up message after tapping "details".
2. **Two-message flow (needs new plumbing):** the plugin already sends its own
   Telegram result message after a tap (cosign-complete/denied). A pre-card
   decoder message would follow the same path: plugin-side outbound message
   fired when the gate hook runs, before `requireApproval` returns. Caveats:
   message ordering is best-effort (two channel sends race), and the extra
   message is channel-dependent (Telegram direct only; webchat/Control UI
   approval modality has no second-message affordance). Design for this lives
   here, unbuilt, pending a concrete need.

Decision for now: stay with option 1 (single card). Multi-message decode output
is deferred until a real llm-tier decoder makes the card-cramming case common.

## Testing requirements (when built)

- Deterministic provider: byte-exact vs. reference ABI split; malformed ABI
  schema → provider skipped, card still renders from core (fail-closed).
- llm-assisted: LLM labels cannot alter arg values or completness.
- llm-only: `complete` from an llm-tier provider is ignored (forced false).
- Chain allowlist honored.
- Disabled provider produces zero decode effect.
