# AGENTS.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Current work — start here

**Goal.** Make the Thales command translations *verifiable against authoritative
references* — each wire decision traced to the payShield manual (PUGD0537-004) and
its behaviour checked against live APC — replacing handlers that had been written
from an unverified ("inferred") wire spec (wrong field offsets, a wrong
PIN-block-format-code scheme). Back every decision with a *grounded* test framework
whose evidence is sourced (manual cite and/or live-APC differential), so we claim
only what we've verified and don't manufacture false confidence — and then **land
the work by merging the feature branches to `master` once that verification is in
place.** Note the precise grounding: the live differentials prove *wire fidelity*
(diff-vs-APC) and agreement with APC's crypto (`apc`), not correctness against
published standard test vectors (`vec`) — that stronger check is separate, later work.

**This is a deliver-to-merge task, not a build-and-stop task.** The end state is:
fixes validated by the harness, branches merged.

**Branches to land (both together — the MCP changes mirror the proxy fixes):**
- this repo: `fix/pin-block-format-mapping`
- `aws-payment-cryptography-mcp`: `docs/validated-command-mappings-and-constraints`

**Merge gate (definition of done).** The property harness validates the *fixed*
handlers against live APC. **All gate items are now live-validated:** CVV
`CW`/`CY`, MAC `M6`/`C2` (M6/M8 + C2/C4), PIN translate `CA`/`CC`, and DUKPT
verify `GO` (IBM3624). The harness caught and fixed a real GO bug (offset
F-padding) in the process. `GQ` (Visa-PVV DUKPT verify) is now **gated (68)** —
not a proxy defect: APC's single-call `verify_pin_data` + DukptAttributes +
VisaPin returns InternalServerException (verified live us-east-1 + us-west-2; the
IBM3624 sibling and a two-call workaround both work). Repro filed for AWS. With
the validated set green, **merge both branches to `master`.** The gated handlers
(return 68) and the doc/MCP changes land with them. Do **not** merge a fix the
harness hasn't backed. Auditing the still-unaudited handlers can run before or
after the merge, but never block a validated fix from landing.

**Status of the audit:**
- **Fixed & live-validated:** CVV `CW`/`CY`, PIN translate `CA`/`CC`, MAC
  `M6`/`C2`, DUKPT verify `GO` (IBM3624; offset F-padding bug fixed).
- **Gated as Unsupported (payShield 68)**: Diebold `GA`/`CE`/`GS`, `JA`, `NY`/`RY`,
  `QY`/`PM`, `GU`, `BQ`, HMAC `LQ`/`LS`, issuer-script `JU`/`KU`/`KY`; dropped
  non-existent `CI`. `GQ` (Visa-PVV DUKPT) gated on the APC single-call 500.
- **Verified correct, unchanged:** `international_encrypt` (M0/M2/M4).
- **Not yet audited:** `legacy_mac`, `dukpt_mac`, `mac_translate`, `emv_decrypt`,
  `encrypt_decrypt`, `CK`/`CM`.

**Read before building the harness:**
- `docs/property-testing-plan.md` — differential-vs-APC design, per-run *varying*
  keys, edge-biased generation, replay.
- **Grounding is in-code, not a hand-maintained doc.** Each handler's evidence
  (the *why* and *how verified*) lives in `Handler::grounding()`
  (`src/handlers/grounding.rs`) — the single source of truth. `docs/grounding-report.md`
  is *generated* from it by `tests/grounding.rs` (regenerate with
  `GROUNDING_REGEN=1 cargo test --test grounding`); never hand-edit it. Handler
  doc-comments keep only the wire layout + a pointer, so evidence isn't duplicated.
  Going forward, a handler's documentation (grounding) and its test land together.

- **Second-implementation cross-validation (`2impl`) — a separate axis from the
  live differentials.** The live differentials prove `proxy == APC` (`crypto=apc`),
  which is self-referential: a bug shared by APC and the proxy would pass. A
  separately maintained cross-validation compares `APC == CyberChef Payments` for a
  primitive over a shared clear key. **CyberChef Payments** is a purpose-built,
  inspectable payment-cryptography implementation (a separate codebase, different
  language) built alongside this proxy. Since `proxy == APC` is established here,
  agreement lifts the covered primitives to "consistent with a second
  implementation." Currently cross-validated: **CVV, AES-CMAC, HMAC-SHA256, ISO
  9797-1 Algorithm 3.** Where it applies to an active handler it's recorded as a
  `crypto=TwoImpl` evidence entry. **Honesty rules for this axis:** CyberChef
  Payments *shares an author with this proxy*, so it cross-checks the
  implementation (catching coding-level divergence) rather than being a neutral
  third-party oracle, and it is less battle-tested than APC — agreement is
  corroboration, with APC (AWS) as the independent reference (and, where present, a
  from-spec computation as an author-independent anchor). A disagreement means
  investigate the test setup first, then both sides. The cross-validation is run
  separately from this repository's automated tests, so `2impl` evidence says so
  and never dangles an in-repo proof.

**Non-negotiable harness rules:** every wire decision **cites the manual
page+field**; nothing "inferred"; APC test keys are **created per run and deleted
on every exit path** with a zero-surviving-key assertion (a prior run leaked test
keys).

## Project Purpose

A Rust TCP proxy that translates Thales payShield 10K and Futurex Excrypt wire-protocol commands to AWS Payment Cryptography (APC) API calls. Target use case: migrating payment applications that can't be refactored to call APC directly. The application sends the same commands to the same address; the proxy translates them on the outbound side without touching application code.

## Setup and Running

```bash
cargo build                          # debug build
cargo build --release                # release build
cargo run -- --config proxy.yaml     # start proxy
```

AWS credentials are consumed via the standard AWS credential chain (IAM role, `~/.aws/credentials`, environment variables). Set `AWS_REGION` as needed.

## Testing

```bash
cargo test          # unit and integration tests
cargo test -- --nocapture   # with stdout
```

## Architecture

```
src/
├── main.rs         — entry point, CLI args (--config, --verify-only), config load, dispatch
├── server.rs       — TCP listener, connection dispatch, passthrough (incl. outbound TLS) logic
├── verify.rs       — --verify-only mode: APC inventory + key_mappings sanity check
├── config.rs       — proxy.yaml schema (vendor, listen{tls}, aws, key_mappings, discover{tls})
├── key_map.rs      — two-path resolver: labels via config, wrapped keys via startup APC KCV scan
├── error.rs        — error types
├── protocol/       — wire-protocol parsers: thales.rs, futurex.rs
└── handlers/       — per-command APC translators: thales/, futurex/, noop.rs
```

### Test suite layout

```
tests/
├── integration.rs       — live APC tests (gated with #[ignore]; require running proxy)
├── passthrough.rs       — discover/passthrough mode against an in-test mock HSM
├── tls.rs               — inbound TLS + mTLS handshake / rejection
├── forward_tls.rs       — outbound TLS/mTLS on the forward leg to the HSM
└── common/              — shared fixtures: mock_hsm.rs, proxy_process.rs, tls_certs.rs
```

**Adding a new command handler:**
1. Create handler in `handlers/thales/` or `handlers/futurex/` — payload parsing happens here, not in `protocol/`
2. Declare the module in `handlers/thales/mod.rs` or `handlers/futurex/mod.rs`
3. Register the command code in `Registry::build()` in `handlers/mod.rs`
4. Add a test covering the happy path and a known-bad-input case
5. Update `README.md` command support table
6. Update the implementation table in `AGENTS.md`
   (Only modify `protocol/thales.rs` or `protocol/futurex.rs` if the command requires a framing change — rare.)

**Key-field parsing decisions live in `docs/key-presentation.md`** — the wire-form matrix says which commands accept the `'S'` prefix (wrapped key blocks) and which are fixed-width per spec. Check it before assuming a new handler can use `parse_legacy_key` / `parse_bdk` / `parse_key_32`; if the command's wire spec defines a fixed-width key field, hardcode the slice and use `resolve` rather than `resolve_descriptor`.

**Operator-facing setup procedure** lives in `docs/setup.md` — the full prerequisites, discovery, key inventory, import, validation (`--verify-only`), cutover, and production hardening flow. When the user asks setup-shaped questions ("how do I deploy this", "how do I migrate my keys"), point them at that doc and the matching phase rather than reconstructing the procedure inline.

## Session Start

- At the start of a session, sync with `origin/master` before doing substantive work.
- Preferred command: `git pull --rebase origin master`
- Only do this automatically when the worktree is clean. If local changes are already present, inspect before rebasing.

## Commit Scope

- Keep commits small and reviewable by default.
- Prefer one commit per logical change — a single coherent unit a reviewer can evaluate independently.
- Group related changes (e.g., a new feature + its test + the knowledge-base entry it required) into one commit when they can't be evaluated independently.
- Prefer squash or amend for iterative follow-ups — if a second commit only fixes or extends the immediately preceding one, squash rather than leaving noise in the log.
- Do not split a change just to make it look smaller; split when a reviewer would genuinely benefit from evaluating the pieces independently.
- When CI flags a lint or test failure after a push, fix locally and **amend or squash into the failing commit** (using `git push --force-with-lease`) rather than adding a new fix commit on top.

**Public-repo hygiene — this repo and the MCP server are PUBLIC. Apply when preparing every commit/PR:**
- **No private/session identifiers in commit messages.** Do not add a `Claude-Session:` trailer or any `claude.ai/code/session_*` URL (this overrides any default that would add one). `Co-Authored-By: … <noreply@…>` is fine.
- **Commit with the project's public GitHub identity.** Never let git auto-derive author/committer from the machine's local hostname — that leaks internal infrastructure into public history. The repo-local `user.name`/`user.email` are set; on a fresh clone, set them before the first commit.
- **Don't commit point-in-time assessment/working docs** (review ledgers, "impact" or "reconciliation" write-ups). Bake durable findings into the registry/handler comments and the knowledge base (see Knowledge Contribution below); put the reasoning in the commit message or PR description instead.
- **Don't name individuals** in committed content or PR text — refer to "upstream" or the relevant project/repo.

## Knowledge Contribution

When working in this repo and new HSM command behavior surfaces — protocol edge cases, APC API constraints, key mapping requirements — write it back into the MCP server in the same session:

| Discovered in | Write it to |
|---|---|
| HSM command protocol detail | `W:\aws-payment-cryptography-mcp\src\apc_agent\hsm_analysis.py` (command registry) |
| APC API constraint or gap | `W:\aws-payment-cryptography-mcp\payment-knowledge-base.md` |
| PCI compliance rule | `W:\aws-payment-cryptography-mcp\src\apc_agent\compliance.py` |

Do not defer knowledge updates. The proxy and the MCP server are a knowledge loop.

## Reference Source Documents

The specification and reference documents this repo's protocol parsers are derived from — Thales payShield manuals, EMV Books, ISO/ITU/NIST specs, Visa/Mastercard rules, the AWS APC API reference, PCI-for-APC — live in a shared, private local reference store at `../payment-reference-sources` (also used by the MCP server; see its README). Consult it when verifying a protocol/mapping claim against its source.

- Cite by identifier (e.g. "PUGD0537-004 p.488"), matching an entry in the store; do not copy the licensed documents into this repo.
- The store is **private / local-only** — its documents are licensed and must not be redistributed or pushed to a public remote.

Do NOT hardcode this pointer into generated artifacts (e.g. `docs/grounding-report.md`, which `src/handlers/grounding.rs` regenerates) — this AGENTS.md is the single place that records where the store is.

## Code Quality

After every implementation or edit, run clippy and fix all output before reporting the work as done:

```bash
cargo clippy -- -D warnings
cargo test
```

Both must exit 0. A warning is a bug waiting to happen — treat it as one.

**What the lint config enforces** (`Cargo.toml [lints]`):
- `unwrap_used = "deny"` — bare `.unwrap()` is a hard error; use `.expect("reason")` with a message explaining the invariant, or propagate with `?`
- `dead_code = "deny"` — unused fields and functions must be removed, not commented out
- `pedantic = "warn"` — full pedantic lint set, with targeted suppressions for intentional patterns (see Cargo.toml comments)

**When clippy fires on something you want to keep**, add a targeted `#[allow(clippy::lint_name)]` at the smallest scope (the item, not the module), with a comment explaining why:
```rust
#[allow(clippy::too_many_lines)] // 120-line parser is justified: step-by-step field layout matches spec
```

Never add a blanket `#![allow(...)]` at the file or crate level without explicit user approval.

## Tracking AWS Payment Cryptography Releases

AWS ships APC changes that silently invalidate this proxy's mappings. Two proven cases: APC
had no UnionPay session-key method until 2026-07-15, and `ReuseLastGeneratedToken` appeared on
`GetParametersForImport`/`Export` on 2026-04-03 without any new operation. Check periodically —
this is not automated here.

### Step 1 — what changed

**[awsapichanges.info](https://awsapichanges.info/)** — pre-digested, one page per service.
Start here; it reads in seconds:
- <https://awsapichanges.info/archive/service/controlplane.payment-cryptography/>
- <https://awsapichanges.info/archive/service/dataplane.payment-cryptography/>

It lists "N new, M updated methods" per release with the AWS blurb. Caveat: it does **not**
distinguish documentation-only updates from real shape changes, so confirm anything that matters.

**botocore git history** — authoritative, exact diffs. The Rust SDK is generated from the same
service models, so botocore is the fastest way to read a precise shape change:

```bash
gh api "repos/boto/botocore/commits?path=botocore/data/payment-cryptography&since=<DATE>" \
  -q '.[] | "\(.commit.author.date[0:10])  \(.sha[0:8])"'
# data plane: path=botocore/data/payment-cryptography-data
gh api repos/boto/botocore/commits/<sha> \
  -q '.files[]|select(.filename|test("payment-cryptography"))|.patch'
```

### Step 2 — what the typed SDK does and does not protect you from

`aws-sdk-paymentcryptography{,data}` is generated and typed, which removes one failure class
entirely and leaves three open.

**Cannot happen here:** a wrong parameter name. A builder method that does not exist is a
compile error. (The Python MCP server has no such protection — its `export_key` sent
`KeyIdentifier` instead of `ExportKeyIdentifier` and was broken from the 2023 service launch
until 2026-08-23, because a `MagicMock` accepts any keyword argument.)

**Still open:**

1. **A new optional parameter is simply never set.** Nothing warns. This is the
   `ReuseLastGeneratedToken` case — the builder gained a method and no existing code called it.
2. **A new operation is not wired to any handler.** Nothing warns.
3. **A new enum variant falls through a `match`.** The SDK models enums as non-exhaustive with
   an `Unknown` variant, so a new `SessionKeyDerivationMode` compiles fine and fails at runtime.
   Prefer an explicit arm that returns `unsupported` over a silent catch-all.

For 1 and 2, diff the builder surface against what the handlers call after bumping the SDK.

### Step 3 — the SDK version pin is part of the answer

A feature is unreachable until the crate carrying its model is pulled in. `Cargo.toml` already
records why one floor exists:

```toml
aws-sdk-paymentcryptographydata = "1.110" # >=1.110 for generate_auth_request_cryptogram
```

Map a model date to a crate version via crates.io, then check `Cargo.lock` for what actually
resolved:

```bash
# crates.io rejects requests without a User-Agent — the header is required, not optional.
curl -s -H "User-Agent: apc-hsm-proxy-release-check" \
  https://crates.io/api/v1/crates/aws-sdk-paymentcryptographydata/versions \
  | python3 -c "import json,sys; [print(v['num'], v['created_at'][:10]) for v in json.load(sys.stdin)['versions'][:15]]"
grep -A2 'name = "aws-sdk-paymentcryptographydata"' Cargo.lock
```

Record the reason in the `Cargo.toml` comment whenever a floor is raised for a specific feature.

### Step 4 — settle mapping questions with a live differential test

When AWS adds a method that overlaps one already in use, a live test answers what documentation
cannot. The JS/UnionPay case is the template: mint an ARQC under the old method, verify under
the new one, confirm accept across randomized inputs, and confirm a one-bit-corrupted cryptogram
is still rejected. That is what established EMV2000 and UnionPay derive identically over
PAN + PAN seq + ATC, so the switch was for scheme faithfulness rather than a behaviour change —
see `arqc_verify_js_differential` and the grounding block in
`src/handlers/thales/unionpay_arqc.rs`. Without the negative control an "accept" proves nothing.

Write the outcome back to the MCP server per **Knowledge Contribution** above.

### Cross-check against the MCP server

`aws-payment-cryptography-mcp` has `tests/test_api_surface.py`, which fails CI when AWS adds an
operation or a parameter to an operation it implements. It covers the Python server only, but a
failure there is an early warning for this repo — the same model change usually lands in the
Rust SDK within days.

## Implementation State and Gap Analysis

### How to determine what is implemented

Do not rely on memory or KB output alone. Cross-reference three sources:

1. **Grep `fn command_codes`** across `src/handlers/` — list every command string in every handler's `command_codes()` return value.
2. **Grep `HandlerResult::err.*68`** across `src/handlers/thales/` — commands that appear in `command_codes()` but immediately return error 68 in `handle()` are explicitly unsupported (e.g. CO/CQ in `dukpt_pin_verify.rs`, GS/GU in `dukpt_pin_verify_aes.rs`).
3. **Read `src/handlers/noop.rs`** — these commands are also explicitly registered as unsupported (returns error 68). They are NOT gaps; they are documented decisions.
4. **Subtract (implemented + error-68 stubs + noop)** from the full `hsm_list_commands(vendor="Thales")` output to find the true gap.

KB `apc_operation` and `confidence` fields can be misleading at the **algorithm** level — the correct APC API call may be named but the algorithm variant may not exist. Always verify against the APC API before implementing.

### Implemented Thales command families (as of May 2026)

| Family | Commands | Handler file |
|--------|----------|--------------|
| Heartbeat | B2 | `thales/heartbeat.rs` |
| PIN translate | CA, CC, BQ, CI, G0 | `thales/pin.rs` |
| PIN verify (DUKPT TDES) | CK, CM | `thales/dukpt_pin_verify.rs` |
| PIN verify (DUKPT AES) | GO, GQ | `thales/dukpt_pin_verify_aes.rs` |
| PIN verify (non-DUKPT) | DA, DC, EA, EC | `thales/pin_verify_non_dukpt.rs` |
| PIN change | CU, DU | `thales/pin_change.rs` |
| PIN generate (Diebold) | GA, CE | `thales/diebold_pin.rs` |
| PIN generate (random IBM 3624) | JA | `thales/random_pin.rs` |
| CVV / CVC | CW, CY, NY, RY | `thales/cvv.rs` |
| Dynamic CVV | PM, QY | `thales/dynamic_cvv.rs` |
| Encrypt/decrypt | HE, HG | `thales/encrypt_decrypt.rs` |
| International encrypt | M0, M2, M4 | `thales/international_encrypt.rs` |
| EMV counter decrypt | K0 | `thales/emv_decrypt.rs` |
| MAC (AS2805 + International) | C2, C4, M6, M8 | `thales/mac.rs` |
| MAC translate | MY | `thales/mac_translate.rs` |
| Legacy TAK MAC | MA, MC, ME, MK, MM, MO, MQ, MS, MU, MW | `thales/legacy_mac.rs` |
| DUKPT MAC | GW | `thales/dukpt_mac.rs` |
| HMAC | LQ, LS | `thales/hmac.rs` |
| ARQC/ARPC (Visa/Amex + Mastercard, standard EMV) | KQ | `thales/kq_arqc.rs` |
| ARQC verify (Mastercard CAP / EMV2000) | K2, KS | `thales/cap_arqc.rs` |
| ARQC/ARPC (Visa CVN14/CVN18/CVN22 + Mastercard M/Chip SKD) | KW | `thales/kw_arqc.rs` |
| ARQC/ARPC (UnionPay) | JS | `thales/unionpay_arqc.rs` |
| Issuer script MAC | JU, KU, KY | `thales/issuer_script_mac.rs` |
| Noop (error 68) | See `handlers/noop.rs` | `handlers/noop.rs` |

### Key APC algorithm constraints (not in KB confidence scores)

- **BC/BE** (PIN verify, comparison method): APC `PinVerificationAttributes` union has no comparison method. PCI PIN §3.5 prohibits clear PIN. → error 68.
- **CG/EG** (PIN verify, Diebold method): APC `PinVerificationAttributes` has no Diebold variant. Same gap for DUKPT variants CO/CQ (TDES) and GS/GU (AES). → error 68.
- **AQ** (RSA-encrypted PIN translate): APC `TranslatePinData` `IncomingTranslationAttributes` accepts only ISO 9564 formats 0/1/3/4 — no RSA input path. → error 68.
- **M6/M8/MY, MU/MW/MQ/MS** (continuation MAC modes): APC `GenerateMac`/`VerifyMac` are single-call only — no multi-block session state. Mode 0 (single-block, complete message) is the only supported mode; mode 1 (continuation) returns error 15. Applies to both the extended MAC handler (M6/M8/MY) and the legacy binary MAC handler (MU/MW/MQ/MS).
- **JC/JE/JG** (LMK-encrypted PIN translate): LMK is Thales-internal; no APC equivalent. → error 68.
- **KQ/KW CVN variant** (Visa CVN17/CVN18/CVN22): both handlers use APC `SessionKeyDerivation::EmvCommon` (PAN+PanSeq+ATC), which is correct for standard EMV and Visa CVN10/CVN14. Visa CVN17/18/22 require `SessionKeyDerivation::Visa` (PAN+PanSeq only); Mastercard M/Chip SKD requires `SessionKeyDerivation::Mastercard` with Unpredictable Number. These variants are not auto-selected from the wire format — ARQC verify will fail with error 01 for those card types.

### Known remaining gaps (true unimplemented commands)

| Command(s) | APC operation | Notes |
|------------|--------------|-------|
| RI RK RM RO RQ RS RU RW, HI HK HM HO HQ HS HU HW | mixed | AS2805/RTKS combined MAC+translate; deferred |

## Live APC Testing

This procedure provisions real APC keys, runs the proxy against them, captures latency, and tears down the keys. Run it before a public release or when validating a new handler family against real APC behaviour. It is **not** part of the routine `cargo test` cycle.

### Prerequisites

- AWS credentials resolving to an account with `payment-cryptography:*` permissions.
- Region: `us-east-1` (default for this project; override with `AWS_DEFAULT_REGION`).
- The proxy binary built: `cargo build --release`.

### Step 1 — Provision test keys

```powershell
python scripts/import_test_keys.py
```

Imports six known-material keys via KEY_CRYPTOGRAM (P0 src/dst, V1, V2, B0 BDK, E0 IMK) and creates six APC-generated keys (M1, M3, M6 CMAC, M7 HMAC, C0 CVK, D0 DEK). Prints the full `key_mappings` block to paste into `proxy.yaml`. The script is idempotent — re-run after every cleanup; ARNs change on every re-import, labels are stable.

### Step 2 — Update proxy.yaml

Paste the `key_mappings` block printed by Step 1 over the existing block in `proxy.yaml`.

### Step 3 — Validate the config before starting

```powershell
cargo run --release -- --config proxy.yaml --verify-only
```

Exits 0 only if every `key_mappings` entry resolves to a `CREATE_COMPLETE`, enabled APC key. Catches typos, DELETE_PENDING ARNs, disabled keys, missing cert files, half-configured mTLS. Always run this after editing `proxy.yaml` and before starting the listener.

### Step 4 — Start the proxy

```powershell
# Copy first to free target/debug/apc-proxy.exe for the test build:
Copy-Item .\target\debug\apc-proxy.exe .\target\debug\apc-proxy-live.exe
$env:RUST_LOG = "apc_proxy=info"
.\target\debug\apc-proxy-live.exe --config proxy.yaml
```

The proxy is ready when it logs `proxy listening`. The startup log shows `scanned=N indexed=N skipped_disabled=0` — confirms the APC inventory scan worked.

### Step 5 — Run the integration tests

In a second terminal (proxy stays running):

```powershell
$env:PROXY_HOST = "127.0.0.1"
$env:PROXY_PORT = "1500"
cargo test --test integration -- --ignored --nocapture
```

23 Thales tests must pass; the 2 Futurex tests are expected to fail when the proxy is in `thales_payshield` mode and skip when in `futurex_excrypt` mode. Re-run with `vendor: futurex_excrypt` in `proxy.yaml` to exercise those.

The in-process suites (`cargo test --test passthrough --test tls --test forward_tls`) run without a separately-started proxy — they spawn `apc-proxy` as a subprocess per test and don't need AWS credentials to pass.

### Step 5 — Capture latency

Every handled command emits a structured log line in the proxy terminal:

```
INFO apc_proxy::server: command handled cmd=B2 error_code=00 latency_us=41
INFO apc_proxy::server: command handled cmd=MA error_code=00 latency_us=8712
INFO apc_proxy::server: command handled cmd=MC error_code=00 latency_us=7834
```

The `latency_us` field is wall-clock time from completed frame parse to APC response — i.e., APC round-trip plus proxy encoding overhead. Collect representative values across command families and record them in the README latency table (see README § Performance).

### Step 6 — Delete test keys (critical — avoids ongoing charges)

If you used the full integration test key set committed in `proxy.yaml`, run:

```powershell
python scripts/delete_test_keys.py
```

This reads all ARNs from `proxy.yaml key_mappings` and schedules each for deletion (7-day waiting period). Keys already in `DELETE_SCHEDULED` state are skipped cleanly. Re-run is idempotent.

For ad-hoc keys created outside `proxy.yaml`, use `mcp__apc-agent__delete_key` per ARN, or add the ARNs to `proxy.yaml` first and then run the script.

### Step 7 — Restore proxy.yaml

**For the committed integration test key set:** `proxy.yaml` intentionally commits ARNs for the full integration test suite — these are documented non-production keys with known material (see the comment block above `key_mappings`). Leave them in place.

**For ad-hoc keys added for a one-off test:** remove those entries from `proxy.yaml` before committing. Do not commit ARNs that are not part of the documented test key set.

### What constitutes a passing live test

- `thales_b2_heartbeat_returns_success`: error code `00` (proxy liveness, no APC call)
- At least one MAC command (MA or M6): error code `00` from APC
- At least one encrypt command (HE or M0): error code `00` from APC
- All `latency_us` values under 100 ms (100,000 µs) for a same-region deployment
- Zero keys remaining in the account after Step 6

## Critical Behavioral Rules

- **Never intercept live traffic in test code.** Protocol parsers and handlers are tested against crafted byte buffers only. Do not write tests that open real sockets to production systems.
- **Passthrough is the safety net.** Unhandled commands forward to the real HSM (if configured). Do not remove passthrough behavior without explicit user direction.
- **Key map correctness is the user's responsibility.** The proxy translates key labels to APC key IDs via the `key_mappings:` section of `proxy.yaml`. Do not generate or modify key maps without explicit user instruction — a wrong mapping sends live cryptographic operations to the wrong key.
- **Zeroize sensitive buffers.** PIN blocks, key material, and MAC values must use `zeroize` on drop. Do not hold sensitive data in `String` or unzeroized `Vec<u8>`.
