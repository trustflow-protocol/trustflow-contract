# ⛓️ TrustFlow Contract

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Rust](https://img.shields.io/badge/Rust-1.74.0-orange)](https://www.rust-lang.org/)
[![Soroban SDK](https://img.shields.io/badge/Soroban_SDK-20.0.0-blue)](https://soroban.stellar.org/)

> **Battle-tested Soroban smart contracts powering TrustFlow's decentralized escrow protocol.**

TrustFlow Contract is the on-chain layer of the TrustFlow Protocol — a suite of Rust smart contracts deployed on the Stellar/Soroban network. It handles milestone-based escrow, community dispute resolution, fee management, oracle integration, and on-chain governance for the gig economy.

---

## ✨ Core Features

- 🔒 **Milestone Escrow**: Trustless vault contracts that release funds tranche-by-tranche as work is approved.
- ⚖️ **Dispute Resolution**: Decentralized courtroom with juror voting, settlement logic, and appeals.
- 🏛️ **On-Chain Governance**: Protocol parameter changes governed by token holders.
- 🔮 **Oracle Integration**: External price feeds and data anchoring for real-world settlement.
- 💸 **Fee Engine**: Configurable fee collection and distribution across protocol participants.
- 🪙 **Abundance Token**: Native fungible token contract for protocol incentives.
- 🌱 **Crowdfund Contract**: Milestone-based fundraising with built-in accountability.

---

## 🗂️ Project Structure

```
contracts/
├── src/                    # Core protocol contracts
│   ├── dispute.rs          # Dispute creation, voting, and resolution
│   ├── settlement.rs       # Fund release and settlement logic
│   ├── governance.rs       # On-chain governance and voting
│   ├── oracle.rs           # External data feed integration
│   ├── fee.rs              # Fee collection and distribution
│   ├── storage.rs          # Persistent contract storage definitions
│   ├── types.rs            # Shared data types and structs
│   ├── events.rs           # Contract event definitions
│   └── errors.rs           # Error codes and handling
├── abundance/              # Abundance token (SAC-compatible fungible token)
├── crowdfund/              # Crowdfund contract
scripts/
├── deploy.sh               # Deploy contracts to network
├── migrate.sh              # Run contract migrations
├── seed.sh                 # Seed test data
└── setup.sh                # Environment setup
tests/
├── escrow.test.ts          # Escrow contract tests
├── dispute.test.ts         # Dispute resolution tests
├── auth.test.ts            # Auth and access control tests
├── stellar.test.ts         # Stellar network integration tests
└── integration.test.ts     # Full end-to-end integration tests
```

---

## 🚀 Getting Started

### Prerequisites

- Rust >= 1.74.0
- Soroban CLI
- Stellar account funded on testnet

### Install Rust & Soroban CLI

```bash
rustup target add wasm32-unknown-unknown
cargo install --locked soroban-cli
```

### Build Contracts

```bash
make build
# or
cargo build --target wasm32-unknown-unknown --release
```

### Deploy to Testnet

```bash
./scripts/setup.sh
./scripts/deploy.sh testnet
```

### Run Tests

```bash
cargo test
```

---

## 📖 Contract Reference

### Escrow / Dispute Flow

1. Client creates an escrow vault via the SDK or backend API.
2. Funds are locked into the contract.
3. Milestones are released as work is approved.
4. If disputed, jurors vote on-chain — settlement is executed automatically.

### Governance

Protocol parameters (fees, quorum thresholds, juror rewards) are controlled by on-chain proposals and token-weighted voting.

### Oracle

Price feeds are anchored via the oracle contract, enabling USDC-denominated payouts at fair market rates.

### State Archival & TTL Bump Strategy

Soroban archives `persistent` and `instance` storage entries once their time-to-live (TTL) expires; an archived entry can only be read again after a separate `RestoreFootprintOp`. Because TrustFlow escrows and disputes are often long-lived (milestone projects, jurors slow to vote), the `trustflow` contract (`contracts/trustflow/src/lib.rs`) manages this explicitly instead of relying on the SDK's short default TTL:

- Every persistent write (escrow, dispute, votes, juror stake) is immediately followed by a TTL bump to a 90-day horizon, refreshed once the entry drops under 30 days remaining.
- The contract **instance** (admin/token/config) is bumped on the same 90-day/30-day schedule on every call. This is intentional: the instance must outlive any single escrow's dormancy window, since a call is needed just to invoke anything — including the maintenance calls below — and an archived instance bricks the whole contract, not just one escrow.
- `bump_escrow_ttl(escrow_id)` and `bump_juror_stake_ttl(juror)` are permissionless maintenance entrypoints a keeper/cron job can call periodically to keep a fully dormant escrow or an idle juror's stake alive without mutating any state. Both emit events (`EscrowTtlBumped`) for indexers to track rent health.

---

### Atomic Partial-Milestone Release with Fee Split to Treasury

`release_milestone_tranche(escrow_id, milestone_index, gross_amount, caller)` (in `contracts/trustflow/src/lib.rs`) lets a depositor release a milestone's funded amount in one or more partial tranches, splitting a protocol fee to the treasury atomically in the same call:

- **Default fee & treasury**: `initialize` sets a default protocol fee of **50 bps (0.50%)**, paid to the **admin** address, without changing the existing `initialize(admin, token, slash_bps)` signature. The admin can raise or lower the global default fee (up to a **1,000 bps / 10% cap**) via `set_fee_bps`, and repoint the global default treasury via `set_treasury` — both require the stored admin's authorization. `get_fee_bps`/`get_treasury` expose the current global defaults; there are no getters for per-escrow or per-milestone accounting, which is internal contract state.
- **Per-escrow fee snapshot**: `create_escrow` and `init_escrow` both snapshot the current global fee bps and treasury address onto the escrow at creation time. Later `set_fee_bps`/`set_treasury` calls only affect escrows created afterward — an escrow's fee terms never change mid-flight.
- **Cumulative fee-delta rounding**: each tranche's fee is charged as `cumulative_fee(released_after) - cumulative_fee(released_before)`, where `cumulative_fee(x) = floor(x * fee_bps / 10_000)` is computed with checked, overflow-safe quotient/remainder arithmetic. This guarantees splitting one release into many tranches never changes the total fee collected, and every tranche satisfies `gross_amount = beneficiary_payout + treasury_fee` exactly.
- **Atomic two-recipient settlement**: cumulative-release accounting is validated and persisted *before* any token transfer; the beneficiary payout and treasury fee are then both transferred in the same invocation, and a zero-valued fee is simply skipped. If either transfer fails, Soroban rolls back the entire call, so books can never end up mismatched. A milestone's `approved` flag is set on every authorized release, and the escrow is marked `Settled` only once its full funded amount has been released. `resolve_dispute` transfers only the amount still locked, using checked subtraction (unaffected when no partial release occurred).
- **Event**: each release emits `MilestoneTrancheReleased`, with `escrow_id`/`milestone_index` carried as indexed topics (not duplicated in the event data) so indexers can filter without decoding every event.
- **No new dependencies**: the feature is implemented entirely with the existing `soroban-sdk` primitives already used elsewhere in the contract (persistent storage, checked `i128` arithmetic, events) — no new crates were added.

---

### Weighted Random Juror Selection

Letting every staked juror vote on every dispute doesn't scale — tallying cost grows with the whole registry, not with the dispute — and lets the largest stakers dominate every single ruling. `raise_dispute` now draws a panel of up to 7 jurors via Soroban's PRNG (`env.prng()`), weighted by stake: more stake means a higher chance of being drawn for any *one* dispute, but never a guaranteed seat, so smaller stakers still get a turn across many disputes. Only addresses in the drawn panel may `commit_vote` on that dispute.

- **Registry**: `stake`/`unstake` maintain a `Vec<Address>` of every currently-staked juror, appending on a juror's first stake and removing once a balance drops back to zero. `raise_dispute` reads this to build the candidate pool. Selection runs once, at `raise_dispute` time — staking afterward makes a juror eligible for the *next* dispute raised, not one already in progress.
- **Conflict of interest**: an escrow's own depositor and beneficiary are always excluded from the candidate pool for their own dispute, even if they're separately staked as jurors elsewhere.
- **Algorithm**: classic weighted sampling without replacement — each draw picks a point uniformly in `[0, total_remaining_stake)` and walks the cumulative stake of the remaining candidates to find which one it lands on, then removes that candidate before the next draw. Runs up to 7 times (or until the candidate pool is exhausted, if smaller).
- **Graceful scarcity**: `raise_dispute` never fails due to too few (or zero) eligible jurors — it simply selects whatever's available. An empty panel leaves that dispute unresolvable until someone stakes, the same end state as today when nobody ends up voting.
- **Event**: `JurySelected { escrow_id, jurors }` is emitted once selection completes (`jurors` may be empty); `get_dispute_jurors(escrow_id)` exposes the panel directly for off-chain tooling.
- **PRNG caveat**: per `soroban_sdk::prng`'s own warning, this PRNG is seeded from consensus data that is public and validator-influenced, so it must never be used to keep anything secret. Juror selection doesn't need secrecy — only unpredictability at the moment `raise_dispute` runs, before which no one (including validators deciding transaction order) knows which dispute is about to be raised — so this is a reasonable application of it.
- **No new dependencies**: implemented entirely with `soroban_sdk::Env::prng()` and the existing storage/event primitives.

---

### Voting Consensus Event

`resolve_dispute`'s vote tally, majority-rule ruling (ties favour the depositor), minority-juror slashing, and final payout to the winning party were already implemented — this just closes the one real gap for indexers: there was no single event announcing a dispute's outcome. `JurorSlashed` only fires for slashed minority voters (never on a unanimous vote), and the payout itself is a `transfer` event on the *token* contract, not `trustflow`.

- **Event**: `resolve_dispute` now emits `DisputeResolved { escrow_id, ruling_for_depositor, votes_for_depositor, votes_for_beneficiary, recipient, amount_paid }` once the tally, slashing, and payout all complete — the single source of truth for a dispute's final outcome.
- **No new dependencies.**

---

### Escalating Slash Rate for Repeat-Offender Jurors

Minority-voter slashing already existed, but at a single flat `slash_bps` rate no matter how many times the same juror had been slashed before — a juror who *consistently* votes against the majority paid the same percentage as one who made a single honest mistake. `resolve_dispute` now escalates the rate per offense.

- **Formula**: `escalated_slash_bps(base_bps, prior_offenses) = min(base_bps * (prior_offenses + 1), 10_000)` — a juror's first-ever slash is still charged exactly the configured base rate; each subsequent one (tracked via the existing `JurorSlashCount`) escalates linearly, capped at 100% of their remaining stake.
- **Per-juror, not global**: `prior_offenses` is read from that specific juror's own `JurorSlashCount` — one juror's history never affects another's rate.
- **No new dependencies**: a pure `u64` arithmetic helper (`escalated_slash_bps`) plus one existing storage read reordered to happen before the slash amount is computed instead of after.

---

### `init_escrow` Test Coverage & Two Fund-Lock-Up Fixes

Added comprehensive unit tests for `init_escrow` — the escrow record it stores, multi-milestone sums and ordering, event emission, the fee-config snapshot, the escrow counter incrementing independently across calls, and every rejection path (empty/zero/negative milestone amounts, a mix of valid and invalid milestones in one list, sum overflow, a paused contract). Writing the "zero edge cases for fund lock-up" cases surfaced two real gaps, fixed alongside the tests (both also covered by `create_escrow`, which has the identical pattern):

- **Insufficient depositor balance was an uncaught panic, not a typed error.** `init_escrow`/`create_escrow` called the token client's raw, infallible `transfer()` directly, unlike `release_milestone_tranche`, which already used the existing `try_token_transfer` helper. Switched both to `try_token_transfer`, so insufficient balance now returns `TrustFlowError::TokenTransferFailed` gracefully instead of trapping.
- **A counter overflow could lock funds with no escrow record to reclaim them against.** Both functions transferred the depositor's funds *before* incrementing the escrow-ID counter; if that increment overflowed (`u64::MAX` escrows — astronomically unlikely, but a real correctness edge case), the funds had already moved into the contract with no `EscrowRecord` ever created. Reordered both so the ID is reserved (and the overflow check runs) *before* any token transfer.
- **No new dependencies.**

---

### Maximum Milestone Duration

`init_escrow` previously accepted any `u32` value for a milestone's `release_time` (the ledger sequence before which `release_milestone_tranche` time-locks it), including deadlines so far out they'd lock funds behind an effectively unreachable date.

- **Cap**: `MAX_MILESTONE_DURATION_LEDGERS = 5 * 365 * LEDGERS_PER_DAY` (~5 years at the same ~5s-per-ledger assumption used elsewhere in this contract). `init_escrow` rejects any milestone whose `release_time` exceeds `env.ledger().sequence() + MAX_MILESTONE_DURATION_LEDGERS` with the new `TrustFlowError::MilestoneDeadlineTooFar`.
- **Relative to call time, not genesis**: the cap is measured from the ledger `init_escrow` is actually called on, not a hardcoded absolute value — a deadline is valid as long as it's within 5 years of *now*, however far the chain has already progressed.
- **`release_time: 0`** (no time-lock — always immediately releasable) is always within the cap and unaffected.
- **No new dependencies.**

---

### Minimum Juror Stake for Selection Eligibility

Previously, any positive stake was enough for a juror to be a candidate in `select_jury`'s weighted draw — staking even a trivial amount made someone eligible for case selection.

- **`MinJurorStake`** (default `100`, i.e. "100 USDC" per the issue this implements, interpreted — like every other amount in this token-agnostic contract — as 100 base units of whatever token `initialize` configured, matching the scale this codebase's test suite already uses throughout): the minimum stake a juror must hold to be a `select_jury` candidate. Admin-configurable via `set_min_juror_stake` / readable via `get_min_juror_stake`; setting it to `0` disables the requirement entirely.
- **Selection-only, not a staking requirement**: `stake()` itself is unaffected — a juror can still stake any positive amount and will appear in the registry, they simply won't be drawn into a panel until their stake clears the bar. A change to the minimum only affects disputes raised afterward; an already-selected panel is never retroactively altered.
- **No new dependencies.**

---

### Dispute Quorum Requirement (bug fix)

`resolve_dispute` already had a firm reveal-window deadline (added alongside commit-reveal voting) — it could not be called early, and a colluding juror could not force resolution before the window closed. But its only participation check was `voters.is_empty()`: **any** nonzero number of revealed votes was tallied as a trusted majority. A single juror (or one colluding party) who was the only one to bother voting could have their lone vote trivially settle the dispute once the deadline passed, with nobody else having had a real chance to weigh in. This defeated the point of drawing a jury at all.

- **`QuorumBps`** (default `5_000` = 50%, a simple majority): the minimum fraction of a dispute's *selected panel* (not the whole juror registry — see "Weighted Random Juror Selection" above) that must have revealed a vote for `resolve_dispute` to tally it as a genuine ruling. Admin-configurable via `set_quorum_bps` / readable via `get_quorum_bps`.
- **Snapshotted per-dispute, like `EscrowFeeConfig`**: `DisputeRecord` now carries its own `quorum_bps`, captured from the global default at `raise_dispute` time. An admin changing the global default afterward can never retroactively move the goalposts on a dispute already underway — `resolve_dispute` always uses the rate snapshotted when the dispute was raised.
- **Quorum-*and*-deadline, not quorum-*or*-deadline**: resolving still unconditionally requires the reveal deadline to have passed first (unchanged) — quorum is an *additional* requirement once it does, never a way to resolve *early*. Letting quorum trigger early resolution mid-reveal-window would have reintroduced exactly the sequential-reveal signal the commit-reveal scheme exists to prevent.
- **Sub-quorum fallback, not a permanent stuck state**: if the deadline passes without quorum, `resolve_dispute` still succeeds rather than reverting forever — the ruling defaults to favouring the depositor (the same convention an exact tie already uses) and **nobody is slashed** (there's no trustworthy majority to have voted against). The new `DisputeResolved.quorum_met` event field lets indexers distinguish a genuine majority ruling from this fallback.
- **No new dependencies.**

---

### Escrow Acceptance & Cancellation

Previously, `create_escrow`/`init_escrow` moved an escrow straight to `Active` — there was no on-chain notion of the beneficiary agreeing to the work at all, so a depositor had no way to reclaim funds locked against a freelancer who never shows up, short of raising a dispute (which assumes a beneficiary who at least engages with the process).

- **New escrow states**: `EscrowStatus` gains `PendingAcceptance` (the new initial state for both `create_escrow` and `init_escrow`) and a terminal `Cancelled`. No other entrypoint — `release_milestone_tranche`, `raise_dispute` — accepts a `PendingAcceptance` escrow; both already required `Active`, so this falls out of the existing status checks with no new logic there.
- **`accept_escrow(escrow_id, caller)`**: the beneficiary moves their own escrow from `PendingAcceptance` to `Active`. Rejects a non-beneficiary caller (`Unauthorized`) or an escrow that isn't `PendingAcceptance` (`InvalidState`, including a double-accept). Emits `EscrowAccepted { escrow_id, beneficiary }`.
- **`cancel_escrow(escrow_id, caller)`**: the depositor reclaims their funds in full, but *only* while the escrow is still `PendingAcceptance` — once the beneficiary has accepted, the depositor can no longer unilaterally pull out; from that point the only ways out are the normal milestone-release or dispute flow. Rejects a non-depositor caller (`Unauthorized`), an already-`Active`/`Cancelled` escrow (`InvalidState`), or a nonexistent one (`EscrowNotFound`). Emits `EscrowCancelled { escrow_id, depositor, amount_refunded }`.
- **Accounting-before-transfer**: `cancel_escrow` persists the `Cancelled` status before issuing the refund transfer, matching the pattern used everywhere else funds move in this contract — if the transfer failed, Soroban rolls back the whole call, so there's no way to end up with a cancelled-but-unpaid or double-refunded escrow.
- **No new dependencies.**

---

## 🛡️ Security

- Overflow checks enabled in all release builds.
- LTO and symbol stripping applied for minimal attack surface.
- All contract errors are explicitly typed via `errors.rs`.
- Events emitted for every state transition — fully auditable on-chain.

---

## 🗺️ Roadmap

- [ ] **Multi-sig Escrow**: Corporate escrow requiring M-of-N approvals.
- [ ] **Reputation Oracle**: On-chain reputation scores anchored to work history.
- [ ] **DAO Treasury**: Protocol fee accumulation and community-governed spending.
- [ ] **Formal Verification**: TLA+ spec for core escrow state machine.

---

## 🤝 Community & Support

- **Documentation**: [Full Protocol Docs](https://docs.trustflow.xyz)
- **Issues**: [Report bugs or request features](https://github.com/trustflow-protocol/trustflow-contract/issues)
- **Discussions**: [Stellar Community Forum](https://stellar.org/community)

---

*Securing the future of work, one transaction at a time.*

---

## 📜 License

MIT License. Copyright (c) 2026 TrustFlow Protocol.
