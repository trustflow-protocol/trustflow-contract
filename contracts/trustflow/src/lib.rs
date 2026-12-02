#![cfg_attr(not(test), no_std)]

use soroban_sdk::{
    contract, contracterror, contractimpl, contracttype, symbol_short, token, Address, Bytes,
    BytesN, Env, IntoVal, String, Val, Vec,
};

/// Slash rate in basis points applied to minority voters (10% = 1000 bps)
const DEFAULT_SLASH_BPS: u32 = 1_000;

/// Default protocol fee charged on milestone tranche releases, in basis
/// points (50 = 0.50%). Snapshotted onto each escrow at creation time (see
/// [`EscrowFeeConfig`]) unless the admin has since changed the global
/// default via [`TrustFlow::set_fee_bps`].
const DEFAULT_FEE_BPS: u32 = 50;

/// Upper bound the admin may configure the global protocol fee to via
/// [`TrustFlow::set_fee_bps`] (1_000 bps = 10%).
const MAX_FEE_BPS: u32 = 1_000;

/// Denominator basis points are expressed against (10_000 bps = 100%).
const BPS_DENOMINATOR: i128 = 10_000;

/// Default minimum stake (in the configured stake token's base units) a
/// juror must hold to be eligible for weighted random selection — "100
/// USDC" per the issue this implements. Like every other amount in this
/// contract, the unit is whatever the deployer's configured [`DataKey::Token`]
/// uses; this default of 100 matches the scale every other stake amount in
/// this codebase's test suite already uses. Admin-configurable via
/// [`TrustFlow::set_min_juror_stake`] for deployments on a token where 100
/// base units means something different.
const DEFAULT_MIN_JUROR_STAKE: i128 = 100;

/// Default minimum fraction of a dispute's *selected panel* (not the whole
/// juror registry) that must have revealed a vote before `resolve_dispute`
/// will tally it as a genuine majority ruling, in basis points (5_000 =
/// 50%, a simple majority). Expressed as a fraction of the panel — rather
/// than a fixed vote count — so it stays meaningful regardless of how many
/// jurors were actually drawn for a given dispute (panels can be smaller
/// than `JUROR_PANEL_SIZE` if the eligible pool was). Admin-configurable
/// via `set_quorum_bps`. See `resolve_dispute` for what happens if the
/// reveal deadline passes without quorum.
const DEFAULT_QUORUM_BPS: u32 = 5_000;

// ---------------------------------------------------------------------------
// State archival / TTL bump strategy
// ---------------------------------------------------------------------------
//
// Soroban expires (archives) `persistent` and `instance` storage entries once
// their time-to-live (TTL) reaches zero. An archived entry cannot be read or
// written by a contract call again until it is restored via a separate
// `RestoreFootprintOp`, which requires the archived ledger key to still be
// known off-chain. Escrows in TrustFlow are frequently long-lived (milestone
// projects, disputes awaiting jurors) and may go untouched for far longer
// than a persistent entry's default TTL, so every persistent write below is
// paired with an immediate TTL bump, and `bump_escrow_ttl` is exposed so
// anyone (e.g. a keeper/cron job) can keep a dormant escrow alive without
// needing to mutate its state.
//
// One ledger closes roughly every 5 seconds.
const LEDGERS_PER_DAY: u32 = 17_280;

/// Maximum ledgers-from-now a milestone's `release_time` may be set to at
/// `init_escrow` time (~5 years, at the same ~5s-per-ledger assumption as
/// `LEDGERS_PER_DAY` above). A caller-supplied deadline further out than
/// this would lock the milestone's funds behind a date so distant it's
/// effectively unreachable — a griefing/footgun risk this rejects outright
/// rather than silently accepting.
const MAX_MILESTONE_DURATION_LEDGERS: u32 = 5 * 365 * LEDGERS_PER_DAY;

// ---------------------------------------------------------------------------
// Commit-reveal juror voting
// ---------------------------------------------------------------------------
//
// Direct voting (`cast_vote`) let a juror see how many others had already
// voted, and for which side, before casting their own — a bribing party
// could pay only jurors who vote with (or against) the emerging majority,
// and jurors could simply copy whichever side looked ahead. Splitting
// voting into a commit phase (submit `sha256(vote_byte ++ salt)`, revealing
// nothing) followed by a reveal phase (disclose `vote` + `salt`, checked
// against the stored commitment) removes that signal: every commitment is
// locked in before the commit window closes, and the reveal window only
// opens once no further commitments are possible, so no juror can ever see
// another's vote before their own is already fixed on-chain.
// TODO: consider making these admin-configurable in a follow-up PR so the
// commit/reveal windows can be tuned without a contract upgrade.
const COMMIT_WINDOW_LEDGERS: u32 = LEDGERS_PER_DAY;
const REVEAL_WINDOW_LEDGERS: u32 = LEDGERS_PER_DAY;

// ---------------------------------------------------------------------------
// Weighted random juror selection
// ---------------------------------------------------------------------------
//
// Letting every staked juror vote on every dispute doesn't scale (tallying
// cost grows with the whole registry, not with the dispute) and lets the
// largest stakers dominate every single ruling. Instead, `raise_dispute`
// draws a panel via Soroban's PRNG (`env.prng()`), weighted by stake — more
// stake means a higher chance of being drawn for any *one* dispute, but
// doesn't guarantee a seat, so smaller stakers still get a turn across many
// disputes. Only addresses in the drawn panel (`DataKey::DisputeJurors`) may
// `commit_vote`.
//
// See the module-level warning in `soroban_sdk::prng`: this PRNG is seeded
// from consensus data that's public and validator-influenced, so it must
// never be used to keep anything secret. Juror selection doesn't need
// secrecy — only unpredictability at the moment `raise_dispute` runs, before
// which no one (including validators deciding transaction order) knows which
// dispute is about to be raised — so this is a reasonable application of it.

/// Target panel size for a dispute's juror selection. Odd, matching common
/// real-world jury sizes, so a simple majority is only ever a tie when the
/// eligible pool is smaller than this (ties already favour the depositor,
/// see `resolve_dispute`).
const JUROR_PANEL_SIZE: u32 = 7;

/// Hashes a `(vote, salt)` pair into the commitment format used by
/// `commit_vote`/`reveal_vote`: `sha256(vote_byte ++ salt)`.
///
/// Preimage layout (33 bytes total):
///   [0]     vote_byte — 0x01 (for depositor) or 0x00 (for beneficiary)
///   [1..33] salt      — 32 bytes of caller-chosen randomness
///
/// Callers building a commitment off-chain must reproduce this exact
/// concatenation. The salt length is enforced to 32 bytes by the
/// [`BytesN<32>`] type at the contract boundary; off-chain tooling must
/// pad or generate 32 bytes accordingly.
fn hash_vote(env: &Env, vote_for_depositor: bool, salt: &BytesN<32>) -> BytesN<32> {
    let mut preimage = Bytes::new(env);
    preimage.push_back(if vote_for_depositor { 1u8 } else { 0u8 });
    preimage.append(&salt.clone().into());
    env.crypto().sha256(&preimage)
}

/// Escrow/dispute/juror persistent records — and the contract instance
/// itself (admin/token/slash config/escrow counter) — are bumped to live 90
/// days out once they have less than 30 days of TTL remaining. Escrows are
/// expected to significantly outlive the SDK's default entry TTL, and
/// `bump_escrow_ttl` is the sole heartbeat a fully dormant escrow gets.
///
/// The instance and persistent watermarks are intentionally identical:
/// every contract call — `bump_escrow_ttl` included — needs the *instance*
/// to still be live just to be invoked at all, so if instance TTL were ever
/// allowed to lapse before an escrow's persistent TTL, the whole contract
/// would archive first and no one could call `bump_escrow_ttl` to save it.
/// Keeping both on the same clock means one keeper call refreshes both.
///
/// 90/30 are conservative round numbers, not derived from a formula against
/// expected ledger close times — they're a deliberately generous starting
/// point (escrows are the whole point of this contract, so we'd rather
/// over-provision TTL than under-provision it) and a reasonable target for a
/// keeper to poll on a monthly-ish cadence. Revisit if real-world keeper
/// cadence or rent costs suggest a tighter window.
const BUMP_AMOUNT: u32 = 90 * LEDGERS_PER_DAY;
const LIFETIME_THRESHOLD: u32 = 30 * LEDGERS_PER_DAY;
const INSTANCE_BUMP_AMOUNT: u32 = BUMP_AMOUNT;
const INSTANCE_LIFETIME_THRESHOLD: u32 = LIFETIME_THRESHOLD;
const PERSISTENT_BUMP_AMOUNT: u32 = BUMP_AMOUNT;
const PERSISTENT_LIFETIME_THRESHOLD: u32 = LIFETIME_THRESHOLD;

/// Extends the current contract instance's TTL. Cheap to call repeatedly:
/// the host only writes a new TTL when the instance is within
/// [`INSTANCE_LIFETIME_THRESHOLD`] ledgers of expiring.
fn extend_instance_ttl(env: &Env) {
    env.storage()
        .instance()
        .bump(INSTANCE_LIFETIME_THRESHOLD, INSTANCE_BUMP_AMOUNT);
}

/// Extends a persistent storage entry's TTL. No-op if the entry does not
/// exist, and cheap to call repeatedly for the same reason as above.
fn extend_persistent_ttl<K>(env: &Env, key: &K)
where
    K: IntoVal<Env, Val>,
{
    if env.storage().persistent().has(key) {
        env.storage()
            .persistent()
            .bump(key, PERSISTENT_LIFETIME_THRESHOLD, PERSISTENT_BUMP_AMOUNT);
    }
}

/// Computes `floor(amount * fee_bps / 10_000)` without ever forming the
/// (potentially overflowing) product `amount * fee_bps` directly.
///
/// `amount` is decomposed as `quotient * 10_000 + remainder` (via integer
/// div/mod), so `amount * fee_bps / 10_000 == quotient * fee_bps +
/// remainder * fee_bps / 10_000`, and `remainder < 10_000` keeps the second
/// multiplication small regardless of how large `amount` is. Every step is
/// checked so an impossible overflow is reported as an error rather than
/// silently wrapping.
///
/// Used to charge each milestone tranche exactly
/// `cumulative_fee(released_after) - cumulative_fee(released_before)`, which
/// guarantees fragmenting one release into many never changes the total fee
/// collected.
fn cumulative_fee(amount: i128, fee_bps: u32) -> Result<i128, TrustFlowError> {
    if amount == 0 {
        return Ok(0);
    }
    let fee_bps = fee_bps as i128;
    let quotient = amount / BPS_DENOMINATOR;
    let remainder = amount % BPS_DENOMINATOR;

    let quotient_fee = quotient
        .checked_mul(fee_bps)
        .ok_or(TrustFlowError::InvalidAmount)?;
    let remainder_fee = remainder
        .checked_mul(fee_bps)
        .ok_or(TrustFlowError::InvalidAmount)?
        / BPS_DENOMINATOR;

    quotient_fee
        .checked_add(remainder_fee)
        .ok_or(TrustFlowError::InvalidAmount)
}

/// Computes the escalated slash rate (in bps, capped at [`BPS_DENOMINATOR`]
/// = 100%) for a juror with `prior_offenses` previous slashes:
/// `base_bps * (prior_offenses + 1)`. A juror's first-ever slash
/// (`prior_offenses == 0`) is charged exactly `base_bps`; each subsequent
/// one escalates linearly, so consistently voting against the majority
/// costs progressively more than a one-off mistake. Saturating
/// arithmetic throughout — an escalated rate can only ever reach the 100%
/// cap, never overflow past it.
fn escalated_slash_bps(base_bps: u32, prior_offenses: u32) -> u32 {
    let multiplier = prior_offenses.saturating_add(1);
    (base_bps as u64)
        .saturating_mul(multiplier as u64)
        .min(BPS_DENOMINATOR as u64) as u32
}

/// Snapshots the current global `FeeBps`/`Treasury` defaults onto a
/// newly-created escrow. Called once, right after the escrow record itself
/// is persisted, from both `create_escrow` and `init_escrow`. Once written
/// this snapshot is never mutated by later `set_fee_bps` calls.
fn snapshot_fee_config(env: &Env, escrow_id: u64) {
    let fee_bps: u32 = env
        .storage()
        .instance()
        .get(&DataKey::FeeBps)
        .unwrap_or(DEFAULT_FEE_BPS);
    let treasury: Address = env.storage().instance().get(&DataKey::Treasury).unwrap();

    let fee_config_key = DataKey::EscrowFeeConfig(escrow_id);
    env.storage()
        .persistent()
        .set(&fee_config_key, &EscrowFeeConfig { treasury, fee_bps });
    extend_persistent_ttl(env, &fee_config_key);
}

fn try_token_transfer(
    env: &Env,
    token_address: &Address,
    from: &Address,
    to: &Address,
    amount: i128,
) -> Result<(), TrustFlowError> {
    if amount == 0 {
        return Ok(());
    }

    let token_client = token::Client::new(env, token_address);
    match token_client.try_transfer(from, to, &amount) {
        Ok(Ok(())) => Ok(()),
        _ => Err(TrustFlowError::TokenTransferFailed),
    }
}

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
#[repr(u32)]
pub enum TrustFlowError {
    Unauthorized = 1,
    EscrowNotFound = 2,
    InvalidAmount = 3,
    DisputeNotFound = 4,
    DisputeAlreadyResolved = 5,
    InvalidState = 6,
    AlreadyVoted = 7,
    InsufficientStake = 8,
    NoVotesCast = 9,
    MilestoneAmountMismatch = 10,
    JurorStakeNotFound = 11,
    MilestoneNotFound = 12,
    InvalidFeeBps = 13,
    ArithmeticOverflow = 14,
    TokenTransferFailed = 15,
    /// `commit_vote` called after the dispute's commit window has closed.
    CommitPhaseEnded = 16,
    /// `reveal_vote` called outside the reveal window (either before the
    /// commit window has closed, or after the reveal window has closed).
    RevealPhaseNotOpen = 17,
    /// A juror committed to a dispute more than once.
    AlreadyCommitted = 18,
    /// `reveal_vote` called by a juror with no matching commitment on file.
    NoCommitFound = 19,
    /// The revealed `(vote, salt)` pair does not hash to the juror's stored
    /// commitment.
    InvalidReveal = 20,
    /// `resolve_dispute` called before the reveal window has closed.
    RevealPhaseNotEnded = 21,
    /// Returned when a sensitive contract entrypoint is called while the contract is paused.
    ContractPaused = 22,
    /// `release_milestone_tranche` called before the milestone's time-lock has expired.
    MilestoneTimeLocked = 23,
    /// `commit_vote` called by a staked juror who was not drawn into this
    /// dispute's panel by the weighted random selection in `raise_dispute`.
    NotSelectedJuror = 24,
    /// `init_escrow` called with a milestone `release_time` more than
    /// [`MAX_MILESTONE_DURATION_LEDGERS`] ahead of the current ledger.
    MilestoneDeadlineTooFar = 25,
}

// ---------------------------------------------------------------------------
// Events
// ---------------------------------------------------------------------------

/// Emitted when the contract is emergency paused by admin or pauser.
#[contracttype]
#[derive(Clone, Debug)]
pub struct ContractPaused {
    pub caller: Address,
}

/// Emitted when the contract is unpaused by admin.
#[contracttype]
#[derive(Clone, Debug)]
pub struct ContractUnpaused {
    pub admin: Address,
}

/// Emitted when a pauser role is assigned by admin.
#[contracttype]
#[derive(Clone, Debug)]
pub struct PauserSet {
    pub admin: Address,
    pub pauser: Address,
}

/// Emitted when the pauser role is revoked by admin.
#[contracttype]
#[derive(Clone, Debug)]
pub struct PauserRevoked {
    pub admin: Address,
}

#[contracttype]
#[derive(Clone, Debug)]
pub struct EscrowInitialized {
    pub escrow_id: u64,
    pub depositor: Address,
    pub beneficiary: Address,
    pub amount: i128,
}

/// Emitted by [`TrustFlow::accept_escrow`] when the beneficiary accepts and
/// the escrow moves from `PendingAcceptance` to `Active`.
#[contracttype]
#[derive(Clone, Debug)]
pub struct EscrowAccepted {
    pub escrow_id: u64,
    pub beneficiary: Address,
}

/// Emitted by [`TrustFlow::cancel_escrow`] when the depositor cancels an
/// escrow the beneficiary has not yet accepted.
#[contracttype]
#[derive(Clone, Debug)]
pub struct EscrowCancelled {
    pub escrow_id: u64,
    pub depositor: Address,
    pub amount_refunded: i128,
}

/// Emitted by [`TrustFlow::bump_escrow_ttl`]. `live_until_ledger` is the
/// watermark the bump was requested up to — the host only actually rewrites
/// the TTL if the entry was within [`PERSISTENT_LIFETIME_THRESHOLD`] ledgers
/// of expiring, so the entry's real expiration may already have been further
/// out than this value if it was bumped recently.
#[contracttype]
#[derive(Clone, Debug)]
pub struct EscrowTtlBumped {
    pub escrow_id: u64,
    pub live_until_ledger: u32,
}

/// Emitted by [`TrustFlow::bump_juror_stake_ttl`]. Same caveat on
/// `live_until_ledger` as [`EscrowTtlBumped`].
#[contracttype]
#[derive(Clone, Debug)]
pub struct JurorStakeTtlBumped {
    pub juror: Address,
    pub live_until_ledger: u32,
}

/// Emitted by [`TrustFlow::release_milestone_tranche`]. `escrow_id` and
/// `milestone_index` are carried as indexed topics (not duplicated in the
/// data payload) so indexers can filter without decoding every event.
#[contracttype]
#[derive(Clone, Debug)]
pub struct MilestoneTrancheReleased {
    pub gross_amount: i128,
    pub treasury_fee: i128,
    pub beneficiary_payout: i128,
    pub milestone_released: i128,
    pub escrow_released: i128,
    pub beneficiary: Address,
    pub treasury: Address,
}

/// Emitted by [`TrustFlow::raise_dispute`] once weighted random selection
/// has drawn the dispute's juror panel. `jurors` may be empty if no eligible
/// candidates existed (the dispute then can never be resolved — the same
/// end state as today when nobody ends up voting).
#[contracttype]
#[derive(Clone, Debug)]
pub struct JurySelected {
    pub escrow_id: u64,
    pub jurors: Vec<Address>,
}

/// Emitted by [`TrustFlow::commit_vote`]. Carries no vote information —
/// only that this juror has locked in a commitment for this dispute.
#[contracttype]
#[derive(Clone, Debug)]
pub struct VoteCommitted {
    pub escrow_id: u64,
    pub juror: Address,
}

/// Emitted by [`TrustFlow::reveal_vote`] once a commitment has been
/// successfully opened.
#[contracttype]
#[derive(Clone, Debug)]
pub struct VoteRevealed {
    pub escrow_id: u64,
    pub juror: Address,
    pub vote_for_depositor: bool,
}

/// Emitted by [`TrustFlow::stake`] when a juror adds stake.
#[contracttype]
#[derive(Clone, Debug)]
pub struct Staked {
    pub juror: Address,
    pub amount: i128,
    pub new_total: i128,
}

/// Emitted by [`TrustFlow::unstake`] when a juror withdraws stake.
#[contracttype]
#[derive(Clone, Debug)]
pub struct Unstaked {
    pub juror: Address,
    pub amount: i128,
    pub remaining: i128,
}

/// Emitted by [`TrustFlow::resolve_dispute`] when a juror on the losing side
/// is slashed.
#[contracttype]
#[derive(Clone, Debug)]
pub struct JurorSlashed {
    pub escrow_id: u64,
    pub juror: Address,
    pub slash_amount: i128,
    pub remaining_stake: i128,
    pub slash_count: u32,
}

/// Emitted once by [`TrustFlow::resolve_dispute`] after the vote tally,
/// majority-rule ruling, and payout all complete — the single event an
/// indexer needs to learn the dispute's final outcome, rather than having
/// to infer it from a possibly-absent [`JurorSlashed`] event (never emitted
/// on a unanimous vote) plus a `transfer` event on a *different* contract
/// (the stake/settlement token).
#[contracttype]
#[derive(Clone, Debug)]
pub struct DisputeResolved {
    pub escrow_id: u64,
    /// `true` if the ruling favoured the depositor (also true on a tie).
    pub ruling_for_depositor: bool,
    /// Number of revealed votes for the depositor.
    pub votes_for_depositor: u32,
    /// Number of revealed votes for the beneficiary.
    pub votes_for_beneficiary: u32,
    /// Whichever of `escrow.depositor`/`escrow.beneficiary` the ruling paid.
    pub recipient: Address,
    /// Amount transferred to `recipient` (the escrow's still-locked
    /// balance at resolution time; may be 0 if fully released beforehand).
    pub amount_paid: i128,
    /// `false` if the reveal deadline passed without enough of the
    /// selected panel voting (see `QuorumBps`) — the ruling then defaults
    /// to favouring the depositor without tallying or slashing anyone,
    /// rather than leaving the dispute stuck unresolved forever.
    pub quorum_met: bool,
}

// ---------------------------------------------------------------------------
// Storage types
// ---------------------------------------------------------------------------

/// Composite key used to store a single juror's vote for a specific dispute.
/// A separate struct is needed because contracttype enums only support single-element
/// tuple variants for storage keys.
#[contracttype]
#[derive(Clone, Debug)]
pub struct VoteKey {
    pub escrow_id: u64,
    pub juror: Address,
}

/// Composite key identifying a single milestone within an escrow. A separate
/// struct is needed (rather than a `(u64, u32)` tuple variant) because
/// contracttype enums only support single-element tuple variants for storage
/// keys — mirrors the [`VoteKey`] pattern above.
#[contracttype]
#[derive(Clone, Debug)]
pub struct MilestoneKey {
    pub escrow_id: u64,
    pub milestone_index: u32,
}

#[contracttype]
pub enum DataKey {
    /// Contract administrator
    Admin,
    /// Address of the stake/settlement token
    Token,
    /// Slash rate in basis points
    SlashBps,
    /// Minimum stake (in the configured token's base units) a juror must
    /// hold to be eligible for weighted random selection, admin-configurable
    /// via `set_min_juror_stake`.
    MinJurorStake,
    /// Minimum fraction (bps) of a dispute's selected panel that must have
    /// revealed a vote for `resolve_dispute` to tally it as a genuine
    /// majority ruling, admin-configurable via `set_quorum_bps`.
    QuorumBps,
    /// Counter for generating unique escrow IDs
    EscrowCounter,
    /// Global default protocol fee in basis points, admin-configurable via
    /// `set_fee_bps`. Snapshotted per-escrow at creation time; changing this
    /// never affects escrows created before the change.
    FeeBps,
    /// Global default treasury address fees are paid to. Snapshotted
    /// per-escrow at creation time alongside `FeeBps`.
    Treasury,
    /// EscrowRecord keyed by escrow ID
    Escrow(u64),
    /// Snapshotted fee configuration (treasury + fee_bps) for an escrow,
    /// captured at creation time and immutable thereafter.
    EscrowFeeConfig(u64),
    /// Cumulative gross amount released across all milestone tranches for an
    /// escrow (i128)
    EscrowReleased(u64),
    /// Cumulative gross amount released for a single milestone within an
    /// escrow (i128)
    MilestoneReleased(MilestoneKey),
    /// DisputeRecord keyed by escrow ID
    Dispute(u64),
    /// Staked token balance for a juror (i128)
    JurorStake(Address),
    /// Ordered list of jurors who *revealed* a vote on a dispute
    /// (Vec<Address>). Populated by `reveal_vote`, not `commit_vote` — a
    /// juror who commits but never reveals never appears here, and their
    /// vote is simply not counted at resolution.
    DisputeVoters(u64),
    /// A juror's committed vote hash for a dispute: `sha256(vote_byte ++
    /// salt)`, submitted during the commit phase before any votes are
    /// visible to anyone.
    JurorCommit(VoteKey),
    /// A juror's revealed vote direction, set once their commitment has
    /// been opened: true = for depositor, false = for beneficiary
    JurorVote(VoteKey),
    /// How many times a juror has been slashed (u32)
    JurorSlashCount(Address),
    /// All addresses currently holding a positive stake (Vec<Address>).
    /// Maintained by `stake` (appended on a juror's first stake) and
    /// `unstake` (removed once a balance drops to zero); read by
    /// `raise_dispute` to build the weighted-selection candidate pool. A
    /// single Vec means registry maintenance and selection are both O(n) in
    /// the total number of distinct stakers — acceptable at the scale this
    /// contract targets, but worth revisiting if the juror pool ever grows
    /// into the thousands.
    JurorRegistry,
    /// The panel of jurors weighted-randomly selected for a dispute at
    /// `raise_dispute` time (Vec<Address>). Only addresses in this list may
    /// `commit_vote` on the dispute.
    DisputeJurors(u64),
    /// Whether sensitive contract operations are emergency paused (bool)
    Paused,
    /// Granular role: address authorized to trigger emergency pause (Address)
    Pauser,
}

/// Helper function that returns `Err(TrustFlowError::ContractPaused)` if the
/// contract is currently paused.
fn require_not_paused(env: &Env) -> Result<(), TrustFlowError> {
    let paused: bool = env
        .storage()
        .instance()
        .get(&DataKey::Paused)
        .unwrap_or(false);
    if paused {
        Err(TrustFlowError::ContractPaused)
    } else {
        Ok(())
    }
}

/// Weighted-random selection, without replacement, of up to
/// [`JUROR_PANEL_SIZE`] addresses from [`DataKey::JurorRegistry`] —
/// excluding `exclude_a`/`exclude_b` (an escrow's depositor/beneficiary,
/// who must never sit in judgment of their own dispute) and any juror
/// whose stake is below [`DataKey::MinJurorStake`] (see
/// `TrustFlow::get_min_juror_stake`/`set_min_juror_stake`) — staking
/// something is enough to be *registered*, but not enough to be *eligible
/// for selection* unless it clears this bar. Each remaining candidate's
/// chance of being drawn on a given round is proportional to its current
/// stake. Returns fewer than `JUROR_PANEL_SIZE` (down to zero) if the
/// eligible pool is smaller.
fn select_jury(
    env: &Env,
    exclude_a: &Address,
    exclude_b: &Address,
) -> Result<Vec<Address>, TrustFlowError> {
    let registry: Vec<Address> = env
        .storage()
        .instance()
        .get(&DataKey::JurorRegistry)
        .unwrap_or_else(|| Vec::new(env));
    let min_stake: i128 = env
        .storage()
        .instance()
        .get(&DataKey::MinJurorStake)
        .unwrap_or(DEFAULT_MIN_JUROR_STAKE);

    // Candidate pool: (address, stake) for every registered juror except
    // the two disputing parties and anyone under the minimum stake.
    let mut candidates: Vec<(Address, i128)> = Vec::new(env);
    for addr in registry.iter() {
        if addr == *exclude_a || addr == *exclude_b {
            continue;
        }
        let stake: i128 = env
            .storage()
            .persistent()
            .get(&DataKey::JurorStake(addr.clone()))
            .unwrap_or(0);
        if stake >= min_stake && stake > 0 {
            candidates.push_back((addr, stake));
        }
    }

    let panel_size = core::cmp::min(JUROR_PANEL_SIZE, candidates.len());
    let mut selected: Vec<Address> = Vec::new(env);

    for _ in 0..panel_size {
        let mut total_weight: i128 = 0;
        for i in 0..candidates.len() {
            let (_, weight) = candidates.get(i).unwrap();
            total_weight = total_weight
                .checked_add(weight)
                .ok_or(TrustFlowError::ArithmeticOverflow)?;
        }
        // Unreachable in practice: `panel_size <= candidates.len()`, so at
        // least one (positive-stake) candidate always remains here — kept
        // as a guard anyway since `u64_in_range` panics on an empty range.
        if total_weight <= 0 {
            break;
        }
        let total_weight_u64: u64 = total_weight
            .try_into()
            .map_err(|_| TrustFlowError::ArithmeticOverflow)?;

        // Draw a point in [0, total_weight) and walk the cumulative stake
        // to find which candidate it lands on — classic weighted sampling.
        let draw = env.prng().u64_in_range(0..total_weight_u64);

        let mut cumulative: i128 = 0;
        let mut picked: Option<u32> = None;
        for i in 0..candidates.len() {
            let (_, weight) = candidates.get(i).unwrap();
            cumulative = cumulative
                .checked_add(weight)
                .ok_or(TrustFlowError::ArithmeticOverflow)?;
            if draw < cumulative as u64 {
                picked = Some(i);
                break;
            }
        }

        // `cumulative` reaches `total_weight` by the final candidate and
        // `draw < total_weight_u64`, so `picked` is always `Some` here.
        if let Some(idx) = picked {
            let (addr, _) = candidates.get(idx).unwrap();
            selected.push_back(addr);
            candidates.remove(idx);
        }
    }

    Ok(selected)
}

// ---------------------------------------------------------------------------
// Domain types
// ---------------------------------------------------------------------------

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum EscrowStatus {
    /// Funds are locked but the beneficiary has not yet called
    /// `accept_escrow`. The depositor may still `cancel_escrow` from this
    /// state; no other escrow entrypoint (milestone release, disputes)
    /// accepts an escrow in this state.
    PendingAcceptance,
    Active,
    Disputed,
    Settled,
    /// Terminal state reached via `cancel_escrow` — the depositor was
    /// refunded in full and the escrow can never transition again.
    Cancelled,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Milestone {
    pub label: String,
    pub amount: i128,
    pub approved: bool,
    /// Ledger sequence before which `release_milestone_tranche` rejects
    /// this milestone (`0` means no time-lock — always already releasable).
    /// `init_escrow` rejects a `release_time` more than
    /// [`MAX_MILESTONE_DURATION_LEDGERS`] ahead of the ledger it's called
    /// on, so this can never be set more than ~5 years out.
    pub release_time: u32,
}

#[contracttype]
#[derive(Clone, Debug)]
pub struct EscrowRecord {
    pub id: u64,
    pub depositor: Address,
    pub beneficiary: Address,
    pub amount: i128,
    pub status: EscrowStatus,
    pub milestones: Vec<Milestone>,
}

#[contracttype]
#[derive(Clone, Debug)]
pub struct DisputeRecord {
    pub escrow_id: u64,
    pub raised_by: Address,
    pub reason: String,
    pub resolved: bool,
    pub ruling_for_depositor: bool,
    /// Ledger sequence number after which `commit_vote` is rejected.
    pub commit_deadline: u32,
    /// Ledger sequence number after which `reveal_vote` is rejected, and
    /// before which `resolve_dispute` is rejected.
    pub reveal_deadline: u32,
    /// Quorum requirement snapshotted from the global `QuorumBps` at
    /// `raise_dispute` time — like `EscrowFeeConfig`, immutable thereafter
    /// so an admin changing the global default can never retroactively
    /// move the goalposts on a dispute already underway.
    pub quorum_bps: u32,
}

/// Fee configuration snapshotted onto an escrow at creation time. Later
/// changes to the global `FeeBps`/`Treasury` defaults (via `set_fee_bps`)
/// never retroactively alter an already-created escrow's snapshot.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EscrowFeeConfig {
    pub treasury: Address,
    pub fee_bps: u32,
}

// ---------------------------------------------------------------------------
// Contract
// ---------------------------------------------------------------------------

#[contract]
pub struct TrustFlow;

#[contractimpl]
impl TrustFlow {
    // -----------------------------------------------------------------------
    // Initialisation
    // -----------------------------------------------------------------------

    /// Initialise the contract. Must be called once before any other function.
    /// `slash_bps` is the *base* rate deducted from a minority voter's stake
    /// on their first slash; see [`escalated_slash_bps`] for how repeat
    /// offenses escalate past this base rate.
    pub fn initialize(env: Env, admin: Address, token: Address, slash_bps: u32) {
        admin.require_auth();
        if slash_bps > 10_000 {
            panic!("slash_bps must be <= 10_000");
        }
        env.storage().instance().set(&DataKey::Admin, &admin);
        env.storage().instance().set(&DataKey::Token, &token);
        env.storage().instance().set(&DataKey::SlashBps, &slash_bps);
        env.storage().instance().set(&DataKey::EscrowCounter, &0u64);
        // Default protocol fee is 50 bps, paid to the admin's address until
        // `set_treasury` is used to point it elsewhere.
        env.storage()
            .instance()
            .set(&DataKey::FeeBps, &DEFAULT_FEE_BPS);
        env.storage().instance().set(&DataKey::Treasury, &admin);
        env.storage()
            .instance()
            .set(&DataKey::MinJurorStake, &DEFAULT_MIN_JUROR_STAKE);
        env.storage()
            .instance()
            .set(&DataKey::QuorumBps, &DEFAULT_QUORUM_BPS);
        extend_instance_ttl(&env);
    }

    /// Admin-only: update the global default protocol fee (bps) used to
    /// snapshot new escrows. Does not affect already-created escrows.
    pub fn set_fee_bps(env: Env, caller: Address, fee_bps: u32) -> Result<(), TrustFlowError> {
        caller.require_auth();
        extend_instance_ttl(&env);
        let admin: Address = env.storage().instance().get(&DataKey::Admin).unwrap();
        if caller != admin {
            return Err(TrustFlowError::Unauthorized);
        }
        if fee_bps > MAX_FEE_BPS {
            return Err(TrustFlowError::InvalidFeeBps);
        }
        env.storage().instance().set(&DataKey::FeeBps, &fee_bps);
        Ok(())
    }

    /// Return the current global default protocol fee, in basis points.
    pub fn get_fee_bps(env: Env) -> u32 {
        env.storage()
            .instance()
            .get(&DataKey::FeeBps)
            .unwrap_or(DEFAULT_FEE_BPS)
    }

    /// Return the current global default treasury address.
    pub fn get_treasury(env: Env) -> Address {
        env.storage().instance().get(&DataKey::Treasury).unwrap()
    }

    /// Admin-only: update the global default treasury address used to
    /// snapshot new escrows. Does not affect already-created escrows.
    pub fn set_treasury(
        env: Env,
        caller: Address,
        treasury: Address,
    ) -> Result<(), TrustFlowError> {
        caller.require_auth();
        extend_instance_ttl(&env);
        let admin: Address = env.storage().instance().get(&DataKey::Admin).unwrap();
        if caller != admin {
            return Err(TrustFlowError::Unauthorized);
        }
        env.storage().instance().set(&DataKey::Treasury, &treasury);
        Ok(())
    }

    /// Return the current minimum stake (in the configured token's base
    /// units) a juror must hold to be eligible for weighted random
    /// selection — see `select_jury`, called from `raise_dispute`.
    pub fn get_min_juror_stake(env: Env) -> i128 {
        env.storage()
            .instance()
            .get(&DataKey::MinJurorStake)
            .unwrap_or(DEFAULT_MIN_JUROR_STAKE)
    }

    /// Admin-only: update the minimum juror stake required for selection
    /// eligibility. Does not retroactively affect disputes already raised
    /// (their panel was already drawn under the old minimum); takes effect
    /// on the next `raise_dispute` call. Set to `0` to disable the
    /// requirement entirely.
    pub fn set_min_juror_stake(
        env: Env,
        caller: Address,
        min_stake: i128,
    ) -> Result<(), TrustFlowError> {
        caller.require_auth();
        extend_instance_ttl(&env);
        let admin: Address = env.storage().instance().get(&DataKey::Admin).unwrap();
        if caller != admin {
            return Err(TrustFlowError::Unauthorized);
        }
        if min_stake < 0 {
            return Err(TrustFlowError::InvalidAmount);
        }
        env.storage()
            .instance()
            .set(&DataKey::MinJurorStake, &min_stake);
        Ok(())
    }

    /// Return the current quorum requirement, in basis points of a
    /// dispute's selected panel size (5_000 = 50%, a simple majority).
    pub fn get_quorum_bps(env: Env) -> u32 {
        env.storage()
            .instance()
            .get(&DataKey::QuorumBps)
            .unwrap_or(DEFAULT_QUORUM_BPS)
    }

    /// Admin-only: update the quorum requirement. Only affects disputes
    /// whose reveal deadline passes *after* this call; a dispute already
    /// past quorum evaluation is unaffected.
    pub fn set_quorum_bps(
        env: Env,
        caller: Address,
        quorum_bps: u32,
    ) -> Result<(), TrustFlowError> {
        caller.require_auth();
        extend_instance_ttl(&env);
        let admin: Address = env.storage().instance().get(&DataKey::Admin).unwrap();
        if caller != admin {
            return Err(TrustFlowError::Unauthorized);
        }
        if quorum_bps > BPS_DENOMINATOR as u32 {
            return Err(TrustFlowError::InvalidAmount);
        }
        env.storage()
            .instance()
            .set(&DataKey::QuorumBps, &quorum_bps);
        Ok(())
    }

    // -----------------------------------------------------------------------
    // Role-Based Emergency Pause & Circuit Breaker
    // -----------------------------------------------------------------------

    /// Admin-only: grant the pause-only role to `pauser`.
    ///
    /// The pauser address can call [`pause`] to trigger a circuit breaker in an
    /// emergency, but cannot call [`unpause`].
    pub fn set_pauser(env: Env, caller: Address, pauser: Address) -> Result<(), TrustFlowError> {
        caller.require_auth();
        extend_instance_ttl(&env);
        let admin: Address = env.storage().instance().get(&DataKey::Admin).unwrap();
        if caller != admin {
            return Err(TrustFlowError::Unauthorized);
        }
        env.storage().instance().set(&DataKey::Pauser, &pauser);
        env.events().publish(
            (symbol_short!("pauser"), symbol_short!("set")),
            PauserSet {
                admin: caller,
                pauser,
            },
        );
        Ok(())
    }

    /// Admin-only: revoke the pauser role.
    pub fn revoke_pauser(env: Env, caller: Address) -> Result<(), TrustFlowError> {
        caller.require_auth();
        extend_instance_ttl(&env);
        let admin: Address = env.storage().instance().get(&DataKey::Admin).unwrap();
        if caller != admin {
            return Err(TrustFlowError::Unauthorized);
        }
        env.storage().instance().remove(&DataKey::Pauser);
        env.events().publish(
            (symbol_short!("pauser"), symbol_short!("revoke")),
            PauserRevoked { admin: caller },
        );
        Ok(())
    }

    /// Return the current pauser address, if set.
    pub fn get_pauser(env: Env) -> Option<Address> {
        env.storage().instance().get(&DataKey::Pauser)
    }

    /// Emergency pause the contract. Callable by Admin OR Pauser role.
    ///
    /// Halts all sensitive state-mutating entrypoints immediately.
    pub fn pause(env: Env, caller: Address) -> Result<(), TrustFlowError> {
        caller.require_auth();
        extend_instance_ttl(&env);
        let admin: Address = env.storage().instance().get(&DataKey::Admin).unwrap();
        let pauser: Option<Address> = env.storage().instance().get(&DataKey::Pauser);

        let is_admin = caller == admin;
        let is_pauser = pauser.map_or(false, |p| caller == p);

        if !is_admin && !is_pauser {
            return Err(TrustFlowError::Unauthorized);
        }

        let currently_paused: bool = env
            .storage()
            .instance()
            .get(&DataKey::Paused)
            .unwrap_or(false);

        if !currently_paused {
            env.storage().instance().set(&DataKey::Paused, &true);
            env.events().publish(
                (symbol_short!("circuit"), symbol_short!("pause")),
                ContractPaused { caller },
            );
        }
        Ok(())
    }

    /// Resume normal contract operations. Admin-only.
    ///
    /// The Pauser role cannot call this function — only the Admin can resume
    /// operations after an incident investigation.
    pub fn unpause(env: Env, caller: Address) -> Result<(), TrustFlowError> {
        caller.require_auth();
        extend_instance_ttl(&env);
        let admin: Address = env.storage().instance().get(&DataKey::Admin).unwrap();
        if caller != admin {
            return Err(TrustFlowError::Unauthorized);
        }

        let currently_paused: bool = env
            .storage()
            .instance()
            .get(&DataKey::Paused)
            .unwrap_or(false);

        if currently_paused {
            env.storage().instance().set(&DataKey::Paused, &false);
            env.events().publish(
                (symbol_short!("circuit"), symbol_short!("unpause")),
                ContractUnpaused { admin: caller },
            );
        }
        Ok(())
    }

    /// Return whether the contract is currently emergency paused.
    pub fn is_paused(env: Env) -> bool {
        env.storage()
            .instance()
            .get(&DataKey::Paused)
            .unwrap_or(false)
    }

    // -----------------------------------------------------------------------
    // Juror staking
    // -----------------------------------------------------------------------

    /// Stake `amount` tokens.  Transfers tokens from `juror` to this contract.
    pub fn stake(env: Env, juror: Address, amount: i128) -> Result<(), TrustFlowError> {
        juror.require_auth();
        extend_instance_ttl(&env);
        require_not_paused(&env)?;
        if amount <= 0 {
            return Err(TrustFlowError::InvalidAmount);
        }
        let token: Address = env.storage().instance().get(&DataKey::Token).unwrap();
        token::Client::new(&env, &token).transfer(&juror, &env.current_contract_address(), &amount);

        let key = DataKey::JurorStake(juror.clone());
        let prev: i128 = env.storage().persistent().get(&key).unwrap_or(0);
        let new_total = prev
            .checked_add(amount)
            .ok_or(TrustFlowError::ArithmeticOverflow)?;
        env.storage().persistent().set(&key, &new_total);
        extend_persistent_ttl(&env, &key);

        // First stake (or re-staking after a full withdrawal) — add to the
        // juror-selection registry. Defensively checks `contains` rather
        // than relying solely on `prev == 0`, so a bug elsewhere can never
        // produce a duplicate entry.
        if prev == 0 {
            let mut registry: Vec<Address> = env
                .storage()
                .instance()
                .get(&DataKey::JurorRegistry)
                .unwrap_or_else(|| Vec::new(&env));
            if !registry.contains(&juror) {
                registry.push_back(juror.clone());
                env.storage()
                    .instance()
                    .set(&DataKey::JurorRegistry, &registry);
            }
        }

        env.events().publish(
            (symbol_short!("stake"), symbol_short!("staked")),
            Staked {
                juror,
                amount,
                new_total,
            },
        );

        Ok(())
    }

    /// Withdraw `amount` tokens that have not been slashed.
    pub fn unstake(env: Env, juror: Address, amount: i128) -> Result<(), TrustFlowError> {
        juror.require_auth();
        extend_instance_ttl(&env);
        require_not_paused(&env)?;
        let key = DataKey::JurorStake(juror.clone());
        let current: i128 = env.storage().persistent().get(&key).unwrap_or(0);
        if current < amount {
            return Err(TrustFlowError::InsufficientStake);
        }
        let token: Address = env.storage().instance().get(&DataKey::Token).unwrap();
        token::Client::new(&env, &token).transfer(&env.current_contract_address(), &juror, &amount);
        let remaining = current
            .checked_sub(amount)
            .ok_or(TrustFlowError::ArithmeticOverflow)?;
        env.storage().persistent().set(&key, &remaining);
        extend_persistent_ttl(&env, &key);

        // Fully withdrawn — drop from the juror-selection registry so a
        // zero-stake address is never drawn into a future panel.
        if remaining == 0 {
            let mut registry: Vec<Address> = env
                .storage()
                .instance()
                .get(&DataKey::JurorRegistry)
                .unwrap_or_else(|| Vec::new(&env));
            if let Some(idx) = registry.first_index_of(&juror) {
                registry.remove(idx);
                env.storage()
                    .instance()
                    .set(&DataKey::JurorRegistry, &registry);
            }
        }

        env.events().publish(
            (symbol_short!("stake"), symbol_short!("unstaked")),
            Unstaked {
                juror,
                amount,
                remaining,
            },
        );

        Ok(())
    }

    /// Return the current staked balance for `juror`.
    pub fn get_stake(env: Env, juror: Address) -> i128 {
        env.storage()
            .persistent()
            .get(&DataKey::JurorStake(juror))
            .unwrap_or(0)
    }

    /// Return how many times `juror` has been slashed.
    pub fn get_slash_count(env: Env, juror: Address) -> u32 {
        env.storage()
            .persistent()
            .get(&DataKey::JurorSlashCount(juror))
            .unwrap_or(0)
    }

    /// Extend the TTL of a juror's stake/slash-count storage. Callable by
    /// anyone. Errors if the juror has no stake on record.
    pub fn bump_juror_stake_ttl(env: Env, juror: Address) -> Result<u32, TrustFlowError> {
        // A juror may stay staked for a long time between disputes; without
        // periodic maintenance their stake entry could archive and, on the
        // next dispute they are drawn into, `resolve_dispute` would be
        // unable to read or slash it. Returns the ledger sequence up to
        // which the stake is now guaranteed to live.
        let stake_key = DataKey::JurorStake(juror.clone());
        if !env.storage().persistent().has(&stake_key) {
            return Err(TrustFlowError::JurorStakeNotFound);
        }

        extend_instance_ttl(&env);
        extend_persistent_ttl(&env, &stake_key);
        extend_persistent_ttl(&env, &DataKey::JurorSlashCount(juror.clone()));

        let live_until_ledger = env
            .ledger()
            .sequence()
            .saturating_add(PERSISTENT_BUMP_AMOUNT);
        env.events().publish(
            (symbol_short!("juror"), symbol_short!("ttlbump")),
            JurorStakeTtlBumped {
                juror,
                live_until_ledger,
            },
        );

        Ok(live_until_ledger)
    }

    // -----------------------------------------------------------------------
    // Escrow lifecycle
    // -----------------------------------------------------------------------

    /// Create an escrow and lock `amount` tokens from `depositor`.
    /// Returns the new escrow ID.
    pub fn create_escrow(
        env: Env,
        depositor: Address,
        beneficiary: Address,
        amount: i128,
    ) -> Result<u64, TrustFlowError> {
        depositor.require_auth();
        extend_instance_ttl(&env);
        require_not_paused(&env)?;
        if amount <= 0 {
            return Err(TrustFlowError::InvalidAmount);
        }

        // Reserve the escrow ID (and so prove the counter won't overflow)
        // *before* moving any funds — otherwise an overflow here would
        // leave a depositor's tokens locked in the contract with no escrow
        // record ever created to reclaim them against.
        let counter: u64 = env
            .storage()
            .instance()
            .get(&DataKey::EscrowCounter)
            .unwrap_or(0);
        let id = counter
            .checked_add(1)
            .ok_or(TrustFlowError::ArithmeticOverflow)?;

        let token: Address = env.storage().instance().get(&DataKey::Token).unwrap();
        try_token_transfer(
            &env,
            &token,
            &depositor,
            &env.current_contract_address(),
            amount,
        )?;

        env.storage().instance().set(&DataKey::EscrowCounter, &id);

        let escrow_key = DataKey::Escrow(id);
        env.storage().persistent().set(
            &escrow_key,
            &EscrowRecord {
                id,
                depositor,
                beneficiary,
                amount,
                status: EscrowStatus::PendingAcceptance,
                milestones: Vec::new(&env),
            },
        );
        extend_persistent_ttl(&env, &escrow_key);
        snapshot_fee_config(&env, id);
        Ok(id)
    }

    /// Initialise an escrow with specific milestones and lock `amount` tokens.
    pub fn init_escrow(
        env: Env,
        depositor: Address,
        beneficiary: Address,
        milestones: Vec<Milestone>,
    ) -> Result<u64, TrustFlowError> {
        depositor.require_auth();
        extend_instance_ttl(&env);
        require_not_paused(&env)?;

        let max_release_time = env
            .ledger()
            .sequence()
            .saturating_add(MAX_MILESTONE_DURATION_LEDGERS);

        let mut total_amount: i128 = 0;
        for m in milestones.iter() {
            if m.amount <= 0 {
                return Err(TrustFlowError::InvalidAmount);
            }
            if m.release_time > max_release_time {
                return Err(TrustFlowError::MilestoneDeadlineTooFar);
            }
            total_amount = total_amount
                .checked_add(m.amount)
                .ok_or(TrustFlowError::ArithmeticOverflow)?;
        }

        if total_amount <= 0 {
            return Err(TrustFlowError::InvalidAmount);
        }

        // Reserve the escrow ID (and so prove the counter won't overflow)
        // *before* moving any funds — otherwise an overflow here would
        // leave a depositor's tokens locked in the contract with no escrow
        // record ever created to reclaim them against.
        let counter: u64 = env
            .storage()
            .instance()
            .get(&DataKey::EscrowCounter)
            .unwrap_or(0);
        let id = counter
            .checked_add(1)
            .ok_or(TrustFlowError::ArithmeticOverflow)?;

        let token: Address = env.storage().instance().get(&DataKey::Token).unwrap();
        try_token_transfer(
            &env,
            &token,
            &depositor,
            &env.current_contract_address(),
            total_amount,
        )?;

        env.storage().instance().set(&DataKey::EscrowCounter, &id);

        let escrow_key = DataKey::Escrow(id);
        env.storage().persistent().set(
            &escrow_key,
            &EscrowRecord {
                id,
                depositor: depositor.clone(),
                beneficiary: beneficiary.clone(),
                amount: total_amount,
                status: EscrowStatus::PendingAcceptance,
                milestones,
            },
        );
        extend_persistent_ttl(&env, &escrow_key);
        snapshot_fee_config(&env, id);

        env.events().publish(
            (symbol_short!("escrow"), symbol_short!("init")),
            EscrowInitialized {
                escrow_id: id,
                depositor,
                beneficiary,
                amount: total_amount,
            },
        );

        Ok(id)
    }

    /// Beneficiary accepts a `PendingAcceptance` escrow, moving it to
    /// `Active` so milestone releases and disputes can proceed. Once
    /// accepted, the depositor can no longer `cancel_escrow` it.
    pub fn accept_escrow(env: Env, escrow_id: u64, caller: Address) -> Result<(), TrustFlowError> {
        caller.require_auth();
        extend_instance_ttl(&env);
        require_not_paused(&env)?;

        let escrow_key = DataKey::Escrow(escrow_id);
        let mut escrow: EscrowRecord = env
            .storage()
            .persistent()
            .get(&escrow_key)
            .ok_or(TrustFlowError::EscrowNotFound)?;

        if caller != escrow.beneficiary {
            return Err(TrustFlowError::Unauthorized);
        }
        if escrow.status != EscrowStatus::PendingAcceptance {
            return Err(TrustFlowError::InvalidState);
        }

        escrow.status = EscrowStatus::Active;
        env.storage().persistent().set(&escrow_key, &escrow);
        extend_persistent_ttl(&env, &escrow_key);

        env.events().publish(
            (symbol_short!("escrow"), symbol_short!("accept")),
            EscrowAccepted {
                escrow_id,
                beneficiary: escrow.beneficiary,
            },
        );

        Ok(())
    }

    /// Depositor cancels a `PendingAcceptance` escrow and is refunded in
    /// full. Once the beneficiary has called `accept_escrow` the escrow is
    /// `Active` and can no longer be cancelled — only disputed or settled
    /// through the normal milestone/dispute flow.
    pub fn cancel_escrow(env: Env, escrow_id: u64, caller: Address) -> Result<(), TrustFlowError> {
        caller.require_auth();
        extend_instance_ttl(&env);
        require_not_paused(&env)?;

        let escrow_key = DataKey::Escrow(escrow_id);
        let mut escrow: EscrowRecord = env
            .storage()
            .persistent()
            .get(&escrow_key)
            .ok_or(TrustFlowError::EscrowNotFound)?;

        if caller != escrow.depositor {
            return Err(TrustFlowError::Unauthorized);
        }
        if escrow.status != EscrowStatus::PendingAcceptance {
            return Err(TrustFlowError::InvalidState);
        }

        // -- Accounting first, then the refund transfer. --
        escrow.status = EscrowStatus::Cancelled;
        env.storage().persistent().set(&escrow_key, &escrow);
        extend_persistent_ttl(&env, &escrow_key);

        let token: Address = env.storage().instance().get(&DataKey::Token).unwrap();
        try_token_transfer(
            &env,
            &token,
            &env.current_contract_address(),
            &escrow.depositor,
            escrow.amount,
        )?;

        env.events().publish(
            (symbol_short!("escrow"), symbol_short!("cancel")),
            EscrowCancelled {
                escrow_id,
                depositor: escrow.depositor,
                amount_refunded: escrow.amount,
            },
        );

        Ok(())
    }

    /// Release a `gross_amount` tranche of a milestone to its beneficiary,
    /// splitting the escrow's snapshotted fee to its snapshotted treasury
    /// atomically. Caller must be the depositor. May be called repeatedly
    /// per milestone; settles the escrow once fully released.
    pub fn release_milestone_tranche(
        env: Env,
        escrow_id: u64,
        milestone_index: u32,
        gross_amount: i128,
        caller: Address,
    ) -> Result<(), TrustFlowError> {
        // Each tranche is charged exactly
        // cumulative_fee(escrow_released_after) - cumulative_fee(escrow_released_before),
        // which guarantees splitting one release into many tranches never
        // changes the total fee collected across the whole escrow (see
        // `cumulative_fee`). All validation and storage accounting happens
        // before either token transfer, and both transfers happen in this
        // same invocation -- if either fails, Soroban rolls back the whole
        // call, so there is no way to end up with mismatched books.
        caller.require_auth();
        extend_instance_ttl(&env);
        require_not_paused(&env)?;

        if gross_amount <= 0 {
            return Err(TrustFlowError::InvalidAmount);
        }

        let escrow_key = DataKey::Escrow(escrow_id);
        let mut escrow: EscrowRecord = env
            .storage()
            .persistent()
            .get(&escrow_key)
            .ok_or(TrustFlowError::EscrowNotFound)?;

        if caller != escrow.depositor {
            return Err(TrustFlowError::Unauthorized);
        }
        if escrow.status != EscrowStatus::Active {
            return Err(TrustFlowError::InvalidState);
        }

        let mut milestone = escrow
            .milestones
            .get(milestone_index)
            .ok_or(TrustFlowError::MilestoneNotFound)?;

        // Time-lock check: milestone cannot be claimed before its release_time
        let current_ledger = env.ledger().sequence();
        if current_ledger < milestone.release_time {
            return Err(TrustFlowError::MilestoneTimeLocked);
        }

        let milestone_key = DataKey::MilestoneReleased(MilestoneKey {
            escrow_id,
            milestone_index,
        });
        let milestone_released_before: i128 =
            env.storage().persistent().get(&milestone_key).unwrap_or(0);
        let milestone_released_after = milestone_released_before
            .checked_add(gross_amount)
            .ok_or(TrustFlowError::InvalidAmount)?;
        if milestone_released_after > milestone.amount {
            return Err(TrustFlowError::MilestoneAmountMismatch);
        }

        let released_key = DataKey::EscrowReleased(escrow_id);
        let escrow_released_before: i128 =
            env.storage().persistent().get(&released_key).unwrap_or(0);
        let escrow_released_after = escrow_released_before
            .checked_add(gross_amount)
            .ok_or(TrustFlowError::InvalidAmount)?;
        if escrow_released_after > escrow.amount {
            return Err(TrustFlowError::MilestoneAmountMismatch);
        }

        let fee_config_key = DataKey::EscrowFeeConfig(escrow_id);
        let fee_config: EscrowFeeConfig = env
            .storage()
            .persistent()
            .get(&fee_config_key)
            .ok_or(TrustFlowError::EscrowNotFound)?;
        extend_persistent_ttl(&env, &fee_config_key);

        let fee_before = cumulative_fee(escrow_released_before, fee_config.fee_bps)?;
        let fee_after = cumulative_fee(escrow_released_after, fee_config.fee_bps)?;
        let treasury_fee = fee_after
            .checked_sub(fee_before)
            .ok_or(TrustFlowError::InvalidAmount)?;
        let beneficiary_payout = gross_amount
            .checked_sub(treasury_fee)
            .ok_or(TrustFlowError::InvalidAmount)?;

        // -- All validation done; persist accounting before any transfer. --

        milestone.approved = true;
        escrow.milestones.set(milestone_index, milestone);
        if escrow_released_after == escrow.amount {
            escrow.status = EscrowStatus::Settled;
        }
        env.storage().persistent().set(&escrow_key, &escrow);
        extend_persistent_ttl(&env, &escrow_key);

        env.storage()
            .persistent()
            .set(&milestone_key, &milestone_released_after);
        extend_persistent_ttl(&env, &milestone_key);

        env.storage()
            .persistent()
            .set(&released_key, &escrow_released_after);
        extend_persistent_ttl(&env, &released_key);

        // -- Accounting is durable; now move the tokens. --

        let token: Address = env.storage().instance().get(&DataKey::Token).unwrap();
        let contract_address = env.current_contract_address();
        try_token_transfer(
            &env,
            &token,
            &contract_address,
            &escrow.beneficiary,
            beneficiary_payout,
        )?;
        try_token_transfer(
            &env,
            &token,
            &contract_address,
            &fee_config.treasury,
            treasury_fee,
        )?;

        env.events().publish(
            (
                symbol_short!("mstone"),
                symbol_short!("release"),
                escrow_id,
                milestone_index,
            ),
            MilestoneTrancheReleased {
                gross_amount,
                treasury_fee,
                beneficiary_payout,
                milestone_released: milestone_released_after,
                escrow_released: escrow_released_after,
                beneficiary: escrow.beneficiary,
                treasury: fee_config.treasury,
            },
        );

        Ok(())
    }

    // -----------------------------------------------------------------------
    // Dispute management
    // -----------------------------------------------------------------------

    /// Raise a dispute on an active escrow.  Only the depositor or beneficiary
    /// may call this.
    pub fn raise_dispute(
        env: Env,
        escrow_id: u64,
        caller: Address,
        reason: String,
    ) -> Result<(), TrustFlowError> {
        caller.require_auth();
        extend_instance_ttl(&env);
        require_not_paused(&env)?;
        let escrow_key = DataKey::Escrow(escrow_id);
        let mut escrow: EscrowRecord = env
            .storage()
            .persistent()
            .get(&escrow_key)
            .ok_or(TrustFlowError::EscrowNotFound)?;

        if escrow.status != EscrowStatus::Active {
            return Err(TrustFlowError::InvalidState);
        }
        if caller != escrow.depositor && caller != escrow.beneficiary {
            return Err(TrustFlowError::Unauthorized);
        }

        escrow.status = EscrowStatus::Disputed;
        env.storage().persistent().set(&escrow_key, &escrow);
        extend_persistent_ttl(&env, &escrow_key);

        // Dispute settlement depends on the cumulative released amount.
        // Keep it alive whenever the escrow is refreshed on dispute entry.
        extend_persistent_ttl(&env, &DataKey::EscrowReleased(escrow_id));

        let now = env.ledger().sequence();
        let commit_deadline = now.saturating_add(COMMIT_WINDOW_LEDGERS);
        let reveal_deadline = commit_deadline.saturating_add(REVEAL_WINDOW_LEDGERS);
        let quorum_bps: u32 = env
            .storage()
            .instance()
            .get(&DataKey::QuorumBps)
            .unwrap_or(DEFAULT_QUORUM_BPS);

        let dispute_key = DataKey::Dispute(escrow_id);
        env.storage().persistent().set(
            &dispute_key,
            &DisputeRecord {
                escrow_id,
                raised_by: caller,
                reason,
                resolved: false,
                ruling_for_depositor: false,
                commit_deadline,
                reveal_deadline,
                quorum_bps,
            },
        );
        extend_persistent_ttl(&env, &dispute_key);

        // Weighted-random juror selection — see the module comment above
        // `JUROR_PANEL_SIZE`. Never rejects the dispute itself even if the
        // panel comes back empty (no eligible jurors yet): that leaves the
        // dispute unresolvable until someone stakes, the same end state as
        // today when nobody ends up voting.
        let jurors = select_jury(&env, &escrow.depositor, &escrow.beneficiary)?;
        let jurors_key = DataKey::DisputeJurors(escrow_id);
        env.storage().persistent().set(&jurors_key, &jurors);
        extend_persistent_ttl(&env, &jurors_key);

        env.events().publish(
            (symbol_short!("dispute"), symbol_short!("jury")),
            JurySelected { escrow_id, jurors },
        );

        Ok(())
    }

    /// Return the weighted-random juror panel selected for a dispute at
    /// `raise_dispute` time, or an empty list if none has been raised (or
    /// none were eligible when it was).
    pub fn get_dispute_jurors(env: Env, escrow_id: u64) -> Vec<Address> {
        env.storage()
            .persistent()
            .get(&DataKey::DisputeJurors(escrow_id))
            .unwrap_or_else(|| Vec::new(&env))
    }

    /// Commit to a vote on an open dispute, without revealing it.
    ///
    /// The calling juror must have a positive stake balance. `commitment`
    /// must be `sha256(vote_byte ++ salt)` — callers compute this off-chain
    /// (or via [`TrustFlow::hash_vote`] in tests) and keep `vote` and `salt`
    /// secret until the reveal phase. Only callable before the dispute's
    /// commit window closes.
    ///
    /// **Hash preimage format** (for integrators building commitments
    /// off-chain):
    /// - `vote_byte`: `0x01` if voting for the depositor, `0x00` if voting
    ///   for the beneficiary (single byte).
    /// - `salt`: exactly 32 bytes of caller-chosen randomness (the
    ///   [`BytesN<32>`] type enforces this length on-chain; off-chain
    ///   tooling must pad or generate 32 bytes).
    /// - The preimage is the concatenation `[vote_byte, salt[0], salt[1],
    ///   ..., salt[31]]` (33 bytes total), hashed with SHA-256.
    pub fn commit_vote(
        env: Env,
        escrow_id: u64,
        juror: Address,
        commitment: BytesN<32>,
    ) -> Result<(), TrustFlowError> {
        juror.require_auth();
        extend_instance_ttl(&env);
        require_not_paused(&env)?;

        let stake: i128 = env
            .storage()
            .persistent()
            .get(&DataKey::JurorStake(juror.clone()))
            .unwrap_or(0);
        if stake <= 0 {
            return Err(TrustFlowError::InsufficientStake);
        }

        let dispute_key = DataKey::Dispute(escrow_id);
        let dispute: DisputeRecord = env
            .storage()
            .persistent()
            .get(&dispute_key)
            .ok_or(TrustFlowError::DisputeNotFound)?;
        if dispute.resolved {
            return Err(TrustFlowError::DisputeAlreadyResolved);
        }
        if env.ledger().sequence() >= dispute.commit_deadline {
            return Err(TrustFlowError::CommitPhaseEnded);
        }

        let jurors: Vec<Address> = env
            .storage()
            .persistent()
            .get(&DataKey::DisputeJurors(escrow_id))
            .unwrap_or_else(|| Vec::new(&env));
        if !jurors.contains(&juror) {
            return Err(TrustFlowError::NotSelectedJuror);
        }

        let commit_key = DataKey::JurorCommit(VoteKey {
            escrow_id,
            juror: juror.clone(),
        });
        if env.storage().persistent().has(&commit_key) {
            return Err(TrustFlowError::AlreadyCommitted);
        }

        env.storage().persistent().set(&commit_key, &commitment);
        extend_persistent_ttl(&env, &commit_key);
        extend_persistent_ttl(&env, &dispute_key);

        env.events().publish(
            (symbol_short!("vote"), symbol_short!("commit")),
            VoteCommitted { escrow_id, juror },
        );

        Ok(())
    }

    /// Reveal a previously committed vote. Only callable once the dispute's
    /// commit window has closed and before its reveal window closes; the
    /// revealed `(vote_for_depositor, salt)` pair must hash to the juror's
    /// stored commitment.
    ///
    /// After a successful reveal the stored commitment is cleared to free
    /// storage and prevent accidental reuse; the vote itself is recorded
    /// under [`DataKey::JurorVote`] and the juror is appended to the
    /// dispute's voter list.
    ///
    /// Replay protection: a second call for the same `(escrow_id, juror)`
    /// is rejected with [`TrustFlowError::AlreadyVoted`] because the
    /// [`DataKey::JurorVote`] entry already exists.
    ///
    /// * `vote_for_depositor` – `true` rules in favour of the depositor;
    ///   `false` rules in favour of the beneficiary.
    /// * `salt` – the exact 32-byte salt used when computing the
    ///   commitment. Must match the preimage documented in
    ///   [`TrustFlow::commit_vote`].
    pub fn reveal_vote(
        env: Env,
        escrow_id: u64,
        juror: Address,
        vote_for_depositor: bool,
        salt: BytesN<32>,
    ) -> Result<(), TrustFlowError> {
        juror.require_auth();
        extend_instance_ttl(&env);
        require_not_paused(&env)?;

        let dispute_key = DataKey::Dispute(escrow_id);
        let dispute: DisputeRecord = env
            .storage()
            .persistent()
            .get(&dispute_key)
            .ok_or(TrustFlowError::DisputeNotFound)?;
        if dispute.resolved {
            return Err(TrustFlowError::DisputeAlreadyResolved);
        }
        let now = env.ledger().sequence();
        if now < dispute.commit_deadline || now >= dispute.reveal_deadline {
            return Err(TrustFlowError::RevealPhaseNotOpen);
        }

        // Check AlreadyVoted before NoCommitFound: after a successful
        // reveal the commitment is cleared, so a duplicate reveal would
        // otherwise surface the wrong error.
        let vote_key = DataKey::JurorVote(VoteKey {
            escrow_id,
            juror: juror.clone(),
        });
        if env.storage().persistent().has(&vote_key) {
            return Err(TrustFlowError::AlreadyVoted);
        }

        let commit_key = DataKey::JurorCommit(VoteKey {
            escrow_id,
            juror: juror.clone(),
        });
        let commitment: BytesN<32> = env
            .storage()
            .persistent()
            .get(&commit_key)
            .ok_or(TrustFlowError::NoCommitFound)?;

        if hash_vote(&env, vote_for_depositor, &salt) != commitment {
            return Err(TrustFlowError::InvalidReveal);
        }

        env.storage()
            .persistent()
            .set(&vote_key, &vote_for_depositor);
        extend_persistent_ttl(&env, &vote_key);

        // Clear the commitment to free storage and prevent accidental reuse.
        env.storage().persistent().remove(&commit_key);

        let voters_key = DataKey::DisputeVoters(escrow_id);
        let mut voters: Vec<Address> = env
            .storage()
            .persistent()
            .get(&voters_key)
            .unwrap_or_else(|| Vec::new(&env));
        voters.push_back(juror.clone());
        env.storage().persistent().set(&voters_key, &voters);
        extend_persistent_ttl(&env, &voters_key);
        extend_persistent_ttl(&env, &dispute_key);

        env.events().publish(
            (symbol_short!("vote"), symbol_short!("reveal")),
            VoteRevealed {
                escrow_id,
                juror,
                vote_for_depositor,
            },
        );

        Ok(())
    }

    /// Resolve a dispute by tallying juror votes.
    ///
    /// Jurors whose vote disagrees with the majority ruling are **slashed**:
    /// `escalated_slash_bps(slash_bps, prior_offenses) / 10_000` of their
    /// current stake is burned from their in-contract balance, where
    /// `prior_offenses` is [`TrustFlow::get_slash_count`] *before* this
    /// slash — so a juror who has consistently voted against the majority
    /// across past disputes pays a progressively higher rate than a
    /// first-time offender. In the event of a tie the ruling favours the
    /// depositor.
    ///
    /// Returns `true` if the ruling is for the depositor, `false` otherwise.
    pub fn resolve_dispute(env: Env, escrow_id: u64) -> Result<bool, TrustFlowError> {
        extend_instance_ttl(&env);
        require_not_paused(&env)?;
        let dispute_key = DataKey::Dispute(escrow_id);
        let mut dispute: DisputeRecord = env
            .storage()
            .persistent()
            .get(&dispute_key)
            .ok_or(TrustFlowError::DisputeNotFound)?;
        if dispute.resolved {
            return Err(TrustFlowError::DisputeAlreadyResolved);
        }
        if env.ledger().sequence() < dispute.reveal_deadline {
            return Err(TrustFlowError::RevealPhaseNotEnded);
        }

        let voters: Vec<Address> = env
            .storage()
            .persistent()
            .get(&DataKey::DisputeVoters(escrow_id))
            .unwrap_or_else(|| Vec::new(&env));
        if voters.is_empty() {
            return Err(TrustFlowError::NoVotesCast);
        }

        // Quorum: compared against this dispute's *selected panel* size,
        // not the whole juror registry, so it stays meaningful regardless
        // of how many jurors were actually drawn (see DEFAULT_QUORUM_BPS).
        // Uses the rate snapshotted onto the dispute at `raise_dispute`
        // time, not whatever the global default is right now — like
        // `EscrowFeeConfig`, an admin changing it can never retroactively
        // move the goalposts on a dispute already underway. Cross-
        // multiplied to avoid floating point / truncation.
        let panel: Vec<Address> = env
            .storage()
            .persistent()
            .get(&DataKey::DisputeJurors(escrow_id))
            .unwrap_or_else(|| Vec::new(&env));
        let quorum_bps = dispute.quorum_bps;
        let quorum_met = (voters.len() as u64) * (BPS_DENOMINATOR as u64)
            >= (panel.len() as u64) * (quorum_bps as u64);

        // Tally
        let mut for_depositor: u32 = 0;
        let mut for_beneficiary: u32 = 0;
        for voter in voters.iter() {
            let vote: bool = env
                .storage()
                .persistent()
                .get(&DataKey::JurorVote(VoteKey {
                    escrow_id,
                    juror: voter.clone(),
                }))
                .unwrap_or(false);
            if vote {
                for_depositor = for_depositor
                    .checked_add(1)
                    .ok_or(TrustFlowError::ArithmeticOverflow)?;
            } else {
                for_beneficiary = for_beneficiary
                    .checked_add(1)
                    .ok_or(TrustFlowError::ArithmeticOverflow)?;
            }
        }

        // Below quorum, the tally above is too thin to trust as a genuine
        // majority (that's the whole point of requiring one) — default to
        // favouring the depositor, the same convention an exact tie
        // already uses, rather than leaving the dispute stuck unresolved
        // forever. Nobody is slashed: there's no trustworthy majority to
        // have voted against.
        let ruling = if quorum_met {
            for_depositor >= for_beneficiary // tie breaks in favour of the depositor
        } else {
            true
        };

        // Slash minority voters — only when quorum was actually met.
        let slash_bps: u32 = env
            .storage()
            .instance()
            .get(&DataKey::SlashBps)
            .unwrap_or(DEFAULT_SLASH_BPS);

        if quorum_met {
            for voter in voters.iter() {
                let vote: bool = env
                    .storage()
                    .persistent()
                    .get(&DataKey::JurorVote(VoteKey {
                        escrow_id,
                        juror: voter.clone(),
                    }))
                    .unwrap_or(false);

                if vote != ruling {
                    let stake_key = DataKey::JurorStake(voter.clone());
                    let stake: i128 = env.storage().persistent().get(&stake_key).unwrap_or(0);

                    // Escalating rate: a juror who has been slashed before pays
                    // a higher percentage this time — consistently voting
                    // against the majority costs progressively more than a
                    // one-off mistake. `prior_offenses` is read before
                    // incrementing below, so a juror's first-ever slash is
                    // still charged exactly the base `slash_bps`.
                    let slash_count_key = DataKey::JurorSlashCount(voter.clone());
                    let prior_offenses: u32 = env
                        .storage()
                        .persistent()
                        .get(&slash_count_key)
                        .unwrap_or(0);
                    let effective_slash_bps = escalated_slash_bps(slash_bps, prior_offenses);

                    // slash_amount = stake * effective_slash_bps / 10_000, capped at stake.
                    //
                    // Three-tier safe arithmetic:
                    //   1. Try i128 checked_mul (fast path, covers typical values).
                    //   2. Widen to u128 for stakes up to ~3.4e35 with bps up to
                    //      ~10_000 (covers virtually all realistic values).
                    //   3. If even u128 overflows, divide first then multiply —
                    //      this truncates early but guarantees no overflow for any
                    //      stake/bps combination that fits in i128.
                    let slash: i128 = {
                        let stake_u128 = stake as u128;
                        let bps_u128 = effective_slash_bps as u128;
                        let slash_u128 = stake
                            .checked_mul(effective_slash_bps as i128)
                            .and_then(|v| v.checked_div(10_000))
                            .map(|v| v as u128)
                            .or_else(|| {
                                // i128 overflow — try u128
                                stake_u128
                                    .checked_mul(bps_u128)
                                    .and_then(|v| v.checked_div(10_000))
                                    .or_else(|| {
                                        // u128 overflow too — divide first
                                        stake_u128
                                            .checked_div(10_000)
                                            .map(|q| q.saturating_mul(bps_u128))
                                    })
                            })
                            .unwrap_or(stake_u128)
                            .min(stake_u128);
                        slash_u128 as i128
                    };

                    let remaining_stake = stake
                        .checked_sub(slash)
                        .ok_or(TrustFlowError::ArithmeticOverflow)?;
                    env.storage().persistent().set(&stake_key, &remaining_stake);
                    extend_persistent_ttl(&env, &stake_key);

                    let new_count = prior_offenses
                        .checked_add(1)
                        .ok_or(TrustFlowError::ArithmeticOverflow)?;
                    env.storage().persistent().set(&slash_count_key, &new_count);
                    extend_persistent_ttl(&env, &slash_count_key);

                    env.events().publish(
                        (symbol_short!("slash"), symbol_short!("slashed")),
                        JurorSlashed {
                            escrow_id,
                            juror: voter,
                            slash_amount: slash,
                            remaining_stake,
                            slash_count: new_count,
                        },
                    );
                }
            }
        }

        // Finalise dispute
        dispute.resolved = true;
        dispute.ruling_for_depositor = ruling;
        env.storage().persistent().set(&dispute_key, &dispute);
        extend_persistent_ttl(&env, &dispute_key);

        // Settle escrow funds. Any milestone tranches already released via
        // `release_milestone_tranche` before the dispute was raised have
        // already left the contract, so only the amount still locked
        // (escrow.amount - cumulative released) is transferred here. When no
        // partial release has occurred `released` is 0 and this transfers
        // the full `escrow.amount`, matching prior behavior exactly.
        let escrow_key = DataKey::Escrow(escrow_id);
        let mut escrow: EscrowRecord = env
            .storage()
            .persistent()
            .get(&escrow_key)
            .ok_or(TrustFlowError::EscrowNotFound)?;
        let token: Address = env.storage().instance().get(&DataKey::Token).unwrap();
        let token_client = token::Client::new(&env, &token);

        let released: i128 = env
            .storage()
            .persistent()
            .get(&DataKey::EscrowReleased(escrow_id))
            .unwrap_or(0);
        let remaining = escrow
            .amount
            .checked_sub(released)
            .ok_or(TrustFlowError::ArithmeticOverflow)?;

        let recipient = if ruling {
            escrow.depositor.clone()
        } else {
            escrow.beneficiary.clone()
        };
        let amount_paid = if remaining > 0 {
            token_client.transfer(&env.current_contract_address(), &recipient, &remaining);
            remaining
        } else {
            0
        };

        escrow.status = EscrowStatus::Settled;
        env.storage().persistent().set(&escrow_key, &escrow);
        extend_persistent_ttl(&env, &escrow_key);

        env.events().publish(
            (symbol_short!("dispute"), symbol_short!("resolved")),
            DisputeResolved {
                escrow_id,
                ruling_for_depositor: ruling,
                votes_for_depositor: for_depositor,
                votes_for_beneficiary: for_beneficiary,
                recipient,
                amount_paid,
                quorum_met,
            },
        );

        Ok(ruling)
    }

    // -----------------------------------------------------------------------
    // State archival / TTL maintenance
    // -----------------------------------------------------------------------

    /// Extend the TTL of an escrow's persistent storage (and its dispute
    /// records, if any) so it survives long periods of inactivity without
    /// being archived. Callable by anyone — e.g. a keeper/cron job — since it
    /// only pays for rent and cannot mutate escrow state or funds.
    ///
    /// Returns the ledger sequence up to which the escrow's storage is now
    /// guaranteed to live.
    pub fn bump_escrow_ttl(env: Env, escrow_id: u64) -> Result<u32, TrustFlowError> {
        let escrow_key = DataKey::Escrow(escrow_id);
        let escrow: EscrowRecord = env
            .storage()
            .persistent()
            .get(&escrow_key)
            .ok_or(TrustFlowError::EscrowNotFound)?;

        extend_instance_ttl(&env);
        extend_persistent_ttl(&env, &escrow_key);

        // Milestone-release accounting introduced alongside partial
        // settlement: the fee snapshot, the escrow-wide released counter,
        // and each milestone's own released counter all need to survive as
        // long as the escrow itself does.
        extend_persistent_ttl(&env, &DataKey::EscrowFeeConfig(escrow_id));
        extend_persistent_ttl(&env, &DataKey::EscrowReleased(escrow_id));
        for (index, _) in escrow.milestones.iter().enumerate() {
            extend_persistent_ttl(
                &env,
                &DataKey::MilestoneReleased(MilestoneKey {
                    escrow_id,
                    milestone_index: index as u32,
                }),
            );
        }

        let dispute_key = DataKey::Dispute(escrow_id);
        if env.storage().persistent().has(&dispute_key) {
            extend_persistent_ttl(&env, &dispute_key);
            let voters_key = DataKey::DisputeVoters(escrow_id);
            if env.storage().persistent().has(&voters_key) {
                extend_persistent_ttl(&env, &voters_key);
            }
        }

        let live_until_ledger = env
            .ledger()
            .sequence()
            .saturating_add(PERSISTENT_BUMP_AMOUNT);
        env.events().publish(
            (symbol_short!("escrow"), symbol_short!("ttlbump")),
            EscrowTtlBumped {
                escrow_id,
                live_until_ledger,
            },
        );

        Ok(live_until_ledger)
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use soroban_sdk::{
        testutils::{Address as _, Events as _, Ledger as _},
        token, Address, Env, IntoVal, String, TryFromVal,
    };

    // -----------------------------------------------------------------------
    // Helpers
    // -----------------------------------------------------------------------

    fn create_token(env: &Env) -> (Address, token::StellarAssetClient<'_>) {
        let admin = Address::random(env);
        let contract = env.register_stellar_asset_contract(admin.clone());
        let sac = token::StellarAssetClient::new(env, &contract);
        (contract, sac)
    }

    fn setup(
        env: &Env,
        slash_bps: u32,
    ) -> (TrustFlowClient<'_>, Address, token::StellarAssetClient<'_>) {
        let (token_addr, sac) = create_token(env);
        let id = env.register_contract(None, TrustFlow);
        let client = TrustFlowClient::new(env, &id);
        let admin = Address::random(env);
        client.initialize(&admin, &token_addr, &slash_bps);
        (client, token_addr, sac)
    }

    fn mint(sac: &token::StellarAssetClient, to: &Address, amount: i128) {
        sac.mint(to, &amount);
    }

    fn balance(env: &Env, token_addr: &Address, addr: &Address) -> i128 {
        token::Client::new(env, token_addr).balance(addr)
    }

    // The four helpers below read contract storage directly (via
    // `env.as_contract`) rather than through public getters — the contract
    // intentionally exposes no `get_escrow`/`get_escrow_fee_config`/
    // `get_milestone_released`/`get_escrow_released` entrypoints, to keep
    // its public ABI (and on-chain spec) minimal.

    fn read_escrow(env: &Env, contract_id: &Address, escrow_id: u64) -> EscrowRecord {
        env.as_contract(contract_id, || {
            env.storage()
                .persistent()
                .get(&DataKey::Escrow(escrow_id))
                .unwrap()
        })
    }

    fn read_escrow_fee_config(env: &Env, contract_id: &Address, escrow_id: u64) -> EscrowFeeConfig {
        env.as_contract(contract_id, || {
            env.storage()
                .persistent()
                .get(&DataKey::EscrowFeeConfig(escrow_id))
                .unwrap()
        })
    }

    fn read_milestone_released(
        env: &Env,
        contract_id: &Address,
        escrow_id: u64,
        milestone_index: u32,
    ) -> i128 {
        env.as_contract(contract_id, || {
            env.storage()
                .persistent()
                .get(&DataKey::MilestoneReleased(MilestoneKey {
                    escrow_id,
                    milestone_index,
                }))
                .unwrap_or(0)
        })
    }

    fn read_dispute(env: &Env, contract_id: &Address, escrow_id: u64) -> DisputeRecord {
        env.as_contract(contract_id, || {
            env.storage()
                .persistent()
                .get(&DataKey::Dispute(escrow_id))
                .unwrap()
        })
    }

    fn read_escrow_released(env: &Env, contract_id: &Address, escrow_id: u64) -> i128 {
        env.as_contract(contract_id, || {
            env.storage()
                .persistent()
                .get(&DataKey::EscrowReleased(escrow_id))
                .unwrap_or(0)
        })
    }

    /// A fixed salt used across tests. Commit-reveal secrecy only needs to
    /// hold between commit and reveal within a single dispute — reusing the
    /// same salt across independent test disputes doesn't weaken anything
    /// being tested here, since each commitment is still scoped to its own
    /// `(escrow_id, juror)` storage slot.
    fn test_salt(env: &Env) -> BytesN<32> {
        BytesN::from_array(env, &[7u8; 32])
    }

    fn dispute_round(
        env: &Env,
        client: &TrustFlowClient,
        sac: &token::StellarAssetClient,
        _token_addr: &Address,
        honest_jurors: &[Address],
        malicious_juror: &Address,
        _slash_bps: u32,
    ) -> u64 {
        let depositor = Address::random(env);
        let beneficiary = Address::random(env);

        mint(&sac, &depositor, 1_000);
        let escrow_id = client.create_escrow(&depositor, &beneficiary, &1_000);
        client.accept_escrow(&escrow_id, &beneficiary);

        client.raise_dispute(
            &escrow_id,
            &depositor,
            &String::from_slice(env, "test dispute"),
        );

        let salt = test_salt(env);

        // Commit phase: majority (honest jurors) commit to vote for
        // depositor; the malicious juror commits to vote with the minority.
        let honest_commitment = hash_vote(env, true, &salt);
        for j in honest_jurors {
            client.commit_vote(&escrow_id, j, &honest_commitment);
        }
        let malicious_commitment = hash_vote(env, false, &salt);
        client.commit_vote(&escrow_id, malicious_juror, &malicious_commitment);

        // Move past the commit window into the reveal window.
        advance_ledger(env, COMMIT_WINDOW_LEDGERS);

        for j in honest_jurors {
            client.reveal_vote(&escrow_id, j, &true, &salt);
        }
        client.reveal_vote(&escrow_id, malicious_juror, &false, &salt);

        // Move past the reveal window so `resolve_dispute` is callable.
        advance_ledger(env, REVEAL_WINDOW_LEDGERS);

        client.resolve_dispute(&escrow_id);
        escrow_id
    }

    // -----------------------------------------------------------------------
    // Basic staking
    // -----------------------------------------------------------------------

    #[test]
    fn test_stake_and_unstake() {
        let env = Env::default();
        env.mock_all_auths();

        let (client, token_addr, sac) = setup(&env, DEFAULT_SLASH_BPS);
        let juror = Address::random(&env);
        mint(&sac, &juror, 500);

        client.stake(&juror, &500);
        assert_eq!(client.get_stake(&juror), 500);
        assert_eq!(balance(&env, &token_addr, &juror), 0);

        client.unstake(&juror, &200);
        assert_eq!(client.get_stake(&juror), 300);
        assert_eq!(balance(&env, &token_addr, &juror), 200);
    }

    #[test]
    fn test_unstake_insufficient_funds() {
        let env = Env::default();
        env.mock_all_auths();

        let (client, _token_addr, sac) = setup(&env, DEFAULT_SLASH_BPS);
        let juror = Address::random(&env);
        mint(&sac, &juror, 100);
        client.stake(&juror, &100);

        let result = client.try_unstake(&juror, &200);
        assert_eq!(result, Err(Ok(TrustFlowError::InsufficientStake)));
    }

    #[test]
    fn test_stake_zero_rejected() {
        let env = Env::default();
        env.mock_all_auths();

        let (client, _token_addr, _sac) = setup(&env, DEFAULT_SLASH_BPS);
        let juror = Address::random(&env);

        let result = client.try_stake(&juror, &0);
        assert_eq!(result, Err(Ok(TrustFlowError::InvalidAmount)));
    }

    // -----------------------------------------------------------------------
    // Dispute voting
    // -----------------------------------------------------------------------

    #[test]
    fn test_commit_vote_requires_stake() {
        let env = Env::default();
        env.mock_all_auths();

        let (client, _token_addr, sac) = setup(&env, DEFAULT_SLASH_BPS);
        let depositor = Address::random(&env);
        let beneficiary = Address::random(&env);
        let juror = Address::random(&env); // no stake

        mint(&sac, &depositor, 500);
        let escrow_id = client.create_escrow(&depositor, &beneficiary, &500);
        client.accept_escrow(&escrow_id, &beneficiary);
        client.raise_dispute(&escrow_id, &depositor, &String::from_slice(&env, "test"));

        let commitment = hash_vote(&env, true, &test_salt(&env));
        let result = client.try_commit_vote(&escrow_id, &juror, &commitment);
        assert_eq!(result, Err(Ok(TrustFlowError::InsufficientStake)));
    }

    #[test]
    fn test_commit_vote_duplicate_rejected() {
        let env = Env::default();
        env.mock_all_auths();

        let (client, _token_addr, sac) = setup(&env, DEFAULT_SLASH_BPS);
        let depositor = Address::random(&env);
        let beneficiary = Address::random(&env);
        let juror = Address::random(&env);

        mint(&sac, &depositor, 500);
        mint(&sac, &juror, 200);
        client.stake(&juror, &200);

        let escrow_id = client.create_escrow(&depositor, &beneficiary, &500);
        client.accept_escrow(&escrow_id, &beneficiary);
        client.raise_dispute(&escrow_id, &depositor, &String::from_slice(&env, "test"));
        let commitment = hash_vote(&env, true, &test_salt(&env));
        client.commit_vote(&escrow_id, &juror, &commitment);

        let result = client.try_commit_vote(&escrow_id, &juror, &commitment);
        assert_eq!(result, Err(Ok(TrustFlowError::AlreadyCommitted)));
    }

    #[test]
    fn test_commit_vote_after_commit_deadline_rejected() {
        let env = Env::default();
        env.mock_all_auths();

        let (client, _token_addr, sac) = setup(&env, DEFAULT_SLASH_BPS);
        let depositor = Address::random(&env);
        let beneficiary = Address::random(&env);
        let juror = Address::random(&env);

        mint(&sac, &depositor, 500);
        mint(&sac, &juror, 200);
        client.stake(&juror, &200);

        let escrow_id = client.create_escrow(&depositor, &beneficiary, &500);
        client.accept_escrow(&escrow_id, &beneficiary);
        client.raise_dispute(&escrow_id, &depositor, &String::from_slice(&env, "test"));
        advance_ledger(&env, COMMIT_WINDOW_LEDGERS);

        let commitment = hash_vote(&env, true, &test_salt(&env));
        let result = client.try_commit_vote(&escrow_id, &juror, &commitment);
        assert_eq!(result, Err(Ok(TrustFlowError::CommitPhaseEnded)));
    }

    #[test]
    fn test_reveal_vote_before_commit_deadline_rejected() {
        let env = Env::default();
        env.mock_all_auths();

        let (client, _token_addr, sac) = setup(&env, DEFAULT_SLASH_BPS);
        let depositor = Address::random(&env);
        let beneficiary = Address::random(&env);
        let juror = Address::random(&env);

        mint(&sac, &depositor, 500);
        mint(&sac, &juror, 200);
        client.stake(&juror, &200);

        let escrow_id = client.create_escrow(&depositor, &beneficiary, &500);
        client.accept_escrow(&escrow_id, &beneficiary);
        client.raise_dispute(&escrow_id, &depositor, &String::from_slice(&env, "test"));

        let salt = test_salt(&env);
        let commitment = hash_vote(&env, true, &salt);
        client.commit_vote(&escrow_id, &juror, &commitment);

        // Reveal window hasn't opened yet — commit phase is still active.
        let result = client.try_reveal_vote(&escrow_id, &juror, &true, &salt);
        assert_eq!(result, Err(Ok(TrustFlowError::RevealPhaseNotOpen)));
    }

    #[test]
    fn test_reveal_vote_wrong_preimage_rejected() {
        let env = Env::default();
        env.mock_all_auths();

        let (client, _token_addr, sac) = setup(&env, DEFAULT_SLASH_BPS);
        let depositor = Address::random(&env);
        let beneficiary = Address::random(&env);
        let juror = Address::random(&env);

        mint(&sac, &depositor, 500);
        mint(&sac, &juror, 200);
        client.stake(&juror, &200);

        let escrow_id = client.create_escrow(&depositor, &beneficiary, &500);
        client.accept_escrow(&escrow_id, &beneficiary);
        client.raise_dispute(&escrow_id, &depositor, &String::from_slice(&env, "test"));

        let salt = test_salt(&env);
        let commitment = hash_vote(&env, true, &salt);
        client.commit_vote(&escrow_id, &juror, &commitment);
        advance_ledger(&env, COMMIT_WINDOW_LEDGERS);

        // Committed to `true`, attempts to reveal `false` — hash mismatch.
        let result = client.try_reveal_vote(&escrow_id, &juror, &false, &salt);
        assert_eq!(result, Err(Ok(TrustFlowError::InvalidReveal)));
    }

    #[test]
    fn test_reveal_vote_duplicate_rejected() {
        let env = Env::default();
        env.mock_all_auths();

        let (client, _token_addr, sac) = setup(&env, DEFAULT_SLASH_BPS);
        let depositor = Address::random(&env);
        let beneficiary = Address::random(&env);
        let juror = Address::random(&env);

        mint(&sac, &depositor, 500);
        mint(&sac, &juror, 200);
        client.stake(&juror, &200);

        let escrow_id = client.create_escrow(&depositor, &beneficiary, &500);
        client.accept_escrow(&escrow_id, &beneficiary);
        client.raise_dispute(&escrow_id, &depositor, &String::from_slice(&env, "test"));

        let salt = test_salt(&env);
        let commitment = hash_vote(&env, true, &salt);
        client.commit_vote(&escrow_id, &juror, &commitment);
        advance_ledger(&env, COMMIT_WINDOW_LEDGERS);
        client.reveal_vote(&escrow_id, &juror, &true, &salt);

        let result = client.try_reveal_vote(&escrow_id, &juror, &true, &salt);
        assert_eq!(result, Err(Ok(TrustFlowError::AlreadyVoted)));
    }

    #[test]
    fn test_reveal_vote_without_commit_rejected() {
        let env = Env::default();
        env.mock_all_auths();

        let (client, _token_addr, sac) = setup(&env, DEFAULT_SLASH_BPS);
        let depositor = Address::random(&env);
        let beneficiary = Address::random(&env);
        let juror = Address::random(&env);

        mint(&sac, &depositor, 500);
        mint(&sac, &juror, 200);
        client.stake(&juror, &200);

        let escrow_id = client.create_escrow(&depositor, &beneficiary, &500);
        client.accept_escrow(&escrow_id, &beneficiary);
        client.raise_dispute(&escrow_id, &depositor, &String::from_slice(&env, "test"));
        advance_ledger(&env, COMMIT_WINDOW_LEDGERS);

        let salt = test_salt(&env);
        let result = client.try_reveal_vote(&escrow_id, &juror, &true, &salt);
        assert_eq!(result, Err(Ok(TrustFlowError::NoCommitFound)));
    }

    #[test]
    fn test_same_salt_across_different_disputes_does_not_collide() {
        let env = Env::default();
        env.mock_all_auths();

        let (client, _token_addr, sac) = setup(&env, DEFAULT_SLASH_BPS);
        let depositor1 = Address::random(&env);
        let beneficiary1 = Address::random(&env);
        let depositor2 = Address::random(&env);
        let beneficiary2 = Address::random(&env);
        let juror = Address::random(&env);

        mint(&sac, &depositor1, 500);
        mint(&sac, &depositor2, 500);
        mint(&sac, &juror, 400);
        client.stake(&juror, &400);

        let escrow1 = client.create_escrow(&depositor1, &beneficiary1, &500);
        let escrow2 = client.create_escrow(&depositor2, &beneficiary2, &500);
        client.accept_escrow(&escrow1, &beneficiary1);
        client.accept_escrow(&escrow2, &beneficiary2);

        client.raise_dispute(&escrow1, &depositor1, &String::from_slice(&env, "d1"));
        client.raise_dispute(&escrow2, &depositor2, &String::from_slice(&env, "d2"));

        // Same salt and vote direction, but different disputes.
        let salt = test_salt(&env);
        let commitment = hash_vote(&env, true, &salt);
        client.commit_vote(&escrow1, &juror, &commitment);
        client.commit_vote(&escrow2, &juror, &commitment);

        advance_ledger(&env, COMMIT_WINDOW_LEDGERS);

        // Both reveals must succeed — commitments are keyed by
        // (escrow_id, juror), so the same salt does not collide.
        client.reveal_vote(&escrow1, &juror, &true, &salt);
        client.reveal_vote(&escrow2, &juror, &true, &salt);
    }

    #[test]
    fn test_commitment_cleared_after_reveal() {
        let env = Env::default();
        env.mock_all_auths();

        let (client, _token_addr, sac) = setup(&env, DEFAULT_SLASH_BPS);
        let depositor = Address::random(&env);
        let beneficiary = Address::random(&env);
        let juror = Address::random(&env);

        mint(&sac, &depositor, 500);
        mint(&sac, &juror, 200);
        client.stake(&juror, &200);

        let escrow_id = client.create_escrow(&depositor, &beneficiary, &500);
        client.accept_escrow(&escrow_id, &beneficiary);
        client.raise_dispute(&escrow_id, &depositor, &String::from_slice(&env, "test"));

        let salt = test_salt(&env);
        let commitment = hash_vote(&env, true, &salt);
        client.commit_vote(&escrow_id, &juror, &commitment);

        // Commitment exists before reveal.
        let commit_key = DataKey::JurorCommit(VoteKey {
            escrow_id,
            juror: juror.clone(),
        });
        assert!(env.as_contract(&client.address, || {
            env.storage().persistent().has(&commit_key)
        }));

        advance_ledger(&env, COMMIT_WINDOW_LEDGERS);
        client.reveal_vote(&escrow_id, &juror, &true, &salt);

        // Commitment must be cleared after a successful reveal.
        assert!(!env.as_contract(&client.address, || {
            env.storage().persistent().has(&commit_key)
        }));
    }

    // -----------------------------------------------------------------------
    // Single round slashing
    // -----------------------------------------------------------------------

    #[test]
    fn test_single_round_malicious_juror_slashed() {
        let env = Env::default();
        env.mock_all_auths();

        let slash_bps: u32 = 1_000; // 10%
        let (client, _token_addr, sac) = setup(&env, slash_bps);

        let honest1 = Address::random(&env);
        let honest2 = Address::random(&env);
        let malicious = Address::random(&env);

        mint(&sac, &honest1, 500);
        mint(&sac, &honest2, 500);
        mint(&sac, &malicious, 1_000);

        client.stake(&honest1, &500);
        client.stake(&honest2, &500);
        client.stake(&malicious, &1_000);

        let initial_stake = client.get_stake(&malicious);
        assert_eq!(initial_stake, 1_000);

        dispute_round(
            &env,
            &client,
            &sac,
            &_token_addr,
            &[honest1, honest2],
            &malicious,
            slash_bps,
        );

        let stake_after = client.get_stake(&malicious);
        // slashed 10% of 1_000 = 100
        assert_eq!(stake_after, 900);
        assert_eq!(client.get_slash_count(&malicious), 1);
    }

    #[test]
    fn test_honest_jurors_not_slashed() {
        let env = Env::default();
        env.mock_all_auths();

        let (client, _token_addr, sac) = setup(&env, 1_000);

        let honest1 = Address::random(&env);
        let honest2 = Address::random(&env);
        let malicious = Address::random(&env);

        mint(&sac, &honest1, 500);
        mint(&sac, &honest2, 500);
        mint(&sac, &malicious, 500);

        client.stake(&honest1, &500);
        client.stake(&honest2, &500);
        client.stake(&malicious, &500);

        dispute_round(
            &env,
            &client,
            &sac,
            &_token_addr,
            &[honest1.clone(), honest2.clone()],
            &malicious,
            1_000,
        );

        // Honest jurors should be untouched
        assert_eq!(client.get_stake(&honest1), 500);
        assert_eq!(client.get_stake(&honest2), 500);
        assert_eq!(client.get_slash_count(&honest1), 0);
        assert_eq!(client.get_slash_count(&honest2), 0);
    }

    // -----------------------------------------------------------------------
    // Multiple dispute rounds – core acceptance criterion
    // -----------------------------------------------------------------------

    #[test]
    fn test_multiple_rounds_malicious_juror_balance_decreases() {
        let env = Env::default();
        env.mock_all_auths();

        let slash_bps: u32 = 1_000; // 10% per round
        let (client, token_addr, sac) = setup(&env, slash_bps);

        let honest1 = Address::random(&env);
        let honest2 = Address::random(&env);
        let malicious = Address::random(&env);

        mint(&sac, &honest1, 10_000);
        mint(&sac, &honest2, 10_000);
        mint(&sac, &malicious, 10_000);

        client.stake(&honest1, &10_000);
        client.stake(&honest2, &10_000);
        client.stake(&malicious, &10_000);

        let initial_stake = client.get_stake(&malicious);

        // Round 1 – malicious juror votes against the majority
        dispute_round(
            &env,
            &client,
            &sac,
            &token_addr,
            &[honest1.clone(), honest2.clone()],
            &malicious,
            slash_bps,
        );
        let stake_r1 = client.get_stake(&malicious);
        assert!(
            stake_r1 < initial_stake,
            "stake must decrease after round 1"
        );
        assert_eq!(client.get_slash_count(&malicious), 1);

        // Round 2 – malicious juror repeats malicious behaviour
        dispute_round(
            &env,
            &client,
            &sac,
            &token_addr,
            &[honest1.clone(), honest2.clone()],
            &malicious,
            slash_bps,
        );
        let stake_r2 = client.get_stake(&malicious);
        assert!(
            stake_r2 < stake_r1,
            "stake must decrease further after round 2"
        );
        assert_eq!(client.get_slash_count(&malicious), 2);

        // Round 3 – a third consecutive malicious vote
        dispute_round(
            &env,
            &client,
            &sac,
            &token_addr,
            &[honest1.clone(), honest2.clone()],
            &malicious,
            slash_bps,
        );
        let stake_r3 = client.get_stake(&malicious);
        assert!(
            stake_r3 < stake_r2,
            "stake must decrease further after round 3"
        );
        assert_eq!(client.get_slash_count(&malicious), 3);

        // Verify the escalating slash rate: round 1 charges the base 10%,
        // round 2 escalates to 20% (prior_offenses=1), round 3 to 30%
        // (prior_offenses=2) — each an exact division, so the final
        // balance is deterministic, not approximate:
        //   10_000 -(10%)-> 9_000 -(20%)-> 7_200 -(30%)-> 5_040
        assert_eq!(
            stake_r3, 5_040,
            "expected 5040 after escalating 10%/20%/30% slashes, got {stake_r3}"
        );
    }

    #[test]
    fn test_four_rounds_progressive_slashing() {
        let env = Env::default();
        env.mock_all_auths();

        let slash_bps: u32 = 2_000; // 20% per round
        let (client, token_addr, sac) = setup(&env, slash_bps);

        let honest = Address::random(&env);
        let malicious = Address::random(&env);

        mint(&sac, &honest, 5_000);
        mint(&sac, &malicious, 10_000);

        // honest juror always forms the majority (needs only 1 honest > 0 malicious to win)
        // We use 2 honest voters to ensure a clear majority even with 1 malicious voter.
        let honest2 = Address::random(&env);
        mint(&sac, &honest2, 5_000);

        client.stake(&honest, &5_000);
        client.stake(&honest2, &5_000);
        client.stake(&malicious, &10_000);

        let mut prev_stake = client.get_stake(&malicious);

        for round in 1u32..=4 {
            dispute_round(
                &env,
                &client,
                &sac,
                &token_addr,
                &[honest.clone(), honest2.clone()],
                &malicious,
                slash_bps,
            );
            let current_stake = client.get_stake(&malicious);
            assert!(
                current_stake < prev_stake,
                "round {round}: stake must decrease, prev={prev_stake} current={current_stake}",
            );
            assert_eq!(client.get_slash_count(&malicious), round);
            prev_stake = current_stake;
        }
    }

    // -----------------------------------------------------------------------
    // Tie-breaking
    // -----------------------------------------------------------------------

    #[test]
    fn test_tie_favours_depositor() {
        let env = Env::default();
        env.mock_all_auths();

        let (client, token_addr, sac) = setup(&env, 1_000);

        let juror_a = Address::random(&env); // votes for depositor
        let juror_b = Address::random(&env); // votes for beneficiary

        mint(&sac, &juror_a, 500);
        mint(&sac, &juror_b, 500);

        client.stake(&juror_a, &500);
        client.stake(&juror_b, &500);

        let depositor = Address::random(&env);
        let beneficiary = Address::random(&env);
        mint(&sac, &depositor, 1_000);

        let escrow_id = client.create_escrow(&depositor, &beneficiary, &1_000);
        client.accept_escrow(&escrow_id, &beneficiary);
        client.raise_dispute(
            &escrow_id,
            &depositor,
            &String::from_slice(&env, "tie-break test"),
        );
        let salt = test_salt(&env);
        let commitment_a = hash_vote(&env, true, &salt);
        let commitment_b = hash_vote(&env, false, &salt);
        client.commit_vote(&escrow_id, &juror_a, &commitment_a); // for depositor
        client.commit_vote(&escrow_id, &juror_b, &commitment_b); // for beneficiary
        advance_ledger(&env, COMMIT_WINDOW_LEDGERS);
        client.reveal_vote(&escrow_id, &juror_a, &true, &salt);
        client.reveal_vote(&escrow_id, &juror_b, &false, &salt);
        advance_ledger(&env, REVEAL_WINDOW_LEDGERS);

        let ruling = client.resolve_dispute(&escrow_id);
        assert!(ruling, "tie should rule for depositor");

        // juror_b voted with minority and must be slashed
        assert_eq!(client.get_slash_count(&juror_b), 1);
        assert!(client.get_stake(&juror_b) < 500);

        // juror_a voted with majority and must be unaffected
        assert_eq!(client.get_slash_count(&juror_a), 0);
        assert_eq!(client.get_stake(&juror_a), 500);

        // depositor must have received the escrow funds back
        assert_eq!(balance(&env, &token_addr, &depositor), 1_000);
    }

    // -----------------------------------------------------------------------
    // Edge cases
    // -----------------------------------------------------------------------

    #[test]
    fn test_resolve_dispute_no_votes_fails() {
        let env = Env::default();
        env.mock_all_auths();

        let (client, _token_addr, sac) = setup(&env, 1_000);
        let depositor = Address::random(&env);
        let beneficiary = Address::random(&env);

        mint(&sac, &depositor, 500);
        let escrow_id = client.create_escrow(&depositor, &beneficiary, &500);
        client.accept_escrow(&escrow_id, &beneficiary);
        client.raise_dispute(&escrow_id, &depositor, &String::from_slice(&env, "test"));
        advance_ledger(&env, COMMIT_WINDOW_LEDGERS + REVEAL_WINDOW_LEDGERS);

        let result = client.try_resolve_dispute(&escrow_id);
        assert_eq!(result, Err(Ok(TrustFlowError::NoVotesCast)));
    }

    #[test]
    fn test_resolve_already_resolved_fails() {
        let env = Env::default();
        env.mock_all_auths();

        let (client, _token_addr, sac) = setup(&env, 1_000);
        let juror = Address::random(&env);
        let depositor = Address::random(&env);
        let beneficiary = Address::random(&env);

        mint(&sac, &juror, 500);
        mint(&sac, &depositor, 500);

        client.stake(&juror, &500);
        let escrow_id = client.create_escrow(&depositor, &beneficiary, &500);
        client.accept_escrow(&escrow_id, &beneficiary);
        client.raise_dispute(&escrow_id, &depositor, &String::from_slice(&env, "test"));

        let salt = test_salt(&env);
        let commitment = hash_vote(&env, true, &salt);
        client.commit_vote(&escrow_id, &juror, &commitment);
        advance_ledger(&env, COMMIT_WINDOW_LEDGERS);
        client.reveal_vote(&escrow_id, &juror, &true, &salt);
        advance_ledger(&env, REVEAL_WINDOW_LEDGERS);
        client.resolve_dispute(&escrow_id);

        let result = client.try_resolve_dispute(&escrow_id);
        assert_eq!(result, Err(Ok(TrustFlowError::DisputeAlreadyResolved)));
    }

    #[test]
    fn test_resolve_dispute_before_reveal_deadline_rejected() {
        let env = Env::default();
        env.mock_all_auths();

        let (client, _token_addr, sac) = setup(&env, DEFAULT_SLASH_BPS);
        let depositor = Address::random(&env);
        let beneficiary = Address::random(&env);
        let juror = Address::random(&env);

        mint(&sac, &depositor, 500);
        mint(&sac, &juror, 200);
        client.stake(&juror, &200);

        let escrow_id = client.create_escrow(&depositor, &beneficiary, &500);
        client.accept_escrow(&escrow_id, &beneficiary);
        client.raise_dispute(&escrow_id, &depositor, &String::from_slice(&env, "test"));

        let salt = test_salt(&env);
        let commitment = hash_vote(&env, true, &salt);
        client.commit_vote(&escrow_id, &juror, &commitment);
        advance_ledger(&env, COMMIT_WINDOW_LEDGERS);
        client.reveal_vote(&escrow_id, &juror, &true, &salt);

        // Reveal window is still open — resolve_dispute must be rejected.
        let result = client.try_resolve_dispute(&escrow_id);
        assert_eq!(result, Err(Ok(TrustFlowError::RevealPhaseNotEnded)));
    }

    #[test]
    fn test_committed_but_unrevealed_vote_not_counted() {
        let env = Env::default();
        env.mock_all_auths();

        let (client, _token_addr, sac) = setup(&env, DEFAULT_SLASH_BPS);
        let depositor = Address::random(&env);
        let beneficiary = Address::random(&env);
        let juror_a = Address::random(&env);
        let juror_b = Address::random(&env);
        let silent_juror = Address::random(&env);

        mint(&sac, &depositor, 500);
        mint(&sac, &juror_a, 200);
        mint(&sac, &juror_b, 200);
        mint(&sac, &silent_juror, 200);

        client.stake(&juror_a, &200);
        client.stake(&juror_b, &200);
        client.stake(&silent_juror, &200);

        let escrow_id = client.create_escrow(&depositor, &beneficiary, &500);
        client.accept_escrow(&escrow_id, &beneficiary);
        client.raise_dispute(&escrow_id, &depositor, &String::from_slice(&env, "test"));

        let salt = test_salt(&env);
        // All three commit, but only two reveal.
        let commitment_for = hash_vote(&env, true, &salt);
        let commitment_against = hash_vote(&env, false, &salt);
        client.commit_vote(&escrow_id, &juror_a, &commitment_for);
        client.commit_vote(&escrow_id, &juror_b, &commitment_against);
        client.commit_vote(&escrow_id, &silent_juror, &commitment_for);

        advance_ledger(&env, COMMIT_WINDOW_LEDGERS);

        client.reveal_vote(&escrow_id, &juror_a, &true, &salt);
        client.reveal_vote(&escrow_id, &juror_b, &false, &salt);
        // silent_juror does NOT reveal

        advance_ledger(&env, REVEAL_WINDOW_LEDGERS);
        let ruling = client.resolve_dispute(&escrow_id);

        // Depositor wins (1 for, 1 against, tie favours depositor)
        assert!(ruling, "tie should rule for depositor");

        // juror_b voted against and must be slashed
        assert_eq!(client.get_slash_count(&juror_b), 1);
        assert!(client.get_stake(&juror_b) < 200);

        // silent_juror committed but never revealed — no slash, no vote counted
        assert_eq!(client.get_slash_count(&silent_juror), 0);
        assert_eq!(client.get_stake(&silent_juror), 200);

        // juror_a voted with majority — no slash
        assert_eq!(client.get_slash_count(&juror_a), 0);
        assert_eq!(client.get_stake(&juror_a), 200);
    }

    #[test]
    fn test_slash_cannot_exceed_stake() {
        let env = Env::default();
        env.mock_all_auths();

        // Use 100% slash rate – stake should floor to 0, not go negative
        let (client, token_addr, sac) = setup(&env, 10_000);

        let honest = Address::random(&env);
        let honest2 = Address::random(&env);
        let malicious = Address::random(&env);

        mint(&sac, &honest, 500);
        mint(&sac, &honest2, 500);
        mint(&sac, &malicious, 300);

        client.stake(&honest, &500);
        client.stake(&honest2, &500);
        client.stake(&malicious, &300);

        dispute_round(
            &env,
            &client,
            &sac,
            &token_addr,
            &[honest, honest2],
            &malicious,
            10_000,
        );

        // 100% slash: stake should be zero, not negative
        assert_eq!(client.get_stake(&malicious), 0);
    }

    #[test]
    fn test_init_escrow_with_milestones() {
        let env = Env::default();
        env.mock_all_auths();

        let (client, token_addr, sac) = setup(&env, DEFAULT_SLASH_BPS);
        let depositor = Address::random(&env);
        let beneficiary = Address::random(&env);

        mint(&sac, &depositor, 1_000);

        let milestones = Vec::from_array(
            &env,
            [
                Milestone {
                    label: String::from_slice(&env, "Design"),
                    amount: 400,
                    approved: false,
                    release_time: 0,
                },
                Milestone {
                    label: String::from_slice(&env, "Development"),
                    amount: 600,
                    approved: false,
                    release_time: 0,
                },
            ],
        );

        let escrow_id = client.init_escrow(&depositor, &beneficiary, &milestones);

        // Verify balance transfer
        assert_eq!(balance(&env, &token_addr, &depositor), 0);
        assert_eq!(balance(&env, &token_addr, &client.address), 1_000);

        // Verify escrow ID increment
        assert_eq!(escrow_id, 1);
    }

    // -----------------------------------------------------------------------
    // State archival / TTL bump strategy
    // -----------------------------------------------------------------------

    /// Advance the ledger sequence number, simulating the passage of time.
    fn advance_ledger(env: &Env, ledgers: u32) {
        env.ledger().with_mut(|li| {
            li.sequence_number = li.sequence_number.saturating_add(ledgers);
        });
    }

    #[test]
    fn test_create_escrow_survives_default_ttl_window() {
        let env = Env::default();
        env.mock_all_auths();

        let (client, _token_addr, sac) = setup(&env, DEFAULT_SLASH_BPS);
        let depositor = Address::random(&env);
        let beneficiary = Address::random(&env);
        mint(&sac, &depositor, 500);

        let escrow_id = client.create_escrow(&depositor, &beneficiary, &500);
        client.accept_escrow(&escrow_id, &beneficiary);

        // The SDK's default persistent entry TTL is only 4096 ledgers
        // (~a few hours). Advance well beyond that but still comfortably
        // inside our 90-day bump window, and confirm the escrow is still
        // reachable — proving `create_escrow`'s immediate TTL bump is what
        // keeps it alive rather than the host's default.
        advance_ledger(&env, 20_000);

        client.raise_dispute(
            &escrow_id,
            &depositor,
            &String::from_slice(&env, "still here"),
        );
    }

    #[test]
    fn test_bump_escrow_ttl_keeps_dormant_escrow_alive() {
        let env = Env::default();
        env.mock_all_auths();

        let (client, _token_addr, sac) = setup(&env, DEFAULT_SLASH_BPS);
        let depositor = Address::random(&env);
        let beneficiary = Address::random(&env);
        mint(&sac, &depositor, 500);

        let escrow_id = client.create_escrow(&depositor, &beneficiary, &500);
        client.accept_escrow(&escrow_id, &beneficiary);

        // Escrow sits untouched for a long time (e.g. a long milestone
        // deadline). Advance to just inside the bump threshold window so a
        // keeper's call to the permissionless maintenance entrypoint
        // actually rewrites the TTL (the host no-ops bumps requested too
        // early), then advance further.
        advance_ledger(
            &env,
            PERSISTENT_BUMP_AMOUNT - PERSISTENT_LIFETIME_THRESHOLD + 1,
        );
        client.bump_escrow_ttl(&escrow_id);

        // Advance past what the escrow's *original* un-bumped TTL (granted
        // at creation) would have allowed — it only survives this because
        // of the keeper's bump above.
        advance_ledger(&env, PERSISTENT_LIFETIME_THRESHOLD);

        client.raise_dispute(
            &escrow_id,
            &depositor,
            &String::from_slice(&env, "kept alive by keeper"),
        );
    }

    #[test]
    fn test_bump_escrow_ttl_also_refreshes_dispute_storage() {
        let env = Env::default();
        env.mock_all_auths();

        let (client, _token_addr, sac) = setup(&env, DEFAULT_SLASH_BPS);
        let juror = Address::random(&env);
        let depositor = Address::random(&env);
        let beneficiary = Address::random(&env);
        mint(&sac, &juror, 500);
        mint(&sac, &depositor, 500);
        client.stake(&juror, &500);

        let escrow_id = client.create_escrow(&depositor, &beneficiary, &500);
        client.accept_escrow(&escrow_id, &beneficiary);
        client.raise_dispute(
            &escrow_id,
            &depositor,
            &String::from_slice(&env, "slow juror"),
        );

        // Commit before the large ledger advance (which would blow past the
        // commit deadline).
        let commitment = hash_vote(&env, true, &test_salt(&env));
        client.commit_vote(&escrow_id, &juror, &commitment);

        // A keeper sweep well before anything would lapse: bumps the escrow
        // (and its dispute) as well as the juror's still-idle stake, since
        // they haven't voted on anything yet either.
        advance_ledger(
            &env,
            PERSISTENT_BUMP_AMOUNT - PERSISTENT_LIFETIME_THRESHOLD + 1,
        );
        client.bump_escrow_ttl(&escrow_id);
        client.bump_juror_stake_ttl(&juror);
        advance_ledger(&env, PERSISTENT_LIFETIME_THRESHOLD);

        // The dispute record and the juror's stake must all still be
        // reachable well past the escrow's original TTL. (A read through
        // any entrypoint that touches archived storage would trap, so a
        // successful read here proves the bump kept them alive; the
        // commit/reveal windows themselves are far too short-lived to
        // still be open after this much simulated time, so we read
        // storage directly rather than going through `commit_vote`.)
        let dispute = read_dispute(&env, &client.address, escrow_id);
        assert!(!dispute.resolved);
        assert_eq!(client.get_stake(&juror), 500);
    }

    #[test]
    fn test_bump_escrow_ttl_nonexistent_escrow_fails() {
        let env = Env::default();
        env.mock_all_auths();

        let (client, _token_addr, _sac) = setup(&env, DEFAULT_SLASH_BPS);

        let result = client.try_bump_escrow_ttl(&999);
        assert_eq!(result, Err(Ok(TrustFlowError::EscrowNotFound)));
    }

    #[test]
    fn test_bump_escrow_ttl_emits_event() {
        let env = Env::default();
        env.mock_all_auths();

        let (client, _token_addr, sac) = setup(&env, DEFAULT_SLASH_BPS);
        let depositor = Address::random(&env);
        let beneficiary = Address::random(&env);
        mint(&sac, &depositor, 500);

        let escrow_id = client.create_escrow(&depositor, &beneficiary, &500);
        // Push the entry to the edge of its bump window so the follow-up
        // call is guaranteed to perform (not skip) the TTL rewrite.
        advance_ledger(
            &env,
            PERSISTENT_BUMP_AMOUNT - PERSISTENT_LIFETIME_THRESHOLD + 1,
        );

        let live_until = client.bump_escrow_ttl(&escrow_id);

        let expected_live_until = env
            .ledger()
            .sequence()
            .saturating_add(PERSISTENT_BUMP_AMOUNT);
        assert_eq!(live_until, expected_live_until);

        let (event_contract, event_topics, event_data) = env.events().all().last().unwrap();
        assert_eq!(event_contract, client.address);

        let expected_topics: soroban_sdk::Vec<soroban_sdk::Val> =
            (symbol_short!("escrow"), symbol_short!("ttlbump")).into_val(&env);
        assert_eq!(event_topics, expected_topics);

        let decoded = EscrowTtlBumped::try_from_val(&env, &event_data).unwrap();
        assert_eq!(decoded.escrow_id, escrow_id);
        assert_eq!(decoded.live_until_ledger, expected_live_until);
    }

    #[test]
    fn test_bump_escrow_ttl_triggers_exactly_at_threshold_boundary() {
        let env = Env::default();
        env.mock_all_auths();

        let (client, _token_addr, sac) = setup(&env, DEFAULT_SLASH_BPS);
        let depositor = Address::random(&env);
        let beneficiary = Address::random(&env);
        mint(&sac, &depositor, 500);

        let escrow_id = client.create_escrow(&depositor, &beneficiary, &500);
        client.accept_escrow(&escrow_id, &beneficiary);

        // Advance so the escrow has *exactly* PERSISTENT_LIFETIME_THRESHOLD
        // ledgers of TTL remaining (created at seq 0 with an expiration of
        // PERSISTENT_BUMP_AMOUNT, so this advance leaves precisely that much
        // remaining) — the boundary the host's `remaining <= threshold`
        // check is defined on.
        advance_ledger(&env, PERSISTENT_BUMP_AMOUNT - PERSISTENT_LIFETIME_THRESHOLD);
        client.bump_escrow_ttl(&escrow_id);

        // Advance one ledger past what the *original* un-bumped expiration
        // would have been. If the threshold check were exclusive (`<`
        // instead of `<=`) the bump above would have been skipped as "not
        // yet due" and this read would hit a truly expired entry; since it
        // succeeds, the refresh fired at exactly the documented boundary,
        // not one ledger late.
        advance_ledger(&env, PERSISTENT_LIFETIME_THRESHOLD + 1);

        client.raise_dispute(
            &escrow_id,
            &depositor,
            &String::from_slice(&env, "right at the boundary"),
        );
    }

    #[test]
    fn test_bump_juror_stake_ttl_nonexistent_juror_fails() {
        let env = Env::default();
        env.mock_all_auths();

        let (client, _token_addr, _sac) = setup(&env, DEFAULT_SLASH_BPS);
        let juror = Address::random(&env);

        let result = client.try_bump_juror_stake_ttl(&juror);
        assert_eq!(result, Err(Ok(TrustFlowError::JurorStakeNotFound)));
    }

    #[test]
    fn test_bump_juror_stake_ttl_emits_event() {
        let env = Env::default();
        env.mock_all_auths();

        let (client, _token_addr, sac) = setup(&env, DEFAULT_SLASH_BPS);
        let juror = Address::random(&env);
        mint(&sac, &juror, 500);
        client.stake(&juror, &500);

        advance_ledger(
            &env,
            PERSISTENT_BUMP_AMOUNT - PERSISTENT_LIFETIME_THRESHOLD + 1,
        );

        let live_until = client.bump_juror_stake_ttl(&juror);

        let expected_live_until = env
            .ledger()
            .sequence()
            .saturating_add(PERSISTENT_BUMP_AMOUNT);
        assert_eq!(live_until, expected_live_until);

        let (event_contract, event_topics, event_data) = env.events().all().last().unwrap();
        assert_eq!(event_contract, client.address);

        let expected_topics: soroban_sdk::Vec<soroban_sdk::Val> =
            (symbol_short!("juror"), symbol_short!("ttlbump")).into_val(&env);
        assert_eq!(event_topics, expected_topics);

        let decoded = JurorStakeTtlBumped::try_from_val(&env, &event_data).unwrap();
        assert_eq!(decoded.juror, juror);
        assert_eq!(decoded.live_until_ledger, expected_live_until);
    }

    #[test]
    fn test_instance_ttl_survives_long_dormancy_between_calls() {
        let env = Env::default();
        env.mock_all_auths();

        let (client, _token_addr, sac) = setup(&env, DEFAULT_SLASH_BPS);

        // `initialize` already bumped instance TTL; simulate the contract
        // going untouched for a long stretch and confirm it is still usable
        // (the instance, holding Admin/Token/SlashBps/EscrowCounter, was not
        // archived in the meantime).
        advance_ledger(&env, 20_000);

        let juror = Address::random(&env);
        mint(&sac, &juror, 100);
        client.stake(&juror, &100);
        assert_eq!(client.get_stake(&juror), 100);
    }

    // -----------------------------------------------------------------------
    // Atomic partial-milestone release with fee split to treasury
    // -----------------------------------------------------------------------

    /// Creates a single-milestone escrow of `milestone_amount` and returns
    /// `(depositor, beneficiary, escrow_id)`.
    fn setup_milestone_escrow(
        env: &Env,
        client: &TrustFlowClient,
        sac: &token::StellarAssetClient,
        milestone_amount: i128,
    ) -> (Address, Address, u64) {
        let depositor = Address::random(env);
        let beneficiary = Address::random(env);
        mint(sac, &depositor, milestone_amount);

        let milestones = Vec::from_array(
            env,
            [Milestone {
                label: String::from_slice(env, "Milestone 1"),
                amount: milestone_amount,
                approved: false,
                release_time: 0, // No time-lock for backward compatibility
            }],
        );
        let escrow_id = client.init_escrow(&depositor, &beneficiary, &milestones);
        client.accept_escrow(&escrow_id, &beneficiary);
        (depositor, beneficiary, escrow_id)
    }

    #[test]
    fn test_release_milestone_exact_fee_split() {
        let env = Env::default();
        env.mock_all_auths();

        let (client, token_addr, sac) = setup(&env, DEFAULT_SLASH_BPS);
        let (depositor, beneficiary, escrow_id) =
            setup_milestone_escrow(&env, &client, &sac, 10_000);
        let treasury = client.get_treasury();

        client.release_milestone_tranche(&escrow_id, &0u32, &10_000, &depositor);

        // Default fee is 50 bps (0.50%): floor(10_000 * 50 / 10_000) = 50.
        assert_eq!(balance(&env, &token_addr, &beneficiary), 9_950);
        assert_eq!(balance(&env, &token_addr, &treasury), 50);
        assert_eq!(balance(&env, &token_addr, &client.address), 0);

        let escrow = read_escrow(&env, &client.address, escrow_id);
        assert_eq!(escrow.status, EscrowStatus::Settled);
        assert!(escrow.milestones.get(0).unwrap().approved);
    }

    #[test]
    fn test_release_milestone_rounding_zero_fee_tranche() {
        let env = Env::default();
        env.mock_all_auths();

        let (client, token_addr, sac) = setup(&env, DEFAULT_SLASH_BPS);
        let (depositor, beneficiary, escrow_id) =
            setup_milestone_escrow(&env, &client, &sac, 1_000);
        let treasury = client.get_treasury();

        // floor(100 * 50 / 10_000) = floor(0.5) = 0: the tranche fee rounds
        // down to zero and the full tranche goes to the beneficiary.
        client.release_milestone_tranche(&escrow_id, &0u32, &100, &depositor);

        assert_eq!(balance(&env, &token_addr, &beneficiary), 100);
        assert_eq!(balance(&env, &token_addr, &treasury), 0);
        assert_eq!(
            read_milestone_released(&env, &client.address, escrow_id, 0u32),
            100
        );
    }

    #[test]
    fn test_fragmented_releases_charge_same_total_fee_as_single_release() {
        let total_gross: i128 = 333;
        let expected_total_fee = (total_gross * DEFAULT_FEE_BPS as i128) / BPS_DENOMINATOR;

        // Fragmented scenario: the same total gross amount released across
        // three tranches, in its own Env so nothing else can contaminate the
        // treasury balance being measured.
        let env_fragmented = Env::default();
        env_fragmented.mock_all_auths();
        let (client_f, token_addr_f, sac_f) = setup(&env_fragmented, DEFAULT_SLASH_BPS);
        let treasury_f = client_f.get_treasury();
        let (depositor_f, beneficiary_f, escrow_f) =
            setup_milestone_escrow(&env_fragmented, &client_f, &sac_f, total_gross);

        let treasury_before_fragmented = balance(&env_fragmented, &token_addr_f, &treasury_f);
        let beneficiary_before_fragmented = balance(&env_fragmented, &token_addr_f, &beneficiary_f);
        client_f.release_milestone_tranche(&escrow_f, &0u32, &111, &depositor_f);
        client_f.release_milestone_tranche(&escrow_f, &0u32, &111, &depositor_f);
        client_f.release_milestone_tranche(&escrow_f, &0u32, &111, &depositor_f);
        let fragmented_total_fee =
            balance(&env_fragmented, &token_addr_f, &treasury_f) - treasury_before_fragmented;
        let fragmented_total_payout =
            balance(&env_fragmented, &token_addr_f, &beneficiary_f) - beneficiary_before_fragmented;

        // One-shot scenario: same total gross amount released in a single
        // call, in a fully independent Env so balances, escrow IDs, events,
        // and treasury state cannot contaminate the fragmented scenario
        // above.
        let env_one_shot = Env::default();
        env_one_shot.mock_all_auths();
        let (client_o, token_addr_o, sac_o) = setup(&env_one_shot, DEFAULT_SLASH_BPS);
        let treasury_o = client_o.get_treasury();
        let (depositor_o, _beneficiary_o, escrow_o) =
            setup_milestone_escrow(&env_one_shot, &client_o, &sac_o, total_gross);

        let treasury_before_one_shot = balance(&env_one_shot, &token_addr_o, &treasury_o);
        client_o.release_milestone_tranche(&escrow_o, &0u32, &total_gross, &depositor_o);
        let one_shot_total_fee =
            balance(&env_one_shot, &token_addr_o, &treasury_o) - treasury_before_one_shot;

        assert_eq!(fragmented_total_fee, one_shot_total_fee);
        assert_eq!(fragmented_total_fee, expected_total_fee);
        assert_eq!(one_shot_total_fee, expected_total_fee);
        assert_eq!(fragmented_total_payout + fragmented_total_fee, total_gross);
    }

    #[test]
    fn test_multiple_partial_releases_accumulate() {
        let env = Env::default();
        env.mock_all_auths();

        let (client, _token_addr, sac) = setup(&env, DEFAULT_SLASH_BPS);
        let (depositor, _beneficiary, escrow_id) =
            setup_milestone_escrow(&env, &client, &sac, 1_000);

        client.release_milestone_tranche(&escrow_id, &0u32, &400, &depositor);
        assert_eq!(
            read_milestone_released(&env, &client.address, escrow_id, 0u32),
            400
        );
        assert_eq!(read_escrow_released(&env, &client.address, escrow_id), 400);
        assert_eq!(
            read_escrow(&env, &client.address, escrow_id).status,
            EscrowStatus::Active
        );

        client.release_milestone_tranche(&escrow_id, &0u32, &300, &depositor);
        assert_eq!(
            read_milestone_released(&env, &client.address, escrow_id, 0u32),
            700
        );
        assert_eq!(read_escrow_released(&env, &client.address, escrow_id), 700);
        assert_eq!(
            read_escrow(&env, &client.address, escrow_id).status,
            EscrowStatus::Active
        );
    }

    #[test]
    fn test_final_release_settles_escrow() {
        let env = Env::default();
        env.mock_all_auths();

        let (client, _token_addr, sac) = setup(&env, DEFAULT_SLASH_BPS);
        let depositor = Address::random(&env);
        let beneficiary = Address::random(&env);
        mint(&sac, &depositor, 1_000);

        let milestones = Vec::from_array(
            &env,
            [
                Milestone {
                    label: String::from_slice(&env, "M1"),
                    amount: 400,
                    approved: false,
                    release_time: 0,
                },
                Milestone {
                    label: String::from_slice(&env, "M2"),
                    amount: 600,
                    approved: false,
                    release_time: 0,
                },
            ],
        );
        let escrow_id = client.init_escrow(&depositor, &beneficiary, &milestones);
        client.accept_escrow(&escrow_id, &beneficiary);

        client.release_milestone_tranche(&escrow_id, &0u32, &400, &depositor);
        assert_eq!(
            read_escrow(&env, &client.address, escrow_id).status,
            EscrowStatus::Active
        );

        client.release_milestone_tranche(&escrow_id, &1u32, &600, &depositor);
        let escrow = read_escrow(&env, &client.address, escrow_id);
        assert_eq!(escrow.status, EscrowStatus::Settled);
        assert!(escrow.milestones.get(0).unwrap().approved);
        assert!(escrow.milestones.get(1).unwrap().approved);
    }

    #[test]
    fn test_release_zero_amount_rejected() {
        let env = Env::default();
        env.mock_all_auths();

        let (client, _token_addr, sac) = setup(&env, DEFAULT_SLASH_BPS);
        let (depositor, _beneficiary, escrow_id) =
            setup_milestone_escrow(&env, &client, &sac, 1_000);

        let result = client.try_release_milestone_tranche(&escrow_id, &0u32, &0, &depositor);
        assert_eq!(result, Err(Ok(TrustFlowError::InvalidAmount)));
    }

    #[test]
    fn test_release_excessive_amount_rejected() {
        let env = Env::default();
        env.mock_all_auths();

        let (client, _token_addr, sac) = setup(&env, DEFAULT_SLASH_BPS);
        let (depositor, _beneficiary, escrow_id) =
            setup_milestone_escrow(&env, &client, &sac, 1_000);

        let result = client.try_release_milestone_tranche(&escrow_id, &0u32, &1_001, &depositor);
        assert_eq!(result, Err(Ok(TrustFlowError::MilestoneAmountMismatch)));

        // A valid partial release followed by an over-release of the
        // remainder must also fail, and must not mutate any state.
        client.release_milestone_tranche(&escrow_id, &0u32, &600, &depositor);
        let result = client.try_release_milestone_tranche(&escrow_id, &0u32, &500, &depositor);
        assert_eq!(result, Err(Ok(TrustFlowError::MilestoneAmountMismatch)));
        assert_eq!(
            read_milestone_released(&env, &client.address, escrow_id, 0u32),
            600
        );
    }

    #[test]
    fn test_release_nonexistent_milestone_rejected() {
        let env = Env::default();
        env.mock_all_auths();

        let (client, _token_addr, sac) = setup(&env, DEFAULT_SLASH_BPS);
        let (depositor, _beneficiary, escrow_id) =
            setup_milestone_escrow(&env, &client, &sac, 1_000);

        let result = client.try_release_milestone_tranche(&escrow_id, &5u32, &100, &depositor);
        assert_eq!(result, Err(Ok(TrustFlowError::MilestoneNotFound)));
    }

    #[test]
    fn test_release_unauthorized_caller_rejected() {
        let env = Env::default();
        env.mock_all_auths();

        let (client, _token_addr, sac) = setup(&env, DEFAULT_SLASH_BPS);
        let (_depositor, beneficiary, escrow_id) =
            setup_milestone_escrow(&env, &client, &sac, 1_000);

        // The beneficiary is not the depositor and must not be able to
        // authorize a release.
        let result = client.try_release_milestone_tranche(&escrow_id, &0u32, &500, &beneficiary);
        assert_eq!(result, Err(Ok(TrustFlowError::Unauthorized)));
    }

    #[test]
    fn test_release_on_disputed_escrow_rejected() {
        let env = Env::default();
        env.mock_all_auths();

        let (client, _token_addr, sac) = setup(&env, DEFAULT_SLASH_BPS);
        let (depositor, _beneficiary, escrow_id) =
            setup_milestone_escrow(&env, &client, &sac, 1_000);

        client.raise_dispute(&escrow_id, &depositor, &String::from_slice(&env, "test"));

        let result = client.try_release_milestone_tranche(&escrow_id, &0u32, &500, &depositor);
        assert_eq!(result, Err(Ok(TrustFlowError::InvalidState)));
    }

    #[test]
    fn test_release_on_settled_escrow_rejected() {
        let env = Env::default();
        env.mock_all_auths();

        let (client, _token_addr, sac) = setup(&env, DEFAULT_SLASH_BPS);
        let (depositor, _beneficiary, escrow_id) =
            setup_milestone_escrow(&env, &client, &sac, 1_000);

        client.release_milestone_tranche(&escrow_id, &0u32, &1_000, &depositor);
        assert_eq!(
            read_escrow(&env, &client.address, escrow_id).status,
            EscrowStatus::Settled
        );

        let result = client.try_release_milestone_tranche(&escrow_id, &0u32, &1, &depositor);
        assert_eq!(result, Err(Ok(TrustFlowError::InvalidState)));
    }

    #[test]
    fn test_milestone_time_locked_rejects_early_release() {
        let env = Env::default();
        env.mock_all_auths();

        let (client, _token_addr, sac) = setup(&env, DEFAULT_SLASH_BPS);
        let depositor = Address::random(&env);
        let beneficiary = Address::random(&env);
        mint(&sac, &depositor, 1_000);

        // Set release_time to future ledger (current + 100)
        let current_ledger = env.ledger().sequence();
        let future_ledger = current_ledger + 100;

        let milestones = Vec::from_array(
            &env,
            [Milestone {
                label: String::from_slice(&env, "Milestone 1"),
                amount: 1_000,
                approved: false,
                release_time: future_ledger,
            }],
        );
        let escrow_id = client.init_escrow(&depositor, &beneficiary, &milestones);
        client.accept_escrow(&escrow_id, &beneficiary);

        // Attempt to release before time-lock expires should fail
        let result = client.try_release_milestone_tranche(&escrow_id, &0u32, &1_000, &depositor);
        assert_eq!(result, Err(Ok(TrustFlowError::MilestoneTimeLocked)));
    }

    #[test]
    fn test_milestone_time_locked_allows_release_after_deadline() {
        let env = Env::default();
        env.mock_all_auths();

        let (client, token_addr, sac) = setup(&env, DEFAULT_SLASH_BPS);
        let depositor = Address::random(&env);
        let beneficiary = Address::random(&env);
        mint(&sac, &depositor, 1_000);

        // Set release_time to future ledger (current + 10)
        let current_ledger = env.ledger().sequence();
        let release_ledger = current_ledger + 10;

        let milestones = Vec::from_array(
            &env,
            [Milestone {
                label: String::from_slice(&env, "Milestone 1"),
                amount: 1_000,
                approved: false,
                release_time: release_ledger,
            }],
        );
        let escrow_id = client.init_escrow(&depositor, &beneficiary, &milestones);
        client.accept_escrow(&escrow_id, &beneficiary);

        // Attempt to release before time-lock expires should fail
        let result = client.try_release_milestone_tranche(&escrow_id, &0u32, &1_000, &depositor);
        assert_eq!(result, Err(Ok(TrustFlowError::MilestoneTimeLocked)));

        // Advance ledger past release_time
        advance_ledger(&env, 10);

        // Release should now succeed
        client.release_milestone_tranche(&escrow_id, &0u32, &1_000, &depositor);

        // Verify funds were transferred
        assert_eq!(balance(&env, &token_addr, &beneficiary), 995); // 1000 - 5 (50bps fee)
    }

    #[test]
    fn test_milestone_time_locked_partial_release() {
        let env = Env::default();
        env.mock_all_auths();

        let (client, token_addr, sac) = setup(&env, DEFAULT_SLASH_BPS);
        let depositor = Address::random(&env);
        let beneficiary = Address::random(&env);
        mint(&sac, &depositor, 1_000);

        // Set release_time to future ledger (current + 10)
        let current_ledger = env.ledger().sequence();
        let release_ledger = current_ledger + 10;

        let milestones = Vec::from_array(
            &env,
            [Milestone {
                label: String::from_slice(&env, "Milestone 1"),
                amount: 1_000,
                approved: false,
                release_time: release_ledger,
            }],
        );
        let escrow_id = client.init_escrow(&depositor, &beneficiary, &milestones);
        client.accept_escrow(&escrow_id, &beneficiary);

        // Partial release before time-lock should fail
        let result = client.try_release_milestone_tranche(&escrow_id, &0u32, &500, &depositor);
        assert_eq!(result, Err(Ok(TrustFlowError::MilestoneTimeLocked)));

        // Advance ledger past release_time
        advance_ledger(&env, 10);

        // Partial release should now succeed
        client.release_milestone_tranche(&escrow_id, &0u32, &500, &depositor);
        assert_eq!(balance(&env, &token_addr, &beneficiary), 498); // 500 - 2 (50bps fee rounded)

        // Second partial release should also succeed
        client.release_milestone_tranche(&escrow_id, &0u32, &500, &depositor);
        assert_eq!(balance(&env, &token_addr, &beneficiary), 995); // 1000 - 5 total
    }

    #[test]
    fn test_multiple_milestones_different_time_locks() {
        let env = Env::default();
        env.mock_all_auths();

        let (client, token_addr, sac) = setup(&env, DEFAULT_SLASH_BPS);
        let depositor = Address::random(&env);
        let beneficiary = Address::random(&env);
        mint(&sac, &depositor, 1_000);

        let current_ledger = env.ledger().sequence();

        let milestones = Vec::from_array(
            &env,
            [
                Milestone {
                    label: String::from_slice(&env, "M1"),
                    amount: 400,
                    approved: false,
                    release_time: current_ledger, // Immediately available
                },
                Milestone {
                    label: String::from_slice(&env, "M2"),
                    amount: 600,
                    approved: false,
                    release_time: current_ledger + 20, // Locked for 20 ledgers
                },
            ],
        );
        let escrow_id = client.init_escrow(&depositor, &beneficiary, &milestones);
        client.accept_escrow(&escrow_id, &beneficiary);

        // M1 should be immediately releasable
        client.release_milestone_tranche(&escrow_id, &0u32, &400, &depositor);
        assert_eq!(balance(&env, &token_addr, &beneficiary), 398); // 400 - 2 (50bps fee rounded)

        // M2 should be time-locked
        let result = client.try_release_milestone_tranche(&escrow_id, &1u32, &600, &depositor);
        assert_eq!(result, Err(Ok(TrustFlowError::MilestoneTimeLocked)));

        // Advance ledger past M2's release_time
        advance_ledger(&env, 20);

        // M2 should now be releasable
        client.release_milestone_tranche(&escrow_id, &1u32, &600, &depositor);
        assert_eq!(balance(&env, &token_addr, &beneficiary), 995); // 1000 - 5 total
    }

    #[test]
    fn test_milestone_no_time_lock_immediate_release() {
        let env = Env::default();
        env.mock_all_auths();

        let (client, token_addr, sac) = setup(&env, DEFAULT_SLASH_BPS);
        let depositor = Address::random(&env);
        let beneficiary = Address::random(&env);
        mint(&sac, &depositor, 1_000);

        // Set release_time to 0 (no time-lock)
        let milestones = Vec::from_array(
            &env,
            [Milestone {
                label: String::from_slice(&env, "Milestone 1"),
                amount: 1_000,
                approved: false,
                release_time: 0,
            }],
        );
        let escrow_id = client.init_escrow(&depositor, &beneficiary, &milestones);
        client.accept_escrow(&escrow_id, &beneficiary);

        // Should be immediately releasable
        client.release_milestone_tranche(&escrow_id, &0u32, &1_000, &depositor);
        assert_eq!(balance(&env, &token_addr, &beneficiary), 995); // 1000 - 5 (50bps fee)
    }

    #[test]
    fn test_set_fee_bps_authorization_and_limits() {
        let env = Env::default();
        env.mock_all_auths();

        let (client, _token_addr, _sac) = setup(&env, DEFAULT_SLASH_BPS);
        // Default treasury is the admin, so this is the real stored admin.
        let admin = client.get_treasury();

        assert_eq!(client.get_fee_bps(), DEFAULT_FEE_BPS);

        client.set_fee_bps(&admin, &200);
        assert_eq!(client.get_fee_bps(), 200);

        // Exceeds the 1_000 bps cap.
        let result = client.try_set_fee_bps(&admin, &1_001);
        assert_eq!(result, Err(Ok(TrustFlowError::InvalidFeeBps)));
        assert_eq!(client.get_fee_bps(), 200);

        // A non-admin caller must be rejected even though `mock_all_auths`
        // makes every `require_auth()` call succeed.
        let stranger = Address::random(&env);
        let result = client.try_set_fee_bps(&stranger, &100);
        assert_eq!(result, Err(Ok(TrustFlowError::Unauthorized)));
        assert_eq!(client.get_fee_bps(), 200);
    }

    #[test]
    fn test_set_treasury_authorization() {
        let env = Env::default();
        env.mock_all_auths();

        let (client, _token_addr, _sac) = setup(&env, DEFAULT_SLASH_BPS);
        let admin = client.get_treasury();
        let new_treasury = Address::random(&env);

        // A non-admin caller must be rejected even though `mock_all_auths`
        // makes every `require_auth()` call succeed.
        let stranger = Address::random(&env);
        let result = client.try_set_treasury(&stranger, &new_treasury);
        assert_eq!(result, Err(Ok(TrustFlowError::Unauthorized)));
        assert_eq!(client.get_treasury(), admin);

        client.set_treasury(&admin, &new_treasury);
        assert_eq!(client.get_treasury(), new_treasury);
    }

    #[test]
    fn test_escrow_fee_snapshot_immutable_after_fee_change() {
        let env = Env::default();
        env.mock_all_auths();

        let (client, _token_addr, sac) = setup(&env, DEFAULT_SLASH_BPS);
        let admin = client.get_treasury();

        let (_depositor, _beneficiary, escrow_id) =
            setup_milestone_escrow(&env, &client, &sac, 1_000);
        let snapshot_before = read_escrow_fee_config(&env, &client.address, escrow_id);
        assert_eq!(snapshot_before.fee_bps, DEFAULT_FEE_BPS);

        client.set_fee_bps(&admin, &500);

        let snapshot_after = read_escrow_fee_config(&env, &client.address, escrow_id);
        assert_eq!(snapshot_after, snapshot_before);
        assert_eq!(snapshot_after.fee_bps, DEFAULT_FEE_BPS);

        // A new escrow created after the change picks up the new default.
        let depositor2 = Address::random(&env);
        let beneficiary2 = Address::random(&env);
        mint(&sac, &depositor2, 1_000);
        let escrow_id_2 = client.create_escrow(&depositor2, &beneficiary2, &1_000);
        let snapshot_2 = read_escrow_fee_config(&env, &client.address, escrow_id_2);
        assert_eq!(snapshot_2.fee_bps, 500);
    }

    #[test]
    fn test_escrow_treasury_snapshot_immutable_after_treasury_change() {
        let env = Env::default();
        env.mock_all_auths();

        let (client, _token_addr, sac) = setup(&env, DEFAULT_SLASH_BPS);
        let admin = client.get_treasury();

        let (_depositor, _beneficiary, escrow_id) =
            setup_milestone_escrow(&env, &client, &sac, 1_000);
        let snapshot_before = read_escrow_fee_config(&env, &client.address, escrow_id);
        assert_eq!(snapshot_before.treasury, admin);

        let new_treasury = Address::random(&env);
        client.set_treasury(&admin, &new_treasury);

        let snapshot_after = read_escrow_fee_config(&env, &client.address, escrow_id);
        assert_eq!(snapshot_after, snapshot_before);
        assert_eq!(snapshot_after.treasury, admin);

        // A new escrow created after the change picks up the new treasury.
        let depositor2 = Address::random(&env);
        let beneficiary2 = Address::random(&env);
        mint(&sac, &depositor2, 1_000);
        let escrow_id_2 = client.create_escrow(&depositor2, &beneficiary2, &1_000);
        let snapshot_2 = read_escrow_fee_config(&env, &client.address, escrow_id_2);
        assert_eq!(snapshot_2.treasury, new_treasury);
    }

    #[test]
    fn test_release_milestone_tranche_emits_event() {
        let env = Env::default();
        env.mock_all_auths();

        let (client, _token_addr, sac) = setup(&env, DEFAULT_SLASH_BPS);
        let (depositor, beneficiary, escrow_id) =
            setup_milestone_escrow(&env, &client, &sac, 10_000);
        let treasury = client.get_treasury();

        client.release_milestone_tranche(&escrow_id, &0u32, &10_000, &depositor);

        let (event_contract, event_topics, event_data) = env.events().all().last().unwrap();
        assert_eq!(event_contract, client.address);

        let expected_topics: soroban_sdk::Vec<soroban_sdk::Val> = (
            symbol_short!("mstone"),
            symbol_short!("release"),
            escrow_id,
            0u32,
        )
            .into_val(&env);
        assert_eq!(event_topics, expected_topics);

        let decoded = MilestoneTrancheReleased::try_from_val(&env, &event_data).unwrap();
        assert_eq!(decoded.gross_amount, 10_000);
        assert_eq!(decoded.treasury_fee, 50);
        assert_eq!(decoded.beneficiary_payout, 9_950);
        assert_eq!(decoded.milestone_released, 10_000);
        assert_eq!(decoded.escrow_released, 10_000);
        assert_eq!(decoded.beneficiary, beneficiary);
        assert_eq!(decoded.treasury, treasury);
    }

    #[test]
    fn test_raise_dispute_refreshes_partial_release_accounting_ttl() {
        let env = Env::default();
        env.mock_all_auths();

        let (client, _token_addr, sac) = setup(&env, DEFAULT_SLASH_BPS);
        let (depositor, _beneficiary, escrow_id) =
            setup_milestone_escrow(&env, &client, &sac, 1_000);

        client.release_milestone_tranche(&escrow_id, &0u32, &400, &depositor);

        advance_ledger(
            &env,
            PERSISTENT_BUMP_AMOUNT - PERSISTENT_LIFETIME_THRESHOLD + 1,
        );

        client.raise_dispute(
            &escrow_id,
            &depositor,
            &String::from_slice(&env, "ttl regression"),
        );

        // Move beyond the original expiration of the release counter.
        // No token invocation is needed after this point.
        advance_ledger(&env, PERSISTENT_LIFETIME_THRESHOLD);

        assert_eq!(read_escrow_released(&env, &client.address, escrow_id), 400);
        assert_eq!(
            read_escrow(&env, &client.address, escrow_id).status,
            EscrowStatus::Disputed
        );
    }
    #[test]
    fn test_dispute_settlement_after_partial_release_transfers_remaining_only() {
        let env = Env::default();
        env.mock_all_auths();

        let (client, token_addr, sac) = setup(&env, DEFAULT_SLASH_BPS);
        let (depositor, beneficiary, escrow_id) =
            setup_milestone_escrow(&env, &client, &sac, 1_000);

        // Partial release before the dispute is raised.
        client.release_milestone_tranche(&escrow_id, &0u32, &400, &depositor);
        let beneficiary_balance_after_partial = balance(&env, &token_addr, &beneficiary);

        // Juror must be staked (and so eligible for weighted selection)
        // before the dispute is raised — selection happens once, at
        // `raise_dispute` time.
        let juror = Address::random(&env);
        mint(&sac, &juror, 500);
        client.stake(&juror, &500);

        client.raise_dispute(
            &escrow_id,
            &depositor,
            &String::from_slice(&env, "scope changed"),
        );

        let salt = test_salt(&env);
        let commitment = hash_vote(&env, false, &salt);
        client.commit_vote(&escrow_id, &juror, &commitment); // rules for beneficiary
        advance_ledger(&env, COMMIT_WINDOW_LEDGERS);
        client.reveal_vote(&escrow_id, &juror, &false, &salt);
        advance_ledger(&env, REVEAL_WINDOW_LEDGERS);

        let contract_balance_before = balance(&env, &token_addr, &client.address);
        client.resolve_dispute(&escrow_id);

        // Only the still-locked 600 (1_000 - 400 already released) may move
        // — transferring the original full 1_000 here would double-pay the
        // beneficiary for the 400 already released.
        assert_eq!(
            balance(&env, &token_addr, &beneficiary),
            beneficiary_balance_after_partial + 600
        );
        assert_eq!(
            balance(&env, &token_addr, &client.address),
            contract_balance_before - 600
        );

        let escrow = read_escrow(&env, &client.address, escrow_id);
        assert_eq!(escrow.status, EscrowStatus::Settled);
    }

    #[test]
    fn test_no_balance_leakage_matches_gross_release() {
        let env = Env::default();
        env.mock_all_auths();

        let (client, token_addr, sac) = setup(&env, DEFAULT_SLASH_BPS);
        let (depositor, _beneficiary, escrow_id) =
            setup_milestone_escrow(&env, &client, &sac, 10_000);

        let contract_balance_before = balance(&env, &token_addr, &client.address);

        client.release_milestone_tranche(&escrow_id, &0u32, &3_333, &depositor);
        client.release_milestone_tranche(&escrow_id, &0u32, &3_333, &depositor);
        client.release_milestone_tranche(&escrow_id, &0u32, &3_334, &depositor);

        let contract_balance_after = balance(&env, &token_addr, &client.address);
        // The contract's balance must drop by exactly the gross amount
        // released — no more (leaked) and no less (stuck) than what left as
        // beneficiary payout + treasury fee.
        assert_eq!(contract_balance_before - contract_balance_after, 10_000);

        let escrow = read_escrow(&env, &client.address, escrow_id);
        assert_eq!(escrow.status, EscrowStatus::Settled);
    }

    // -----------------------------------------------------------------------
    // Atomic rollback on transfer failure
    // -----------------------------------------------------------------------

    #[test]
    fn test_release_milestone_tranche_rolls_back_atomically_on_transfer_failure() {
        let env = Env::default();
        env.mock_all_auths();

        let (client, token_addr, sac) = setup(&env, DEFAULT_SLASH_BPS);
        let (depositor, beneficiary, escrow_id) =
            setup_milestone_escrow(&env, &client, &sac, 10_000);
        let treasury = client.get_treasury();

        let token_client = token::Client::new(&env, &token_addr);

        // Default fee is 50 bps: gross 10_000 splits into beneficiary
        // payout 9_950 and treasury fee 50. Burn exactly 50 from the
        // TrustFlow contract so the first transfer can execute but the
        // second transfer fails due to insufficient remaining balance.
        token_client.burn(&client.address, &50);

        let beneficiary_balance_before = balance(&env, &token_addr, &beneficiary);
        let treasury_balance_before = balance(&env, &token_addr, &treasury);
        let contract_balance_before = balance(&env, &token_addr, &client.address);
        assert_eq!(contract_balance_before, 9_950);
        assert_eq!(beneficiary_balance_before, 0);
        assert_eq!(treasury_balance_before, 0);

        let escrow_before = read_escrow(&env, &client.address, escrow_id);
        assert_eq!(escrow_before.amount, 10_000);

        let milestone_released_before =
            read_milestone_released(&env, &client.address, escrow_id, 0u32);
        let escrow_released_before = read_escrow_released(&env, &client.address, escrow_id);

        let result = client.try_release_milestone_tranche(&escrow_id, &0u32, &10_000, &depositor);
        assert_eq!(result, Err(Ok(TrustFlowError::TokenTransferFailed)));

        // Nothing must have moved or been recorded: the failed treasury leg
        // must roll back the beneficiary transfer and all accounting too.
        // The pre-existing burn is not itself rolled back -- it happened
        // before (and independently of) the failed release invocation.
        assert_eq!(
            balance(&env, &token_addr, &beneficiary),
            beneficiary_balance_before
        );
        assert_eq!(
            balance(&env, &token_addr, &treasury),
            treasury_balance_before
        );
        assert_eq!(balance(&env, &token_addr, &client.address), 9_950);

        let escrow_after = read_escrow(&env, &client.address, escrow_id);
        assert_eq!(escrow_after.status, EscrowStatus::Active);
        assert_eq!(escrow_after.status, escrow_before.status);
        assert!(!escrow_after.milestones.get(0).unwrap().approved);
        assert_eq!(
            read_milestone_released(&env, &client.address, escrow_id, 0u32),
            milestone_released_before
        );
        assert_eq!(
            read_escrow_released(&env, &client.address, escrow_id),
            escrow_released_before
        );

        // Failed token calls may remain visible in the test event log.
        // Verify specifically that TrustFlow did not emit its success event.
        let expected_topics: soroban_sdk::Vec<soroban_sdk::Val> = (
            symbol_short!("mstone"),
            symbol_short!("release"),
            escrow_id,
            0u32,
        )
            .into_val(&env);

        let emitted_release_event =
            env.events()
                .all()
                .iter()
                .any(|(event_contract, event_topics, _)| {
                    event_contract == client.address && event_topics == expected_topics
                });

        assert!(!emitted_release_event);
    }

    // -----------------------------------------------------------------------
    // Role-Based Emergency Pause & Circuit Breaker Tests
    // -----------------------------------------------------------------------

    #[test]
    fn test_pause_and_unpause_by_admin() {
        let env = Env::default();
        env.mock_all_auths();
        let (client, _token_addr, _sac) = setup(&env, 1000);
        let admin = env.as_contract(&client.address, || {
            env.storage().instance().get(&DataKey::Admin).unwrap()
        });

        assert!(!client.is_paused());

        // Admin pauses
        client.pause(&admin);
        assert!(client.is_paused());

        // Admin unpauses
        client.unpause(&admin);
        assert!(!client.is_paused());
    }

    #[test]
    fn test_pauser_role_can_pause_and_cannot_unpause() {
        let env = Env::default();
        env.mock_all_auths();
        let (client, _token_addr, _sac) = setup(&env, 1000);
        let admin: Address = env.as_contract(&client.address, || {
            env.storage().instance().get(&DataKey::Admin).unwrap()
        });
        let pauser = Address::random(&env);

        // Set pauser role
        client.set_pauser(&admin, &pauser);
        assert_eq!(client.get_pauser(), Some(pauser.clone()));

        // Pauser can trigger emergency pause
        client.pause(&pauser);
        assert!(client.is_paused());

        // Pauser CANNOT unpause (only Admin can)
        assert_eq!(
            client.try_unpause(&pauser),
            Err(Ok(TrustFlowError::Unauthorized))
        );
        assert!(client.is_paused());

        // Admin can unpause
        client.unpause(&admin);
        assert!(!client.is_paused());
    }

    #[test]
    fn test_set_and_revoke_pauser_admin_only() {
        let env = Env::default();
        env.mock_all_auths();
        let (client, _token_addr, _sac) = setup(&env, 1000);
        let admin: Address = env.as_contract(&client.address, || {
            env.storage().instance().get(&DataKey::Admin).unwrap()
        });
        let pauser = Address::random(&env);
        let outsider = Address::random(&env);

        // Outsider cannot set pauser
        assert_eq!(
            client.try_set_pauser(&outsider, &pauser),
            Err(Ok(TrustFlowError::Unauthorized))
        );
        assert_eq!(client.get_pauser(), None);

        // Admin sets pauser
        client.set_pauser(&admin, &pauser);
        assert_eq!(client.get_pauser(), Some(pauser.clone()));

        // Outsider cannot revoke pauser
        assert_eq!(
            client.try_revoke_pauser(&outsider),
            Err(Ok(TrustFlowError::Unauthorized))
        );
        assert_eq!(client.get_pauser(), Some(pauser.clone()));

        // Admin revokes pauser
        client.revoke_pauser(&admin);
        assert_eq!(client.get_pauser(), None);

        // Revoked pauser can no longer pause
        assert_eq!(
            client.try_pause(&pauser),
            Err(Ok(TrustFlowError::Unauthorized))
        );
    }

    #[test]
    fn test_unauthorized_callers_cannot_pause_or_unpause() {
        let env = Env::default();
        env.mock_all_auths();
        let (client, _token_addr, _sac) = setup(&env, 1000);
        let outsider = Address::random(&env);

        assert_eq!(
            client.try_pause(&outsider),
            Err(Ok(TrustFlowError::Unauthorized))
        );
        assert_eq!(
            client.try_unpause(&outsider),
            Err(Ok(TrustFlowError::Unauthorized))
        );
    }

    #[test]
    fn test_circuit_breaker_halts_sensitive_entrypoints() {
        let env = Env::default();
        env.mock_all_auths();
        let (client, _token_addr, sac) = setup(&env, 1000);
        let admin: Address = env.as_contract(&client.address, || {
            env.storage().instance().get(&DataKey::Admin).unwrap()
        });
        let depositor = Address::random(&env);
        let beneficiary = Address::random(&env);
        let juror = Address::random(&env);

        mint(&sac, &depositor, 100_000);
        mint(&sac, &juror, 100_000);

        // Pause the contract
        client.pause(&admin);
        assert!(client.is_paused());

        // 1. stake is blocked
        assert_eq!(
            client.try_stake(&juror, &10_000),
            Err(Ok(TrustFlowError::ContractPaused))
        );

        // 2. unstake is blocked
        assert_eq!(
            client.try_unstake(&juror, &1_000),
            Err(Ok(TrustFlowError::ContractPaused))
        );

        // 3. create_escrow is blocked
        assert_eq!(
            client.try_create_escrow(&depositor, &beneficiary, &50_000),
            Err(Ok(TrustFlowError::ContractPaused))
        );

        // 4. init_escrow is blocked
        let milestones = soroban_sdk::vec![
            &env,
            Milestone {
                label: String::from_slice(&env, "M1"),
                amount: 50_000,
                approved: false,
                release_time: 0,
            }
        ];
        assert_eq!(
            client.try_init_escrow(&depositor, &beneficiary, &milestones),
            Err(Ok(TrustFlowError::ContractPaused))
        );

        // Unpause to create an active escrow for remaining entrypoint checks
        client.unpause(&admin);
        let escrow_id = client.init_escrow(&depositor, &beneficiary, &milestones);
        client.accept_escrow(&escrow_id, &beneficiary);
        client.stake(&juror, &10_000);

        // Re-pause
        client.pause(&admin);

        // 5. release_milestone_tranche is blocked
        assert_eq!(
            client.try_release_milestone_tranche(&escrow_id, &0u32, &50_000, &depositor),
            Err(Ok(TrustFlowError::ContractPaused))
        );

        // 6. raise_dispute is blocked
        assert_eq!(
            client.try_raise_dispute(&escrow_id, &depositor, &String::from_slice(&env, "Issue")),
            Err(Ok(TrustFlowError::ContractPaused))
        );

        // Unpause to raise dispute
        client.unpause(&admin);
        client.raise_dispute(&escrow_id, &depositor, &String::from_slice(&env, "Issue"));

        // Re-pause
        client.pause(&admin);

        // 7. commit_vote is blocked
        let commitment = soroban_sdk::BytesN::from_array(&env, &[1u8; 32]);
        assert_eq!(
            client.try_commit_vote(&escrow_id, &juror, &commitment),
            Err(Ok(TrustFlowError::ContractPaused))
        );

        // 8. reveal_vote is blocked
        let salt = soroban_sdk::BytesN::from_array(&env, &[2u8; 32]);
        assert_eq!(
            client.try_reveal_vote(&escrow_id, &juror, &true, &salt),
            Err(Ok(TrustFlowError::ContractPaused))
        );

        // 9. resolve_dispute is blocked
        assert_eq!(
            client.try_resolve_dispute(&escrow_id),
            Err(Ok(TrustFlowError::ContractPaused))
        );
    }

    #[test]
    fn test_read_only_and_maintenance_work_during_pause() {
        let env = Env::default();
        env.mock_all_auths();
        let (client, _token_addr, sac) = setup(&env, 1000);
        let admin: Address = env.as_contract(&client.address, || {
            env.storage().instance().get(&DataKey::Admin).unwrap()
        });
        let depositor = Address::random(&env);
        let beneficiary = Address::random(&env);
        let juror = Address::random(&env);

        mint(&sac, &depositor, 100_000);
        mint(&sac, &juror, 100_000);

        let escrow_id = client.create_escrow(&depositor, &beneficiary, &50_000);
        client.stake(&juror, &10_000);

        // Emergency Pause
        client.pause(&admin);

        // Read-only queries must still work:
        assert_eq!(client.get_fee_bps(), 50);
        assert_eq!(client.get_stake(&juror), 10_000);
        assert_eq!(client.get_slash_count(&juror), 0);
        assert!(client.is_paused());

        // Storage maintenance (TTL bump) must still work (returns ledger seq):
        assert!(client.bump_escrow_ttl(&escrow_id) > 0);
        assert!(client.bump_juror_stake_ttl(&juror) > 0);
    }

    #[test]
    fn test_unpause_resumes_operations_funds_not_stranded() {
        let env = Env::default();
        env.mock_all_auths();
        let (client, token_addr, sac) = setup(&env, 1000);
        let admin: Address = env.as_contract(&client.address, || {
            env.storage().instance().get(&DataKey::Admin).unwrap()
        });
        let depositor = Address::random(&env);
        let beneficiary = Address::random(&env);

        mint(&sac, &depositor, 100_000);

        let milestones = soroban_sdk::vec![
            &env,
            Milestone {
                label: String::from_slice(&env, "M1"),
                amount: 50_000,
                approved: false,
                release_time: 0,
            }
        ];
        let escrow_id = client.init_escrow(&depositor, &beneficiary, &milestones);
        client.accept_escrow(&escrow_id, &beneficiary);

        // Incident occurs: Pauser pauses contract
        let pauser = Address::random(&env);
        client.set_pauser(&admin, &pauser);
        client.pause(&pauser);

        // Actions blocked
        assert_eq!(
            client.try_release_milestone_tranche(&escrow_id, &0u32, &50_000, &depositor),
            Err(Ok(TrustFlowError::ContractPaused))
        );

        // Incident resolved: Admin unpauses
        client.unpause(&admin);

        // Normal operations resume, funds released successfully
        client.release_milestone_tranche(&escrow_id, &0u32, &50_000, &depositor);

        assert_eq!(balance(&env, &token_addr, &beneficiary), 49_750);
    }

    // -----------------------------------------------------------------------
    // Weighted random juror selection
    // -----------------------------------------------------------------------

    #[test]
    fn test_jury_selection_includes_everyone_when_pool_fits_in_one_panel() {
        let env = Env::default();
        env.mock_all_auths();

        let (client, _token_addr, sac) = setup(&env, DEFAULT_SLASH_BPS);
        let depositor = Address::random(&env);
        let beneficiary = Address::random(&env);
        mint(&sac, &depositor, 500);

        let j1 = Address::random(&env);
        let j2 = Address::random(&env);
        let j3 = Address::random(&env);
        for j in [&j1, &j2, &j3] {
            mint(&sac, j, 100);
            client.stake(j, &100);
        }

        let escrow_id = client.create_escrow(&depositor, &beneficiary, &500);
        client.accept_escrow(&escrow_id, &beneficiary);
        client.raise_dispute(&escrow_id, &depositor, &String::from_slice(&env, "test"));

        let jurors = client.get_dispute_jurors(&escrow_id);
        assert_eq!(jurors.len(), 3);
        for j in [&j1, &j2, &j3] {
            assert!(
                jurors.contains(j),
                "expected {:?} to be selected when the whole pool fits in one panel",
                j
            );
        }
    }

    #[test]
    fn test_jury_selection_caps_at_panel_size_with_no_duplicates() {
        let env = Env::default();
        env.mock_all_auths();

        let (client, _token_addr, sac) = setup(&env, DEFAULT_SLASH_BPS);
        let depositor = Address::random(&env);
        let beneficiary = Address::random(&env);
        mint(&sac, &depositor, 500);

        // More candidates than JUROR_PANEL_SIZE (7).
        let mut jurors_staked: std::vec::Vec<Address> = std::vec::Vec::new();
        for _ in 0..10 {
            let j = Address::random(&env);
            mint(&sac, &j, 100);
            client.stake(&j, &100);
            jurors_staked.push(j);
        }

        let escrow_id = client.create_escrow(&depositor, &beneficiary, &500);
        client.accept_escrow(&escrow_id, &beneficiary);
        client.raise_dispute(&escrow_id, &depositor, &String::from_slice(&env, "test"));

        let panel = client.get_dispute_jurors(&escrow_id);
        assert_eq!(panel.len(), JUROR_PANEL_SIZE);

        // No duplicates, and everyone selected actually staked.
        let mut seen: std::vec::Vec<Address> = std::vec::Vec::new();
        for j in panel.iter() {
            assert!(
                jurors_staked.contains(&j),
                "selected juror must come from the staked pool"
            );
            assert!(
                !seen.contains(&j),
                "juror selected twice without replacement"
            );
            seen.push(j);
        }
    }

    #[test]
    fn test_jury_selection_excludes_disputing_parties() {
        let env = Env::default();
        env.mock_all_auths();

        let (client, _token_addr, sac) = setup(&env, DEFAULT_SLASH_BPS);
        let depositor = Address::random(&env);
        let beneficiary = Address::random(&env);
        mint(&sac, &depositor, 1_500);
        mint(&sac, &beneficiary, 1_000);

        // Both disputing parties also happen to be staked jurors elsewhere —
        // neither may be drawn into their own dispute's panel.
        client.stake(&depositor, &1_000);
        client.stake(&beneficiary, &1_000);

        let escrow_id = client.create_escrow(&depositor, &beneficiary, &500);
        client.accept_escrow(&escrow_id, &beneficiary);
        client.raise_dispute(&escrow_id, &depositor, &String::from_slice(&env, "test"));

        let jurors = client.get_dispute_jurors(&escrow_id);
        assert!(
            jurors.is_empty(),
            "neither disputing party may be selected as a juror on their own case, got {:?}",
            jurors
        );
    }

    #[test]
    fn test_jury_selection_empty_when_no_eligible_jurors() {
        let env = Env::default();
        env.mock_all_auths();

        let (client, _token_addr, sac) = setup(&env, DEFAULT_SLASH_BPS);
        let depositor = Address::random(&env);
        let beneficiary = Address::random(&env);
        mint(&sac, &depositor, 500);

        let escrow_id = client.create_escrow(&depositor, &beneficiary, &500);
        client.accept_escrow(&escrow_id, &beneficiary);
        client.raise_dispute(&escrow_id, &depositor, &String::from_slice(&env, "test"));

        assert!(client.get_dispute_jurors(&escrow_id).is_empty());
    }

    #[test]
    fn test_get_dispute_jurors_empty_before_any_dispute() {
        let env = Env::default();
        env.mock_all_auths();
        let (client, _token_addr, _sac) = setup(&env, DEFAULT_SLASH_BPS);

        assert!(client.get_dispute_jurors(&999u64).is_empty());
    }

    #[test]
    fn test_jury_selected_event_emitted() {
        let env = Env::default();
        env.mock_all_auths();

        let (client, _token_addr, sac) = setup(&env, DEFAULT_SLASH_BPS);
        let depositor = Address::random(&env);
        let beneficiary = Address::random(&env);
        mint(&sac, &depositor, 500);

        let juror = Address::random(&env);
        mint(&sac, &juror, 100);
        client.stake(&juror, &100);

        let escrow_id = client.create_escrow(&depositor, &beneficiary, &500);
        client.accept_escrow(&escrow_id, &beneficiary);
        client.raise_dispute(&escrow_id, &depositor, &String::from_slice(&env, "test"));

        let (event_contract, event_topics, event_data) = env.events().all().last().unwrap();
        assert_eq!(event_contract, client.address);

        let expected_topics: soroban_sdk::Vec<soroban_sdk::Val> =
            (symbol_short!("dispute"), symbol_short!("jury")).into_val(&env);
        assert_eq!(event_topics, expected_topics);

        let decoded = JurySelected::try_from_val(&env, &event_data).unwrap();
        assert_eq!(decoded.escrow_id, escrow_id);
        assert_eq!(decoded.jurors.len(), 1);
        assert!(decoded.jurors.contains(&juror));
    }

    #[test]
    fn test_commit_vote_rejects_staked_juror_not_on_the_panel() {
        let env = Env::default();
        env.mock_all_auths();

        let (client, _token_addr, sac) = setup(&env, DEFAULT_SLASH_BPS);
        let depositor = Address::random(&env);
        let beneficiary = Address::random(&env);
        mint(&sac, &depositor, 500);

        // More candidates than JUROR_PANEL_SIZE guarantees at least one is
        // left out of the panel.
        let mut jurors_staked: std::vec::Vec<Address> = std::vec::Vec::new();
        for _ in 0..10 {
            let j = Address::random(&env);
            mint(&sac, &j, 100);
            client.stake(&j, &100);
            jurors_staked.push(j);
        }

        let escrow_id = client.create_escrow(&depositor, &beneficiary, &500);
        client.accept_escrow(&escrow_id, &beneficiary);
        client.raise_dispute(&escrow_id, &depositor, &String::from_slice(&env, "test"));

        let panel = client.get_dispute_jurors(&escrow_id);
        let excluded = jurors_staked
            .iter()
            .find(|j| !panel.contains(*j))
            .expect("with 10 candidates and a 7-seat panel at least one must be excluded");

        let commitment = hash_vote(&env, true, &test_salt(&env));
        let result = client.try_commit_vote(&escrow_id, excluded, &commitment);
        assert_eq!(result, Err(Ok(TrustFlowError::NotSelectedJuror)));
    }

    #[test]
    fn test_jury_selection_weights_toward_higher_stake() {
        let env = Env::default();
        env.mock_all_auths();
        // This test alone makes ~130 contract calls (30 trials x 3, plus
        // setup) against a single Env's budget -- comfortably within a real
        // per-transaction budget individually, but Env::default()'s budget
        // meters cumulatively across every call for the Env's lifetime, and
        // adding accept_escrow's call per trial pushed total consumption
        // over that ceiling. Uncapped here since the loop is about sampling
        // distribution, not resource accounting.
        env.budget().reset_unlimited();

        let (client, _token_addr, sac) = setup(&env, DEFAULT_SLASH_BPS);

        // One whale vastly outweighs nine minnows, and the panel (7) leaves
        // only 3 of the 10 candidates out — if selection weren't actually
        // weighted by stake, the whale would be excluded from a meaningful
        // fraction of trials, same as any minnow.
        let whale = Address::random(&env);
        mint(&sac, &whale, 1_000_000);
        client.stake(&whale, &1_000_000);

        // Minnows are staked at exactly the minimum eligible stake (100) —
        // low enough to keep the whale's weight share overwhelming, but
        // still clearing the selection-eligibility bar `set_min_juror_stake`
        // introduces (anything less wouldn't be a candidate at all).
        let mut minnows: std::vec::Vec<Address> = std::vec::Vec::new();
        for _ in 0..9 {
            let m = Address::random(&env);
            mint(&sac, &m, 100);
            client.stake(&m, &100);
            minnows.push(m);
        }

        let mut whale_selected_count = 0u32;
        let mut distinct_minnows_selected: std::vec::Vec<Address> = std::vec::Vec::new();
        const TRIALS: u32 = 30;

        for _ in 0..TRIALS {
            let depositor = Address::random(&env);
            let beneficiary = Address::random(&env);
            mint(&sac, &depositor, 500);
            let escrow_id = client.create_escrow(&depositor, &beneficiary, &500);
            client.accept_escrow(&escrow_id, &beneficiary);
            client.raise_dispute(&escrow_id, &depositor, &String::from_slice(&env, "test"));

            let panel = client.get_dispute_jurors(&escrow_id);
            assert_eq!(panel.len(), JUROR_PANEL_SIZE);

            if panel.contains(&whale) {
                whale_selected_count += 1;
            }
            for m in &minnows {
                if panel.contains(m) && !distinct_minnows_selected.contains(m) {
                    distinct_minnows_selected.push(m.clone());
                }
            }
        }

        // The whale's stake so overwhelmingly dominates the total that it
        // should be drawn into virtually every panel.
        assert!(
            whale_selected_count >= TRIALS - 1,
            "expected the whale to be selected in nearly all {TRIALS} trials, got {whale_selected_count}"
        );
        // With 9 minnows and only 3 non-whale seats per panel across 30
        // trials, a real weighted-random draw should vary who fills those
        // seats rather than deterministically picking the same ones.
        assert!(
            distinct_minnows_selected.len() > 3,
            "expected panel composition to vary across trials, only ever saw {} distinct minnows",
            distinct_minnows_selected.len()
        );
    }

    #[test]
    fn test_stake_after_unstake_to_zero_re_enters_registry() {
        let env = Env::default();
        env.mock_all_auths();

        let (client, _token_addr, sac) = setup(&env, DEFAULT_SLASH_BPS);
        let depositor = Address::random(&env);
        let beneficiary = Address::random(&env);
        mint(&sac, &depositor, 500);

        let juror = Address::random(&env);
        mint(&sac, &juror, 200);
        client.stake(&juror, &100);
        client.unstake(&juror, &100); // back down to zero — removed from the registry

        let escrow_id = client.create_escrow(&depositor, &beneficiary, &500);
        client.accept_escrow(&escrow_id, &beneficiary);
        client.raise_dispute(&escrow_id, &depositor, &String::from_slice(&env, "test"));
        assert!(
            client.get_dispute_jurors(&escrow_id).is_empty(),
            "a fully-unstaked juror must not be selected"
        );

        // Re-stake for a second dispute — must be eligible again.
        client.stake(&juror, &100);
        let depositor2 = Address::random(&env);
        let beneficiary2 = Address::random(&env);
        mint(&sac, &depositor2, 500);
        let escrow_id2 = client.create_escrow(&depositor2, &beneficiary2, &500);
        client.accept_escrow(&escrow_id2, &beneficiary2);
        client.raise_dispute(&escrow_id2, &depositor2, &String::from_slice(&env, "test"));
        assert!(client.get_dispute_jurors(&escrow_id2).contains(&juror));
    }

    // -----------------------------------------------------------------------
    // Voting consensus — DisputeResolved event
    // -----------------------------------------------------------------------

    #[test]
    fn test_dispute_resolved_event_ruling_for_depositor() {
        let env = Env::default();
        env.mock_all_auths();

        let (client, _token_addr, sac) = setup(&env, DEFAULT_SLASH_BPS);
        let depositor = Address::random(&env);
        let beneficiary = Address::random(&env);
        mint(&sac, &depositor, 1_000);

        let juror_a = Address::random(&env);
        let juror_b = Address::random(&env);
        let juror_c = Address::random(&env);
        for j in [&juror_a, &juror_b, &juror_c] {
            mint(&sac, j, 500);
            client.stake(j, &500);
        }

        let escrow_id = client.create_escrow(&depositor, &beneficiary, &1_000);
        client.accept_escrow(&escrow_id, &beneficiary);
        client.raise_dispute(&escrow_id, &depositor, &String::from_slice(&env, "test"));

        let salt = test_salt(&env);
        let for_dep = hash_vote(&env, true, &salt);
        let for_ben = hash_vote(&env, false, &salt);
        client.commit_vote(&escrow_id, &juror_a, &for_dep);
        client.commit_vote(&escrow_id, &juror_b, &for_dep);
        client.commit_vote(&escrow_id, &juror_c, &for_ben);
        advance_ledger(&env, COMMIT_WINDOW_LEDGERS);
        client.reveal_vote(&escrow_id, &juror_a, &true, &salt);
        client.reveal_vote(&escrow_id, &juror_b, &true, &salt);
        client.reveal_vote(&escrow_id, &juror_c, &false, &salt);
        advance_ledger(&env, REVEAL_WINDOW_LEDGERS);

        let ruling = client.resolve_dispute(&escrow_id);
        assert!(ruling);

        let (event_contract, event_topics, event_data) = env.events().all().last().unwrap();
        assert_eq!(event_contract, client.address);

        let expected_topics: soroban_sdk::Vec<soroban_sdk::Val> =
            (symbol_short!("dispute"), symbol_short!("resolved")).into_val(&env);
        assert_eq!(event_topics, expected_topics);

        let decoded = DisputeResolved::try_from_val(&env, &event_data).unwrap();
        assert_eq!(decoded.escrow_id, escrow_id);
        assert!(decoded.ruling_for_depositor);
        assert_eq!(decoded.votes_for_depositor, 2);
        assert_eq!(decoded.votes_for_beneficiary, 1);
        assert_eq!(decoded.recipient, depositor);
        assert_eq!(decoded.amount_paid, 1_000);
    }

    #[test]
    fn test_dispute_resolved_event_ruling_for_beneficiary() {
        let env = Env::default();
        env.mock_all_auths();

        let (client, _token_addr, sac) = setup(&env, DEFAULT_SLASH_BPS);
        let depositor = Address::random(&env);
        let beneficiary = Address::random(&env);
        mint(&sac, &depositor, 1_000);

        let juror = Address::random(&env);
        mint(&sac, &juror, 500);
        client.stake(&juror, &500);

        let escrow_id = client.create_escrow(&depositor, &beneficiary, &1_000);
        client.accept_escrow(&escrow_id, &beneficiary);
        client.raise_dispute(&escrow_id, &depositor, &String::from_slice(&env, "test"));

        let salt = test_salt(&env);
        let commitment = hash_vote(&env, false, &salt);
        client.commit_vote(&escrow_id, &juror, &commitment);
        advance_ledger(&env, COMMIT_WINDOW_LEDGERS);
        client.reveal_vote(&escrow_id, &juror, &false, &salt);
        advance_ledger(&env, REVEAL_WINDOW_LEDGERS);

        let ruling = client.resolve_dispute(&escrow_id);
        assert!(!ruling);

        let (_, _, event_data) = env.events().all().last().unwrap();
        let decoded = DisputeResolved::try_from_val(&env, &event_data).unwrap();
        assert_eq!(decoded.escrow_id, escrow_id);
        assert!(!decoded.ruling_for_depositor);
        assert_eq!(decoded.votes_for_depositor, 0);
        assert_eq!(decoded.votes_for_beneficiary, 1);
        assert_eq!(decoded.recipient, beneficiary);
        assert_eq!(decoded.amount_paid, 1_000);
    }

    #[test]
    fn test_dispute_resolved_event_amount_paid_reflects_partial_release() {
        let env = Env::default();
        env.mock_all_auths();

        let (client, _token_addr, sac) = setup(&env, DEFAULT_SLASH_BPS);
        let (depositor, _beneficiary, escrow_id) =
            setup_milestone_escrow(&env, &client, &sac, 1_000);

        // 400 already released before the dispute is raised — only the
        // remaining 600 should move when the dispute resolves.
        client.release_milestone_tranche(&escrow_id, &0u32, &400, &depositor);

        let juror = Address::random(&env);
        mint(&sac, &juror, 500);
        client.stake(&juror, &500);

        client.raise_dispute(&escrow_id, &depositor, &String::from_slice(&env, "test"));
        let salt = test_salt(&env);
        let commitment = hash_vote(&env, true, &salt);
        client.commit_vote(&escrow_id, &juror, &commitment);
        advance_ledger(&env, COMMIT_WINDOW_LEDGERS);
        client.reveal_vote(&escrow_id, &juror, &true, &salt);
        advance_ledger(&env, REVEAL_WINDOW_LEDGERS);

        client.resolve_dispute(&escrow_id);

        let (_, _, event_data) = env.events().all().last().unwrap();
        let decoded = DisputeResolved::try_from_val(&env, &event_data).unwrap();
        assert_eq!(decoded.amount_paid, 600);
        assert_eq!(decoded.recipient, depositor);
    }

    #[test]
    fn test_dispute_resolved_event_on_tie() {
        let env = Env::default();
        env.mock_all_auths();

        let (client, _token_addr, sac) = setup(&env, 1_000);
        let juror_a = Address::random(&env);
        let juror_b = Address::random(&env);
        mint(&sac, &juror_a, 500);
        mint(&sac, &juror_b, 500);
        client.stake(&juror_a, &500);
        client.stake(&juror_b, &500);

        let depositor = Address::random(&env);
        let beneficiary = Address::random(&env);
        mint(&sac, &depositor, 1_000);

        let escrow_id = client.create_escrow(&depositor, &beneficiary, &1_000);
        client.accept_escrow(&escrow_id, &beneficiary);
        client.raise_dispute(
            &escrow_id,
            &depositor,
            &String::from_slice(&env, "tie test"),
        );
        let salt = test_salt(&env);
        client.commit_vote(&escrow_id, &juror_a, &hash_vote(&env, true, &salt));
        client.commit_vote(&escrow_id, &juror_b, &hash_vote(&env, false, &salt));
        advance_ledger(&env, COMMIT_WINDOW_LEDGERS);
        client.reveal_vote(&escrow_id, &juror_a, &true, &salt);
        client.reveal_vote(&escrow_id, &juror_b, &false, &salt);
        advance_ledger(&env, REVEAL_WINDOW_LEDGERS);

        client.resolve_dispute(&escrow_id);

        let (_, _, event_data) = env.events().all().last().unwrap();
        let decoded = DisputeResolved::try_from_val(&env, &event_data).unwrap();
        assert!(
            decoded.ruling_for_depositor,
            "tie should rule for depositor"
        );
        assert_eq!(decoded.votes_for_depositor, 1);
        assert_eq!(decoded.votes_for_beneficiary, 1);
        assert_eq!(decoded.recipient, depositor);
    }

    // -----------------------------------------------------------------------
    // Escalating slash rate for repeat-offender jurors
    // -----------------------------------------------------------------------

    #[test]
    fn test_escalated_slash_bps_formula() {
        // First-ever offense: exactly the base rate.
        assert_eq!(escalated_slash_bps(1_000, 0), 1_000);
        // Second offense (1 prior): double the base rate.
        assert_eq!(escalated_slash_bps(1_000, 1), 2_000);
        // Fifth offense (4 prior): 5x the base rate.
        assert_eq!(escalated_slash_bps(1_000, 4), 5_000);
        // Caps at 100% (10_000 bps) however large prior_offenses gets.
        assert_eq!(escalated_slash_bps(1_000, 20), 10_000);
        assert_eq!(escalated_slash_bps(1_000, u32::MAX), 10_000);
        // A 0% base rate always stays 0%, regardless of history.
        assert_eq!(escalated_slash_bps(0, 10), 0);
    }

    #[test]
    fn test_first_offense_charged_exactly_base_rate() {
        let env = Env::default();
        env.mock_all_auths();

        let slash_bps: u32 = 1_000; // 10%
        let (client, token_addr, sac) = setup(&env, slash_bps);
        let honest1 = Address::random(&env);
        let honest2 = Address::random(&env);
        let malicious = Address::random(&env);
        mint(&sac, &honest1, 10_000);
        mint(&sac, &honest2, 10_000);
        mint(&sac, &malicious, 10_000);
        client.stake(&honest1, &10_000);
        client.stake(&honest2, &10_000);
        client.stake(&malicious, &10_000);

        dispute_round(
            &env,
            &client,
            &sac,
            &token_addr,
            &[honest1, honest2],
            &malicious,
            slash_bps,
        );

        // First-ever offense: exactly 10% of 10_000 = 1_000 slashed.
        assert_eq!(client.get_stake(&malicious), 9_000);
        assert_eq!(client.get_slash_count(&malicious), 1);
    }

    #[test]
    fn test_second_offense_charged_double_the_base_rate() {
        let env = Env::default();
        env.mock_all_auths();

        let slash_bps: u32 = 1_000; // 10% base
        let (client, token_addr, sac) = setup(&env, slash_bps);
        let honest1 = Address::random(&env);
        let honest2 = Address::random(&env);
        let malicious = Address::random(&env);
        mint(&sac, &honest1, 10_000);
        mint(&sac, &honest2, 10_000);
        mint(&sac, &malicious, 10_000);
        client.stake(&honest1, &10_000);
        client.stake(&honest2, &10_000);
        client.stake(&malicious, &10_000);

        // Round 1: 10% of 10_000 -> 9_000 remaining.
        dispute_round(
            &env,
            &client,
            &sac,
            &token_addr,
            &[honest1.clone(), honest2.clone()],
            &malicious,
            slash_bps,
        );
        assert_eq!(client.get_stake(&malicious), 9_000);

        // Round 2 (1 prior offense): escalates to 20% of 9_000 = 1_800.
        dispute_round(
            &env,
            &client,
            &sac,
            &token_addr,
            &[honest1, honest2],
            &malicious,
            slash_bps,
        );
        assert_eq!(client.get_stake(&malicious), 7_200);
        assert_eq!(client.get_slash_count(&malicious), 2);
    }

    #[test]
    fn test_escalation_eventually_caps_at_full_remaining_stake() {
        let env = Env::default();
        env.mock_all_auths();

        let slash_bps: u32 = 2_000; // 20% base — hits the 100% cap by round 5
        let (client, token_addr, sac) = setup(&env, slash_bps);
        let honest1 = Address::random(&env);
        let honest2 = Address::random(&env);
        let malicious = Address::random(&env);
        mint(&sac, &honest1, 10_000);
        mint(&sac, &honest2, 10_000);
        mint(&sac, &malicious, 10_000);
        client.stake(&honest1, &10_000);
        client.stake(&honest2, &10_000);
        client.stake(&malicious, &10_000);

        // Rounds 1-4 escalate 20% / 40% / 60% / 80%; round 5 would compute
        // 100% (5 x 20%) and must floor exactly to the remaining stake, not
        // go negative or panic on overflow.
        for _ in 0..5 {
            dispute_round(
                &env,
                &client,
                &sac,
                &token_addr,
                &[honest1.clone(), honest2.clone()],
                &malicious,
                slash_bps,
            );
        }

        assert_eq!(client.get_stake(&malicious), 0);
        assert_eq!(client.get_slash_count(&malicious), 5);
    }

    #[test]
    fn test_escalation_tracked_per_juror_not_globally() {
        let env = Env::default();
        env.mock_all_auths();

        let slash_bps: u32 = 1_000; // 10%
        let (client, token_addr, sac) = setup(&env, slash_bps);
        let honest1 = Address::random(&env);
        let honest2 = Address::random(&env);
        let repeat_offender = Address::random(&env);
        let first_timer = Address::random(&env);
        mint(&sac, &honest1, 10_000);
        mint(&sac, &honest2, 10_000);
        mint(&sac, &repeat_offender, 10_000);
        mint(&sac, &first_timer, 10_000);
        client.stake(&honest1, &10_000);
        client.stake(&honest2, &10_000);
        client.stake(&repeat_offender, &10_000);
        client.stake(&first_timer, &10_000);

        // Rack up two prior offenses for `repeat_offender` only.
        for _ in 0..2 {
            dispute_round(
                &env,
                &client,
                &sac,
                &token_addr,
                &[honest1.clone(), honest2.clone()],
                &repeat_offender,
                slash_bps,
            );
        }
        assert_eq!(client.get_slash_count(&repeat_offender), 2);
        assert_eq!(client.get_slash_count(&first_timer), 0);

        // `first_timer`'s first-ever offense must still be charged exactly
        // the base 10%, unaffected by another juror's escalated history.
        dispute_round(
            &env,
            &client,
            &sac,
            &token_addr,
            &[honest1, honest2],
            &first_timer,
            slash_bps,
        );
        assert_eq!(client.get_stake(&first_timer), 9_000);
        assert_eq!(client.get_slash_count(&first_timer), 1);
    }

    // -----------------------------------------------------------------------
    // init_escrow — comprehensive coverage
    // -----------------------------------------------------------------------

    fn single_milestone(env: &Env, amount: i128) -> Vec<Milestone> {
        Vec::from_array(
            env,
            [Milestone {
                label: String::from_slice(env, "M1"),
                amount,
                approved: false,
                release_time: 0,
            }],
        )
    }

    #[test]
    fn test_init_escrow_stores_correct_record_and_locks_funds() {
        let env = Env::default();
        env.mock_all_auths();

        let (client, token_addr, sac) = setup(&env, DEFAULT_SLASH_BPS);
        let depositor = Address::random(&env);
        let beneficiary = Address::random(&env);
        mint(&sac, &depositor, 500);

        let milestones = single_milestone(&env, 500);
        let escrow_id = client.init_escrow(&depositor, &beneficiary, &milestones);
        client.accept_escrow(&escrow_id, &beneficiary);
        assert_eq!(escrow_id, 1);

        // Funds actually moved out of the depositor and into the contract —
        // the core "fund lock-up" guarantee this issue is about.
        assert_eq!(balance(&env, &token_addr, &depositor), 0);
        assert_eq!(balance(&env, &token_addr, &client.address), 500);

        let escrow = read_escrow(&env, &client.address, escrow_id);
        assert_eq!(escrow.id, escrow_id);
        assert_eq!(escrow.depositor, depositor);
        assert_eq!(escrow.beneficiary, beneficiary);
        assert_eq!(escrow.amount, 500);
        assert_eq!(escrow.status, EscrowStatus::Active);
        assert_eq!(escrow.milestones.len(), 1);
        assert_eq!(escrow.milestones.get(0).unwrap().amount, 500);
    }

    #[test]
    fn test_init_escrow_multiple_milestones_sum_to_total_and_are_preserved_in_order() {
        let env = Env::default();
        env.mock_all_auths();

        let (client, token_addr, sac) = setup(&env, DEFAULT_SLASH_BPS);
        let depositor = Address::random(&env);
        let beneficiary = Address::random(&env);
        mint(&sac, &depositor, 1_000);

        let milestones = Vec::from_array(
            &env,
            [
                Milestone {
                    label: String::from_slice(&env, "Design"),
                    amount: 150,
                    approved: false,
                    release_time: 0,
                },
                Milestone {
                    label: String::from_slice(&env, "Build"),
                    amount: 600,
                    approved: false,
                    release_time: 100,
                },
                Milestone {
                    label: String::from_slice(&env, "QA"),
                    amount: 250,
                    approved: false,
                    release_time: 200,
                },
            ],
        );
        let escrow_id = client.init_escrow(&depositor, &beneficiary, &milestones);

        assert_eq!(balance(&env, &token_addr, &client.address), 1_000);
        let escrow = read_escrow(&env, &client.address, escrow_id);
        assert_eq!(escrow.amount, 1_000);
        assert_eq!(escrow.milestones.len(), 3);
        assert_eq!(
            escrow.milestones.get(0).unwrap().label,
            String::from_slice(&env, "Design")
        );
        assert_eq!(escrow.milestones.get(0).unwrap().amount, 150);
        assert_eq!(
            escrow.milestones.get(1).unwrap().label,
            String::from_slice(&env, "Build")
        );
        assert_eq!(escrow.milestones.get(1).unwrap().amount, 600);
        assert_eq!(escrow.milestones.get(1).unwrap().release_time, 100);
        assert_eq!(
            escrow.milestones.get(2).unwrap().label,
            String::from_slice(&env, "QA")
        );
        assert_eq!(escrow.milestones.get(2).unwrap().amount, 250);
    }

    #[test]
    fn test_init_escrow_rejects_empty_milestones() {
        let env = Env::default();
        env.mock_all_auths();

        let (client, token_addr, sac) = setup(&env, DEFAULT_SLASH_BPS);
        let depositor = Address::random(&env);
        let beneficiary = Address::random(&env);
        mint(&sac, &depositor, 500);

        let result = client.try_init_escrow(&depositor, &beneficiary, &Vec::new(&env));
        assert_eq!(result, Err(Ok(TrustFlowError::InvalidAmount)));

        // No funds may move on a rejected escrow.
        assert_eq!(balance(&env, &token_addr, &depositor), 500);
        assert_eq!(balance(&env, &token_addr, &client.address), 0);
    }

    #[test]
    fn test_init_escrow_rejects_zero_amount_milestone() {
        let env = Env::default();
        env.mock_all_auths();

        let (client, token_addr, sac) = setup(&env, DEFAULT_SLASH_BPS);
        let depositor = Address::random(&env);
        let beneficiary = Address::random(&env);
        mint(&sac, &depositor, 500);

        let milestones = single_milestone(&env, 0);
        let result = client.try_init_escrow(&depositor, &beneficiary, &milestones);
        assert_eq!(result, Err(Ok(TrustFlowError::InvalidAmount)));
        assert_eq!(balance(&env, &token_addr, &depositor), 500);
    }

    #[test]
    fn test_init_escrow_rejects_negative_amount_milestone() {
        let env = Env::default();
        env.mock_all_auths();

        let (client, token_addr, sac) = setup(&env, DEFAULT_SLASH_BPS);
        let depositor = Address::random(&env);
        let beneficiary = Address::random(&env);
        mint(&sac, &depositor, 500);

        let milestones = single_milestone(&env, -100);
        let result = client.try_init_escrow(&depositor, &beneficiary, &milestones);
        assert_eq!(result, Err(Ok(TrustFlowError::InvalidAmount)));
        assert_eq!(balance(&env, &token_addr, &depositor), 500);
    }

    #[test]
    fn test_init_escrow_rejects_any_invalid_milestone_in_a_mixed_list() {
        let env = Env::default();
        env.mock_all_auths();

        let (client, token_addr, sac) = setup(&env, DEFAULT_SLASH_BPS);
        let depositor = Address::random(&env);
        let beneficiary = Address::random(&env);
        mint(&sac, &depositor, 1_000);

        // First milestone is valid; the second (zero amount) must still
        // cause the whole call to fail — not just be skipped.
        let milestones = Vec::from_array(
            &env,
            [
                Milestone {
                    label: String::from_slice(&env, "Valid"),
                    amount: 400,
                    approved: false,
                    release_time: 0,
                },
                Milestone {
                    label: String::from_slice(&env, "Invalid"),
                    amount: 0,
                    approved: false,
                    release_time: 0,
                },
            ],
        );
        let result = client.try_init_escrow(&depositor, &beneficiary, &milestones);
        assert_eq!(result, Err(Ok(TrustFlowError::InvalidAmount)));

        // Nothing must have moved or been recorded — including the
        // escrow counter, verified indirectly: the next successful escrow
        // still gets ID 1, proving this rejected attempt never advanced it.
        assert_eq!(balance(&env, &token_addr, &depositor), 1_000);
        let good_milestones = single_milestone(&env, 400);
        let escrow_id = client.init_escrow(&depositor, &beneficiary, &good_milestones);
        assert_eq!(escrow_id, 1);
    }

    #[test]
    fn test_init_escrow_rejects_sum_overflow() {
        let env = Env::default();
        env.mock_all_auths();

        let (client, _token_addr, _sac) = setup(&env, DEFAULT_SLASH_BPS);
        let depositor = Address::random(&env);
        let beneficiary = Address::random(&env);

        // Two milestones whose sum overflows i128.
        let milestones = Vec::from_array(
            &env,
            [
                Milestone {
                    label: String::from_slice(&env, "A"),
                    amount: i128::MAX,
                    approved: false,
                    release_time: 0,
                },
                Milestone {
                    label: String::from_slice(&env, "B"),
                    amount: i128::MAX,
                    approved: false,
                    release_time: 0,
                },
            ],
        );
        let result = client.try_init_escrow(&depositor, &beneficiary, &milestones);
        assert_eq!(result, Err(Ok(TrustFlowError::ArithmeticOverflow)));
    }

    #[test]
    fn test_init_escrow_rejects_insufficient_depositor_balance() {
        let env = Env::default();
        env.mock_all_auths();

        let (client, token_addr, sac) = setup(&env, DEFAULT_SLASH_BPS);
        let depositor = Address::random(&env);
        let beneficiary = Address::random(&env);
        mint(&sac, &depositor, 99); // less than the 100 the milestone requires

        let milestones = single_milestone(&env, 100);
        let result = client.try_init_escrow(&depositor, &beneficiary, &milestones);
        assert_eq!(result, Err(Ok(TrustFlowError::TokenTransferFailed)));

        // A graceful typed error, not a panic/trap — and no partial lock-up:
        // the depositor's balance is untouched and nothing was recorded.
        assert_eq!(balance(&env, &token_addr, &depositor), 99);
        assert_eq!(balance(&env, &token_addr, &client.address), 0);
        let good_milestones = single_milestone(&env, 99);
        let escrow_id = client.init_escrow(&depositor, &beneficiary, &good_milestones);
        assert_eq!(
            escrow_id, 1,
            "the failed attempt must not have advanced the escrow counter"
        );
    }

    #[test]
    fn test_init_escrow_rejects_while_paused() {
        let env = Env::default();
        env.mock_all_auths();

        let (client, token_addr, sac) = setup(&env, DEFAULT_SLASH_BPS);
        let admin: Address = env.as_contract(&client.address, || {
            env.storage().instance().get(&DataKey::Admin).unwrap()
        });
        let depositor = Address::random(&env);
        let beneficiary = Address::random(&env);
        mint(&sac, &depositor, 500);

        client.pause(&admin);

        let milestones = single_milestone(&env, 500);
        let result = client.try_init_escrow(&depositor, &beneficiary, &milestones);
        assert_eq!(result, Err(Ok(TrustFlowError::ContractPaused)));
        assert_eq!(balance(&env, &token_addr, &depositor), 500);
    }

    #[test]
    fn test_init_escrow_emits_event_with_correct_fields() {
        let env = Env::default();
        env.mock_all_auths();

        let (client, _token_addr, sac) = setup(&env, DEFAULT_SLASH_BPS);
        let depositor = Address::random(&env);
        let beneficiary = Address::random(&env);
        mint(&sac, &depositor, 750);

        let milestones = single_milestone(&env, 750);
        let escrow_id = client.init_escrow(&depositor, &beneficiary, &milestones);

        let (event_contract, event_topics, event_data) = env.events().all().last().unwrap();
        assert_eq!(event_contract, client.address);

        let expected_topics: soroban_sdk::Vec<soroban_sdk::Val> =
            (symbol_short!("escrow"), symbol_short!("init")).into_val(&env);
        assert_eq!(event_topics, expected_topics);

        let decoded = EscrowInitialized::try_from_val(&env, &event_data).unwrap();
        assert_eq!(decoded.escrow_id, escrow_id);
        assert_eq!(decoded.depositor, depositor);
        assert_eq!(decoded.beneficiary, beneficiary);
        assert_eq!(decoded.amount, 750);
    }

    #[test]
    fn test_init_escrow_snapshots_fee_config_at_creation_time() {
        let env = Env::default();
        env.mock_all_auths();

        let (client, _token_addr, sac) = setup(&env, DEFAULT_SLASH_BPS);
        let admin: Address = env.as_contract(&client.address, || {
            env.storage().instance().get(&DataKey::Admin).unwrap()
        });
        client.set_fee_bps(&admin, &250);
        let new_treasury = Address::random(&env);
        client.set_treasury(&admin, &new_treasury);

        let depositor = Address::random(&env);
        let beneficiary = Address::random(&env);
        mint(&sac, &depositor, 500);

        let milestones = single_milestone(&env, 500);
        let escrow_id = client.init_escrow(&depositor, &beneficiary, &milestones);

        let fee_config = read_escrow_fee_config(&env, &client.address, escrow_id);
        assert_eq!(fee_config.fee_bps, 250);
        assert_eq!(fee_config.treasury, new_treasury);
    }

    #[test]
    fn test_init_escrow_counter_increments_independently_across_calls() {
        let env = Env::default();
        env.mock_all_auths();

        let (client, _token_addr, sac) = setup(&env, DEFAULT_SLASH_BPS);
        let depositor_a = Address::random(&env);
        let beneficiary_a = Address::random(&env);
        let depositor_b = Address::random(&env);
        let beneficiary_b = Address::random(&env);
        mint(&sac, &depositor_a, 300);
        mint(&sac, &depositor_b, 700);

        let id_a = client.init_escrow(&depositor_a, &beneficiary_a, &single_milestone(&env, 300));
        let id_b = client.init_escrow(&depositor_b, &beneficiary_b, &single_milestone(&env, 700));

        assert_eq!(id_a, 1);
        assert_eq!(id_b, 2);

        // Each escrow's own record is independent — no cross-contamination.
        let escrow_a = read_escrow(&env, &client.address, id_a);
        let escrow_b = read_escrow(&env, &client.address, id_b);
        assert_eq!(escrow_a.depositor, depositor_a);
        assert_eq!(escrow_a.amount, 300);
        assert_eq!(escrow_b.depositor, depositor_b);
        assert_eq!(escrow_b.amount, 700);
    }

    #[test]
    fn test_init_escrow_counter_overflow_rejected() {
        let env = Env::default();
        env.mock_all_auths();

        let (client, token_addr, sac) = setup(&env, DEFAULT_SLASH_BPS);
        let depositor = Address::random(&env);
        let beneficiary = Address::random(&env);
        mint(&sac, &depositor, 500);

        // Force the counter to its maximum so the next increment overflows.
        env.as_contract(&client.address, || {
            env.storage()
                .instance()
                .set(&DataKey::EscrowCounter, &u64::MAX);
        });

        let milestones = single_milestone(&env, 500);
        let result = client.try_init_escrow(&depositor, &beneficiary, &milestones);
        assert_eq!(result, Err(Ok(TrustFlowError::ArithmeticOverflow)));

        // The counter overflow must be caught *before* any funds move —
        // otherwise a depositor's tokens would end up locked in the
        // contract with no escrow record ever created to reclaim them
        // against. (This ordering was a real bug this test caught: the ID
        // is now reserved before the token transfer, not after.)
        assert_eq!(balance(&env, &token_addr, &depositor), 500);
        assert_eq!(balance(&env, &token_addr, &client.address), 0);
    }

    #[test]
    fn test_create_escrow_counter_overflow_rejected_before_moving_funds() {
        // create_escrow shares init_escrow's counter/transfer ordering fix —
        // one regression test here to lock that in too, even though this
        // issue's primary focus is init_escrow's own coverage.
        let env = Env::default();
        env.mock_all_auths();

        let (client, token_addr, sac) = setup(&env, DEFAULT_SLASH_BPS);
        let depositor = Address::random(&env);
        let beneficiary = Address::random(&env);
        mint(&sac, &depositor, 500);

        env.as_contract(&client.address, || {
            env.storage()
                .instance()
                .set(&DataKey::EscrowCounter, &u64::MAX);
        });

        let result = client.try_create_escrow(&depositor, &beneficiary, &500);
        assert_eq!(result, Err(Ok(TrustFlowError::ArithmeticOverflow)));
        assert_eq!(balance(&env, &token_addr, &depositor), 500);
        assert_eq!(balance(&env, &token_addr, &client.address), 0);
    }

    #[test]
    fn test_create_escrow_rejects_insufficient_depositor_balance_gracefully() {
        // create_escrow shares init_escrow's try_token_transfer fix — one
        // regression test here too, confirming insufficient balance returns
        // a typed error instead of an uncaught panic.
        let env = Env::default();
        env.mock_all_auths();

        let (client, token_addr, sac) = setup(&env, DEFAULT_SLASH_BPS);
        let depositor = Address::random(&env);
        let beneficiary = Address::random(&env);
        mint(&sac, &depositor, 99);

        let result = client.try_create_escrow(&depositor, &beneficiary, &100);
        assert_eq!(result, Err(Ok(TrustFlowError::TokenTransferFailed)));
        assert_eq!(balance(&env, &token_addr, &depositor), 99);
    }

    #[test]
    fn test_init_escrow_stores_milestone_flags_exactly_as_given() {
        // Documents current (permissive) behavior: init_escrow trusts the
        // caller-supplied `approved`/`release_time` fields as-is rather
        // than resetting them. Not a judgment on whether that's ideal —
        // just locking in what the contract actually does today so a
        // future change to this is a deliberate, visible diff here.
        let env = Env::default();
        env.mock_all_auths();

        let (client, _token_addr, sac) = setup(&env, DEFAULT_SLASH_BPS);
        let depositor = Address::random(&env);
        let beneficiary = Address::random(&env);
        mint(&sac, &depositor, 500);

        let milestones = Vec::from_array(
            &env,
            [Milestone {
                label: String::from_slice(&env, "Pre-approved"),
                amount: 500,
                approved: true,
                release_time: 12_345,
            }],
        );
        let escrow_id = client.init_escrow(&depositor, &beneficiary, &milestones);

        let escrow = read_escrow(&env, &client.address, escrow_id);
        let stored = escrow.milestones.get(0).unwrap();
        assert!(stored.approved);
        assert_eq!(stored.release_time, 12_345);
    }

    // -----------------------------------------------------------------------
    // Maximum milestone duration constraint
    // -----------------------------------------------------------------------

    #[test]
    fn test_init_escrow_rejects_milestone_deadline_beyond_max_duration() {
        let env = Env::default();
        env.mock_all_auths();

        let (client, token_addr, sac) = setup(&env, DEFAULT_SLASH_BPS);
        let depositor = Address::random(&env);
        let beneficiary = Address::random(&env);
        mint(&sac, &depositor, 500);

        let now = env.ledger().sequence();
        let too_far = now.saturating_add(MAX_MILESTONE_DURATION_LEDGERS) + 1;
        let milestones = Vec::from_array(
            &env,
            [Milestone {
                label: String::from_slice(&env, "Too far out"),
                amount: 500,
                approved: false,
                release_time: too_far,
            }],
        );
        let result = client.try_init_escrow(&depositor, &beneficiary, &milestones);
        assert_eq!(result, Err(Ok(TrustFlowError::MilestoneDeadlineTooFar)));

        // Rejected — no funds may move.
        assert_eq!(balance(&env, &token_addr, &depositor), 500);
        assert_eq!(balance(&env, &token_addr, &client.address), 0);
    }

    #[test]
    fn test_init_escrow_accepts_milestone_deadline_exactly_at_max_duration() {
        let env = Env::default();
        env.mock_all_auths();

        let (client, token_addr, sac) = setup(&env, DEFAULT_SLASH_BPS);
        let depositor = Address::random(&env);
        let beneficiary = Address::random(&env);
        mint(&sac, &depositor, 500);

        let now = env.ledger().sequence();
        let exactly_at_cap = now.saturating_add(MAX_MILESTONE_DURATION_LEDGERS);
        let milestones = Vec::from_array(
            &env,
            [Milestone {
                label: String::from_slice(&env, "Right at the cap"),
                amount: 500,
                approved: false,
                release_time: exactly_at_cap,
            }],
        );
        let escrow_id = client.init_escrow(&depositor, &beneficiary, &milestones);

        assert_eq!(balance(&env, &token_addr, &client.address), 500);
        let escrow = read_escrow(&env, &client.address, escrow_id);
        assert_eq!(
            escrow.milestones.get(0).unwrap().release_time,
            exactly_at_cap
        );
    }

    #[test]
    fn test_init_escrow_rejects_any_milestone_exceeding_max_duration_in_mixed_list() {
        let env = Env::default();
        env.mock_all_auths();

        let (client, token_addr, sac) = setup(&env, DEFAULT_SLASH_BPS);
        let depositor = Address::random(&env);
        let beneficiary = Address::random(&env);
        mint(&sac, &depositor, 1_000);

        let now = env.ledger().sequence();
        let too_far = now.saturating_add(MAX_MILESTONE_DURATION_LEDGERS) + 1;
        // First milestone is within bounds; the second alone must still
        // cause the whole call to fail.
        let milestones = Vec::from_array(
            &env,
            [
                Milestone {
                    label: String::from_slice(&env, "Fine"),
                    amount: 400,
                    approved: false,
                    release_time: 0,
                },
                Milestone {
                    label: String::from_slice(&env, "Too far out"),
                    amount: 600,
                    approved: false,
                    release_time: too_far,
                },
            ],
        );
        let result = client.try_init_escrow(&depositor, &beneficiary, &milestones);
        assert_eq!(result, Err(Ok(TrustFlowError::MilestoneDeadlineTooFar)));
        assert_eq!(balance(&env, &token_addr, &depositor), 1_000);

        // The rejected attempt must not have advanced the escrow counter.
        let good_milestones = single_milestone(&env, 1_000);
        let escrow_id = client.init_escrow(&depositor, &beneficiary, &good_milestones);
        assert_eq!(escrow_id, 1);
    }

    #[test]
    fn test_init_escrow_max_duration_is_relative_to_current_ledger_not_zero() {
        // The cap is relative to *when init_escrow is called*, not hardcoded
        // against ledger 0: a deadline greater than `0 + MAX_DURATION`
        // (which a "relative to genesis" bug would reject) must still be
        // accepted once the ledger has actually advanced, since it's
        // exactly at the cap measured from *now*.
        //
        // The ledger is advanced by a small, safe amount here rather than
        // the full ~5-year span the cap itself represents — jumping that
        // far in one step would outrun the contract's own TTL bumps and
        // archive its instance storage, hard-aborting the test harness
        // (a limitation of jumping the test ledger directly, not a bug in
        // this feature).
        let env = Env::default();
        env.mock_all_auths();

        let (client, token_addr, sac) = setup(&env, DEFAULT_SLASH_BPS);
        let depositor = Address::random(&env);
        let beneficiary = Address::random(&env);
        mint(&sac, &depositor, 500);

        advance_ledger(&env, 1_000);
        let now = env.ledger().sequence();
        let release_time = now.saturating_add(MAX_MILESTONE_DURATION_LEDGERS);
        assert!(
            release_time > MAX_MILESTONE_DURATION_LEDGERS,
            "test setup must actually exercise a value a from-genesis cap would reject"
        );

        let milestones = Vec::from_array(
            &env,
            [Milestone {
                label: String::from_slice(&env, "M1"),
                amount: 500,
                approved: false,
                release_time,
            }],
        );
        let escrow_id = client.init_escrow(&depositor, &beneficiary, &milestones);
        assert_eq!(balance(&env, &token_addr, &client.address), 500);
        let escrow = read_escrow(&env, &client.address, escrow_id);
        assert_eq!(escrow.milestones.get(0).unwrap().release_time, release_time);
    }

    // -----------------------------------------------------------------------
    // Minimum juror stake requirement
    // -----------------------------------------------------------------------

    #[test]
    fn test_get_min_juror_stake_defaults_to_100() {
        let env = Env::default();
        env.mock_all_auths();
        let (client, _token_addr, _sac) = setup(&env, DEFAULT_SLASH_BPS);

        assert_eq!(client.get_min_juror_stake(), 100);
    }

    #[test]
    fn test_select_jury_excludes_juror_below_minimum_stake() {
        let env = Env::default();
        env.mock_all_auths();

        let (client, _token_addr, sac) = setup(&env, DEFAULT_SLASH_BPS);
        let depositor = Address::random(&env);
        let beneficiary = Address::random(&env);
        mint(&sac, &depositor, 500);

        let below_minimum = Address::random(&env);
        let above_minimum = Address::random(&env);
        mint(&sac, &below_minimum, 99);
        mint(&sac, &above_minimum, 200);
        client.stake(&below_minimum, &99);
        client.stake(&above_minimum, &200);

        let escrow_id = client.create_escrow(&depositor, &beneficiary, &500);
        client.accept_escrow(&escrow_id, &beneficiary);
        client.raise_dispute(&escrow_id, &depositor, &String::from_slice(&env, "test"));

        let jurors = client.get_dispute_jurors(&escrow_id);
        assert_eq!(jurors.len(), 1);
        assert!(jurors.contains(&above_minimum));
        assert!(!jurors.contains(&below_minimum));
    }

    #[test]
    fn test_select_jury_includes_juror_exactly_at_minimum_stake() {
        let env = Env::default();
        env.mock_all_auths();

        let (client, _token_addr, sac) = setup(&env, DEFAULT_SLASH_BPS);
        let depositor = Address::random(&env);
        let beneficiary = Address::random(&env);
        mint(&sac, &depositor, 500);

        let juror = Address::random(&env);
        mint(&sac, &juror, 100);
        client.stake(&juror, &100); // exactly the default minimum

        let escrow_id = client.create_escrow(&depositor, &beneficiary, &500);
        client.accept_escrow(&escrow_id, &beneficiary);
        client.raise_dispute(&escrow_id, &depositor, &String::from_slice(&env, "test"));

        assert!(client.get_dispute_jurors(&escrow_id).contains(&juror));
    }

    #[test]
    fn test_set_min_juror_stake_admin_only() {
        let env = Env::default();
        env.mock_all_auths();
        let (client, _token_addr, _sac) = setup(&env, DEFAULT_SLASH_BPS);

        let not_admin = Address::random(&env);
        let result = client.try_set_min_juror_stake(&not_admin, &500);
        assert_eq!(result, Err(Ok(TrustFlowError::Unauthorized)));
        assert_eq!(client.get_min_juror_stake(), 100); // unchanged
    }

    #[test]
    fn test_set_min_juror_stake_rejects_negative() {
        let env = Env::default();
        env.mock_all_auths();
        let (client, _token_addr, _sac) = setup(&env, DEFAULT_SLASH_BPS);
        let admin: Address = env.as_contract(&client.address, || {
            env.storage().instance().get(&DataKey::Admin).unwrap()
        });

        let result = client.try_set_min_juror_stake(&admin, &-1);
        assert_eq!(result, Err(Ok(TrustFlowError::InvalidAmount)));
    }

    #[test]
    fn test_set_min_juror_stake_changes_future_selection_eligibility() {
        let env = Env::default();
        env.mock_all_auths();

        let (client, _token_addr, sac) = setup(&env, DEFAULT_SLASH_BPS);
        let admin: Address = env.as_contract(&client.address, || {
            env.storage().instance().get(&DataKey::Admin).unwrap()
        });
        let depositor = Address::random(&env);
        let beneficiary = Address::random(&env);
        mint(&sac, &depositor, 1_000);

        let juror = Address::random(&env);
        mint(&sac, &juror, 50);
        client.stake(&juror, &50); // below the default 100 minimum

        let escrow_1 = client.create_escrow(&depositor, &beneficiary, &500);
        client.accept_escrow(&escrow_1, &beneficiary);
        client.raise_dispute(&escrow_1, &depositor, &String::from_slice(&env, "test"));
        assert!(
            !client.get_dispute_jurors(&escrow_1).contains(&juror),
            "ineligible under the default 100 minimum"
        );

        // Admin lowers the minimum below this juror's stake.
        client.set_min_juror_stake(&admin, &10);
        let escrow_2 = client.create_escrow(&depositor, &beneficiary, &500);
        client.accept_escrow(&escrow_2, &beneficiary);
        client.raise_dispute(&escrow_2, &depositor, &String::from_slice(&env, "test"));
        assert!(
            client.get_dispute_jurors(&escrow_2).contains(&juror),
            "eligible once the minimum is lowered below their stake"
        );
    }

    #[test]
    fn test_set_min_juror_stake_zero_disables_requirement() {
        let env = Env::default();
        env.mock_all_auths();

        let (client, _token_addr, sac) = setup(&env, DEFAULT_SLASH_BPS);
        let admin: Address = env.as_contract(&client.address, || {
            env.storage().instance().get(&DataKey::Admin).unwrap()
        });
        client.set_min_juror_stake(&admin, &0);

        let depositor = Address::random(&env);
        let beneficiary = Address::random(&env);
        mint(&sac, &depositor, 500);

        let juror = Address::random(&env);
        mint(&sac, &juror, 1);
        client.stake(&juror, &1);

        let escrow_id = client.create_escrow(&depositor, &beneficiary, &500);
        client.accept_escrow(&escrow_id, &beneficiary);
        client.raise_dispute(&escrow_id, &depositor, &String::from_slice(&env, "test"));
        assert!(client.get_dispute_jurors(&escrow_id).contains(&juror));
    }

    // -----------------------------------------------------------------------
    // Dispute quorum requirement
    // -----------------------------------------------------------------------

    /// Stakes `n` jurors with enough stake to clear the default minimum,
    /// so a dispute's panel ends up with exactly `min(n, JUROR_PANEL_SIZE)`
    /// members. Returns them in staking order.
    fn stake_n_jurors(
        env: &Env,
        client: &TrustFlowClient,
        sac: &token::StellarAssetClient,
        n: u32,
    ) -> std::vec::Vec<Address> {
        let mut jurors = std::vec::Vec::new();
        for _ in 0..n {
            let j = Address::random(env);
            mint(sac, &j, 1_000);
            client.stake(&j, &1_000);
            jurors.push(j);
        }
        jurors
    }

    fn decode_dispute_resolved(env: &Env, client: &TrustFlowClient) -> DisputeResolved {
        let (event_contract, _, event_data) = env.events().all().last().unwrap();
        assert_eq!(event_contract, client.address);
        DisputeResolved::try_from_val(env, &event_data).unwrap()
    }

    #[test]
    fn test_raise_dispute_snapshots_quorum_bps() {
        let env = Env::default();
        env.mock_all_auths();
        let (client, _token_addr, sac) = setup(&env, DEFAULT_SLASH_BPS);
        let depositor = Address::random(&env);
        let beneficiary = Address::random(&env);
        mint(&sac, &depositor, 500);

        let escrow_id = client.create_escrow(&depositor, &beneficiary, &500);
        client.accept_escrow(&escrow_id, &beneficiary);
        client.raise_dispute(&escrow_id, &depositor, &String::from_slice(&env, "test"));

        let dispute = read_dispute(&env, &client.address, escrow_id);
        assert_eq!(dispute.quorum_bps, DEFAULT_QUORUM_BPS);
        assert_eq!(client.get_quorum_bps(), DEFAULT_QUORUM_BPS);
    }

    #[test]
    fn test_set_quorum_bps_admin_only() {
        let env = Env::default();
        env.mock_all_auths();
        let (client, _token_addr, _sac) = setup(&env, DEFAULT_SLASH_BPS);

        let not_admin = Address::random(&env);
        let result = client.try_set_quorum_bps(&not_admin, &7_000);
        assert_eq!(result, Err(Ok(TrustFlowError::Unauthorized)));
        assert_eq!(client.get_quorum_bps(), DEFAULT_QUORUM_BPS);
    }

    #[test]
    fn test_set_quorum_bps_rejects_over_100_percent() {
        let env = Env::default();
        env.mock_all_auths();
        let (client, _token_addr, _sac) = setup(&env, DEFAULT_SLASH_BPS);
        let admin: Address = env.as_contract(&client.address, || {
            env.storage().instance().get(&DataKey::Admin).unwrap()
        });

        let result = client.try_set_quorum_bps(&admin, &10_001);
        assert_eq!(result, Err(Ok(TrustFlowError::InvalidAmount)));
    }

    #[test]
    fn test_set_quorum_bps_does_not_affect_already_raised_disputes() {
        let env = Env::default();
        env.mock_all_auths();
        let (client, _token_addr, sac) = setup(&env, DEFAULT_SLASH_BPS);
        let admin: Address = env.as_contract(&client.address, || {
            env.storage().instance().get(&DataKey::Admin).unwrap()
        });
        let depositor = Address::random(&env);
        let beneficiary = Address::random(&env);
        mint(&sac, &depositor, 500);

        // 3 jurors -> panel of 3. Default 50% quorum needs 2 votes.
        let jurors = stake_n_jurors(&env, &client, &sac, 3);
        let escrow_id = client.create_escrow(&depositor, &beneficiary, &500);
        client.accept_escrow(&escrow_id, &beneficiary);
        client.raise_dispute(&escrow_id, &depositor, &String::from_slice(&env, "test"));

        // Admin raises the *global* quorum to 100% after the dispute was
        // already raised -- must not retroactively apply to it.
        client.set_quorum_bps(&admin, &10_000);

        let salt = test_salt(&env);
        let commitment = hash_vote(&env, true, &salt);
        client.commit_vote(&escrow_id, &jurors[0], &commitment);
        client.commit_vote(&escrow_id, &jurors[1], &commitment);
        advance_ledger(&env, COMMIT_WINDOW_LEDGERS);
        client.reveal_vote(&escrow_id, &jurors[0], &true, &salt);
        client.reveal_vote(&escrow_id, &jurors[1], &true, &salt);
        advance_ledger(&env, REVEAL_WINDOW_LEDGERS);

        // 2 of 3 votes clears the *snapshotted* 50% quorum even though the
        // live global default is now 100%.
        client.resolve_dispute(&escrow_id);
        let resolved = decode_dispute_resolved(&env, &client);
        assert!(resolved.quorum_met);
    }

    #[test]
    fn test_resolve_dispute_sub_quorum_falls_back_to_depositor_ruling_without_slashing() {
        let env = Env::default();
        env.mock_all_auths();
        let (client, _token_addr, sac) = setup(&env, DEFAULT_SLASH_BPS);
        let depositor = Address::random(&env);
        let beneficiary = Address::random(&env);
        mint(&sac, &depositor, 500);

        // 7 jurors -> full panel of 7; default 50% quorum needs 4 votes.
        let jurors = stake_n_jurors(&env, &client, &sac, 7);
        let escrow_id = client.create_escrow(&depositor, &beneficiary, &500);
        client.accept_escrow(&escrow_id, &beneficiary);
        client.raise_dispute(&escrow_id, &depositor, &String::from_slice(&env, "test"));

        // Only 1 of 7 panel members ever votes -- and votes *against* the
        // depositor, to prove the fallback ruling isn't just echoing
        // whatever that lone vote happened to be.
        let salt = test_salt(&env);
        let commitment = hash_vote(&env, false, &salt);
        client.commit_vote(&escrow_id, &jurors[0], &commitment);
        advance_ledger(&env, COMMIT_WINDOW_LEDGERS);
        client.reveal_vote(&escrow_id, &jurors[0], &false, &salt);
        advance_ledger(&env, REVEAL_WINDOW_LEDGERS);

        let ruling = client.resolve_dispute(&escrow_id);
        assert!(
            ruling,
            "sub-quorum must default to favouring the depositor, not the lone dissenting vote"
        );

        let resolved = decode_dispute_resolved(&env, &client);
        assert!(!resolved.quorum_met);
        assert_eq!(resolved.votes_for_beneficiary, 1);

        // Nobody is slashed when quorum wasn't met -- including the one
        // juror whose vote disagreed with the fallback ruling.
        for j in &jurors {
            assert_eq!(client.get_slash_count(j), 0);
        }
    }

    #[test]
    fn test_resolve_dispute_quorum_met_still_tallies_and_slashes_normally() {
        let env = Env::default();
        env.mock_all_auths();
        let (client, token_addr, sac) = setup(&env, DEFAULT_SLASH_BPS);
        let depositor = Address::random(&env);
        let beneficiary = Address::random(&env);
        mint(&sac, &depositor, 500);

        // 3 jurors -> panel of 3; all 3 vote, well above 50% quorum. Two
        // vote for the depositor, one (minority) against.
        let jurors = stake_n_jurors(&env, &client, &sac, 3);
        let escrow_id = client.create_escrow(&depositor, &beneficiary, &500);
        client.accept_escrow(&escrow_id, &beneficiary);
        client.raise_dispute(&escrow_id, &depositor, &String::from_slice(&env, "test"));

        let salt = test_salt(&env);
        let for_dep = hash_vote(&env, true, &salt);
        let for_ben = hash_vote(&env, false, &salt);
        client.commit_vote(&escrow_id, &jurors[0], &for_dep);
        client.commit_vote(&escrow_id, &jurors[1], &for_dep);
        client.commit_vote(&escrow_id, &jurors[2], &for_ben);
        advance_ledger(&env, COMMIT_WINDOW_LEDGERS);
        client.reveal_vote(&escrow_id, &jurors[0], &true, &salt);
        client.reveal_vote(&escrow_id, &jurors[1], &true, &salt);
        client.reveal_vote(&escrow_id, &jurors[2], &false, &salt);
        advance_ledger(&env, REVEAL_WINDOW_LEDGERS);

        let ruling = client.resolve_dispute(&escrow_id);
        assert!(ruling);

        let resolved = decode_dispute_resolved(&env, &client);
        assert!(resolved.quorum_met);
        assert_eq!(resolved.votes_for_depositor, 2);
        assert_eq!(resolved.votes_for_beneficiary, 1);

        // Real tally met quorum -- the minority voter IS slashed.
        assert_eq!(client.get_slash_count(&jurors[2]), 1);
        assert_eq!(balance(&env, &token_addr, &depositor), 500);
    }

    #[test]
    fn test_single_juror_early_resolution_exploit_closed() {
        // Regression test for the exact scenario described in the issue:
        // a single (possibly colluding) juror reveals a vote and the
        // caller resolves immediately once the deadline passes, trusting
        // that one vote as a majority. The deadline itself already can't
        // be skipped (RevealPhaseNotEnded gates this unconditionally) --
        // this test proves the *quorum* half of the fix: even once the
        // deadline legitimately passes, that lone vote no longer
        // "trivially wins" as a trusted ruling.
        let env = Env::default();
        env.mock_all_auths();
        let (client, _token_addr, sac) = setup(&env, DEFAULT_SLASH_BPS);
        let depositor = Address::random(&env);
        let beneficiary = Address::random(&env);
        mint(&sac, &depositor, 1_000);

        let jurors = stake_n_jurors(&env, &client, &sac, 7);
        let colluding_juror = &jurors[0];

        let escrow_id = client.create_escrow(&depositor, &beneficiary, &1_000);
        client.accept_escrow(&escrow_id, &beneficiary);
        client.raise_dispute(&escrow_id, &depositor, &String::from_slice(&env, "test"));

        // The colluding juror votes for the beneficiary (say, the side
        // they're colluding with) and nobody else participates at all.
        let salt = test_salt(&env);
        let commitment = hash_vote(&env, false, &salt);
        client.commit_vote(&escrow_id, colluding_juror, &commitment);
        advance_ledger(&env, COMMIT_WINDOW_LEDGERS);
        client.reveal_vote(&escrow_id, colluding_juror, &false, &salt);
        advance_ledger(&env, REVEAL_WINDOW_LEDGERS);

        // Resolution succeeds (the dispute isn't stuck forever) but does
        // NOT hand the colluding juror's preferred side a win -- it falls
        // back to favouring the depositor instead of trusting 1 vote.
        let ruling = client.resolve_dispute(&escrow_id);
        assert!(
            ruling,
            "a single juror's vote must not trivially decide the dispute"
        );
        assert_eq!(client.get_slash_count(colluding_juror), 0);
    }

    // -----------------------------------------------------------------------
    // accept_escrow / cancel_escrow
    // -----------------------------------------------------------------------

    #[test]
    fn test_create_escrow_starts_pending_acceptance() {
        let env = Env::default();
        env.mock_all_auths();

        let (client, _token_addr, sac) = setup(&env, DEFAULT_SLASH_BPS);
        let depositor = Address::random(&env);
        let beneficiary = Address::random(&env);
        mint(&sac, &depositor, 500);

        let escrow_id = client.create_escrow(&depositor, &beneficiary, &500);
        let escrow = read_escrow(&env, &client.address, escrow_id);
        assert_eq!(escrow.status, EscrowStatus::PendingAcceptance);
    }

    #[test]
    fn test_accept_escrow_moves_to_active() {
        let env = Env::default();
        env.mock_all_auths();

        let (client, _token_addr, sac) = setup(&env, DEFAULT_SLASH_BPS);
        let depositor = Address::random(&env);
        let beneficiary = Address::random(&env);
        mint(&sac, &depositor, 500);

        let escrow_id = client.create_escrow(&depositor, &beneficiary, &500);
        client.accept_escrow(&escrow_id, &beneficiary);

        let escrow = read_escrow(&env, &client.address, escrow_id);
        assert_eq!(escrow.status, EscrowStatus::Active);
    }

    #[test]
    fn test_accept_escrow_emits_event_with_correct_fields() {
        let env = Env::default();
        env.mock_all_auths();

        let (client, _token_addr, sac) = setup(&env, DEFAULT_SLASH_BPS);
        let depositor = Address::random(&env);
        let beneficiary = Address::random(&env);
        mint(&sac, &depositor, 500);

        let escrow_id = client.create_escrow(&depositor, &beneficiary, &500);
        client.accept_escrow(&escrow_id, &beneficiary);

        let (event_contract, event_topics, event_data) = env.events().all().last().unwrap();
        assert_eq!(event_contract, client.address);

        let expected_topics: soroban_sdk::Vec<soroban_sdk::Val> =
            (symbol_short!("escrow"), symbol_short!("accept")).into_val(&env);
        assert_eq!(event_topics, expected_topics);

        let decoded = EscrowAccepted::try_from_val(&env, &event_data).unwrap();
        assert_eq!(decoded.escrow_id, escrow_id);
        assert_eq!(decoded.beneficiary, beneficiary);
    }

    #[test]
    fn test_accept_escrow_rejects_non_beneficiary_caller() {
        let env = Env::default();
        env.mock_all_auths();

        let (client, _token_addr, sac) = setup(&env, DEFAULT_SLASH_BPS);
        let depositor = Address::random(&env);
        let beneficiary = Address::random(&env);
        mint(&sac, &depositor, 500);

        let escrow_id = client.create_escrow(&depositor, &beneficiary, &500);

        // Not even the depositor may accept on the beneficiary's behalf.
        let result = client.try_accept_escrow(&escrow_id, &depositor);
        assert_eq!(result, Err(Ok(TrustFlowError::Unauthorized)));
    }

    #[test]
    fn test_accept_escrow_rejects_already_accepted() {
        let env = Env::default();
        env.mock_all_auths();

        let (client, _token_addr, sac) = setup(&env, DEFAULT_SLASH_BPS);
        let depositor = Address::random(&env);
        let beneficiary = Address::random(&env);
        mint(&sac, &depositor, 500);

        let escrow_id = client.create_escrow(&depositor, &beneficiary, &500);
        client.accept_escrow(&escrow_id, &beneficiary);

        let result = client.try_accept_escrow(&escrow_id, &beneficiary);
        assert_eq!(result, Err(Ok(TrustFlowError::InvalidState)));
    }

    #[test]
    fn test_accept_escrow_rejects_nonexistent_escrow() {
        let env = Env::default();
        env.mock_all_auths();

        let (client, ..) = setup(&env, DEFAULT_SLASH_BPS);
        let beneficiary = Address::random(&env);

        let result = client.try_accept_escrow(&999, &beneficiary);
        assert_eq!(result, Err(Ok(TrustFlowError::EscrowNotFound)));
    }

    #[test]
    fn test_cancel_escrow_refunds_depositor_in_full() {
        let env = Env::default();
        env.mock_all_auths();

        let (client, token_addr, sac) = setup(&env, DEFAULT_SLASH_BPS);
        let depositor = Address::random(&env);
        let beneficiary = Address::random(&env);
        mint(&sac, &depositor, 500);

        let escrow_id = client.create_escrow(&depositor, &beneficiary, &500);
        assert_eq!(balance(&env, &token_addr, &depositor), 0);
        assert_eq!(balance(&env, &token_addr, &client.address), 500);

        client.cancel_escrow(&escrow_id, &depositor);

        assert_eq!(balance(&env, &token_addr, &depositor), 500);
        assert_eq!(balance(&env, &token_addr, &client.address), 0);

        let escrow = read_escrow(&env, &client.address, escrow_id);
        assert_eq!(escrow.status, EscrowStatus::Cancelled);
    }

    #[test]
    fn test_cancel_escrow_refunds_full_locked_amount_across_milestones() {
        let env = Env::default();
        env.mock_all_auths();

        let (client, token_addr, sac) = setup(&env, DEFAULT_SLASH_BPS);
        let depositor = Address::random(&env);
        let beneficiary = Address::random(&env);
        mint(&sac, &depositor, 1_000);

        let milestones = Vec::from_array(
            &env,
            [
                Milestone {
                    label: String::from_slice(&env, "M1"),
                    amount: 400,
                    approved: false,
                    release_time: 0,
                },
                Milestone {
                    label: String::from_slice(&env, "M2"),
                    amount: 600,
                    approved: false,
                    release_time: 0,
                },
            ],
        );
        let escrow_id = client.init_escrow(&depositor, &beneficiary, &milestones);

        client.cancel_escrow(&escrow_id, &depositor);

        assert_eq!(balance(&env, &token_addr, &depositor), 1_000);
        assert_eq!(balance(&env, &token_addr, &client.address), 0);
    }

    #[test]
    fn test_cancel_escrow_emits_event_with_correct_fields() {
        let env = Env::default();
        env.mock_all_auths();

        let (client, _token_addr, sac) = setup(&env, DEFAULT_SLASH_BPS);
        let depositor = Address::random(&env);
        let beneficiary = Address::random(&env);
        mint(&sac, &depositor, 500);

        let escrow_id = client.create_escrow(&depositor, &beneficiary, &500);
        client.cancel_escrow(&escrow_id, &depositor);

        let (event_contract, event_topics, event_data) = env.events().all().last().unwrap();
        assert_eq!(event_contract, client.address);

        let expected_topics: soroban_sdk::Vec<soroban_sdk::Val> =
            (symbol_short!("escrow"), symbol_short!("cancel")).into_val(&env);
        assert_eq!(event_topics, expected_topics);

        let decoded = EscrowCancelled::try_from_val(&env, &event_data).unwrap();
        assert_eq!(decoded.escrow_id, escrow_id);
        assert_eq!(decoded.depositor, depositor);
        assert_eq!(decoded.amount_refunded, 500);
    }

    #[test]
    fn test_cancel_escrow_rejects_non_depositor_caller() {
        let env = Env::default();
        env.mock_all_auths();

        let (client, _token_addr, sac) = setup(&env, DEFAULT_SLASH_BPS);
        let depositor = Address::random(&env);
        let beneficiary = Address::random(&env);
        mint(&sac, &depositor, 500);

        let escrow_id = client.create_escrow(&depositor, &beneficiary, &500);

        // Not even the beneficiary may cancel on the depositor's behalf.
        let result = client.try_cancel_escrow(&escrow_id, &beneficiary);
        assert_eq!(result, Err(Ok(TrustFlowError::Unauthorized)));
    }

    #[test]
    fn test_cancel_escrow_rejects_once_accepted() {
        let env = Env::default();
        env.mock_all_auths();

        let (client, token_addr, sac) = setup(&env, DEFAULT_SLASH_BPS);
        let depositor = Address::random(&env);
        let beneficiary = Address::random(&env);
        mint(&sac, &depositor, 500);

        let escrow_id = client.create_escrow(&depositor, &beneficiary, &500);
        client.accept_escrow(&escrow_id, &beneficiary);

        let result = client.try_cancel_escrow(&escrow_id, &depositor);
        assert_eq!(result, Err(Ok(TrustFlowError::InvalidState)));

        // Funds remain locked in the contract, not refunded.
        assert_eq!(balance(&env, &token_addr, &depositor), 0);
        assert_eq!(balance(&env, &token_addr, &client.address), 500);
    }

    #[test]
    fn test_cancel_escrow_rejects_double_cancel() {
        let env = Env::default();
        env.mock_all_auths();

        let (client, _token_addr, sac) = setup(&env, DEFAULT_SLASH_BPS);
        let depositor = Address::random(&env);
        let beneficiary = Address::random(&env);
        mint(&sac, &depositor, 500);

        let escrow_id = client.create_escrow(&depositor, &beneficiary, &500);
        client.cancel_escrow(&escrow_id, &depositor);

        let result = client.try_cancel_escrow(&escrow_id, &depositor);
        assert_eq!(result, Err(Ok(TrustFlowError::InvalidState)));
    }

    #[test]
    fn test_cancel_escrow_rejects_nonexistent_escrow() {
        let env = Env::default();
        env.mock_all_auths();

        let (client, ..) = setup(&env, DEFAULT_SLASH_BPS);
        let depositor = Address::random(&env);

        let result = client.try_cancel_escrow(&999, &depositor);
        assert_eq!(result, Err(Ok(TrustFlowError::EscrowNotFound)));
    }

    #[test]
    fn test_cancel_escrow_rejects_while_paused() {
        let env = Env::default();
        env.mock_all_auths();

        let (client, _token_addr, sac) = setup(&env, DEFAULT_SLASH_BPS);
        let admin: Address = env.as_contract(&client.address, || {
            env.storage().instance().get(&DataKey::Admin).unwrap()
        });
        let depositor = Address::random(&env);
        let beneficiary = Address::random(&env);
        mint(&sac, &depositor, 500);

        let escrow_id = client.create_escrow(&depositor, &beneficiary, &500);
        client.pause(&admin);

        let result = client.try_cancel_escrow(&escrow_id, &depositor);
        assert_eq!(result, Err(Ok(TrustFlowError::ContractPaused)));
    }

    #[test]
    fn test_pending_acceptance_escrow_rejects_release_and_dispute() {
        let env = Env::default();
        env.mock_all_auths();

        let (client, _token_addr, sac) = setup(&env, DEFAULT_SLASH_BPS);
        let depositor = Address::random(&env);
        let beneficiary = Address::random(&env);
        mint(&sac, &depositor, 500);

        // Not yet accepted by the beneficiary.
        let escrow_id = client.create_escrow(&depositor, &beneficiary, &500);

        let release_result =
            client.try_release_milestone_tranche(&escrow_id, &0u32, &500, &depositor);
        assert_eq!(release_result, Err(Ok(TrustFlowError::InvalidState)));

        let dispute_result =
            client.try_raise_dispute(&escrow_id, &depositor, &String::from_slice(&env, "test"));
        assert_eq!(dispute_result, Err(Ok(TrustFlowError::InvalidState)));
    }
}
