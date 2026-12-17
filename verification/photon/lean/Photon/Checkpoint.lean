import Photon.Model
import Photon.Ingestion
import Photon.History
import Photon.Pagination

/-!
# Wallet Synchronization & Checkpoint Safety

Formalizes wallet synchronization against Photon:
- Fixed-snapshot uncapped scan followed by resume (`filters.slot.gt = context.slot`)
  after append-only ordered ingestion.
- Safe empty-result checkpoint advancement.
- Explicit non-safety of resuming from `context.slot` after a capped scan
  (`lt` or `lte`), and after introducing newly discovered tags.
- Concurrent-ingestion pagination safety: when new blocks arrive strictly above
  `context.slot` between consecutive page requests of a single scan.
-/

namespace Photon

/-- Append-only ordered extension of committed state: `cs₂` has the same
`knownTrees` and its blocks are `cs₁.blocks ++ extra` where every block in
`extra` has `slot` strictly greater than every block in `cs₁.blocks`, and
no retroactive registration alters `resolveRingProgramId` for events already
in `cs₁` (which holds whenever rings register before transacting, as enforced
on-chain by SPP). -/
def AppendOnlyExtension (cs₁ cs₂ : CommittedState) : Prop :=
  cs₁.knownTrees = cs₂.knownTrees ∧
  ∃ extra : List IndexedBlock,
    cs₂.blocks = cs₁.blocks ++ extra ∧
    (∀ b₁ ∈ cs₁.blocks, ∀ b₂ ∈ extra, b₁.slot < b₂.slot) ∧
    (∀ tx ∈ allCommittedTxs cs₁, ∀ e ∈ tx.events,
      resolveRingProgramId cs₁ e.ringConfig = resolveRingProgramId cs₂ e.ringConfig)

/-- Two-phase wallet sync for `getShieldedTransactionsByTags`:
1. Phase 1: run an uncapped scan on `cs₁` to completion (`paginationToken = none`),
   recording `checkpoint = c₁`.
2. Phase 2: after `cs₁` extends to `cs₂`, run a resume scan on `cs₂` with
   `filters = afterSlot c₁` to completion. -/
def twoPhaseTagSync
    (cs₁ cs₂ : CommittedState) (tags : List Hash32) (rf : Option RingFilter)
    (limit : Nat) (c₁ : Slot) : List TransactionEventsView :=
  let r₁ := collectAllPages txEventsPos (canonicalByTags cs₁ tags rf {}) limit none
  let r₂ := collectAllPages txEventsPos
              (canonicalByTags cs₂ tags rf (SlotFilter.afterSlot c₁)) limit none
  r₁ ++ r₂

/-- Two-phase wallet sync for `getShieldedTransactionsByNullifiers`. -/
def twoPhaseNullifierSync
    (cs₁ cs₂ : CommittedState) (nullifiers : List Hash32)
    (limit : Nat) (c₁ : Slot) : List TransactionEventsView :=
  let r₁ := collectAllPages txEventsPos (canonicalByNullifiers cs₁ nullifiers {}) limit none
  let r₂ := collectAllPages txEventsPos
              (canonicalByNullifiers cs₂ nullifiers (SlotFilter.afterSlot c₁)) limit none
  r₁ ++ r₂

/-- Two-phase wallet sync for `getEncryptedUtxosByTags`. -/
def twoPhaseEncryptedUtxoSync
    (cs₁ cs₂ : CommittedState) (tags : List Hash32) (rf : Option RingFilter)
    (limit : Nat) (c₁ : Slot) : List TransactionOutputsView :=
  let r₁ := collectAllPages txOutputsPos (canonicalEncryptedUtxos cs₁ tags rf {}) limit none
  let r₂ := collectAllPages txOutputsPos
              (canonicalEncryptedUtxos cs₂ tags rf (SlotFilter.afterSlot c₁)) limit none
  r₁ ++ r₂

/-- Concurrent-ingestion two-step pagination:
Page 1 is read from snapshot `cs₁` (returning `page₁` and `tok₁`).
Before Page 2, new blocks arrive strictly above `cs₁`'s context slot,
producing `cs₂`. Remaining pages are read from `cs₂` starting at `tok₁`. -/
def concurrentSplitTagScan
    (cs₁ cs₂ : CommittedState) (tags : List Hash32) (rf : Option RingFilter)
    (limit : Nat) : List TransactionEventsView :=
  let (page₁, tok₁) := paginate txEventsPos (canonicalByTags cs₁ tags rf {}) none limit
  match tok₁ with
  | none => page₁
  | some t =>
      page₁ ++ collectAllPages txEventsPos (canonicalByTags cs₂ tags rf {}) limit (some t)

end Photon
