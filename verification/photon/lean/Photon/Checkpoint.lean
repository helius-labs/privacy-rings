import Photon.Model
import Photon.Ingestion
import Photon.History
import Photon.Pagination

/-!
# Wallet Synchronization & Checkpoint Safety (Actual Request-Response Protocol)

Formalizes the ACTUAL wallet request-response synchronization loop against
Photon's query evaluators (`evalQueryByTags`, `evalQueryByNullifiers`,
`evalQueryEncryptedUtxos`):
1. Phase 1 invokes the real paginated query evaluator on `cs₁`, running full
   request validation, context freshness, lower-history checks, and SQL `i64`
   bound checks on every page, and extracts the checkpoint `lastCtx₁.slot`
   directly from the final successful page's `context`.
2. Phase 2 constructs the resume request with `slotFilter := afterSlot lastCtx₁.slot`
   and runs the real paginated query evaluator on `cs₂` (again checking request
   validation, `contextFloor`, `ensure_resume_indexed`, and SQL bounds).
3. Returns `.ok (r₁ ++ r₂)` iff both phases succeed.

Also models concurrent-ingestion multi-page scanning (`walletConcurrentSplitTagScan`)
invoking `evalQueryByTags` for Page 1 on `cs₁` and resuming from the returned
`page₁.paginationToken` via `collectPagesByTagsWithCtx` on `cs₂`.
-/

namespace Photon

/-- Append-only ordered extension of committed state: `cs₂` preserves
`knownTrees` and extends `cs₁.blocks` strictly above every slot in `cs₁.blocks`,
without retroactively altering `resolveRingProgramId` for events already
committed in `cs₁`. -/
def AppendOnlyExtension (cs₁ cs₂ : CommittedState) : Prop :=
  cs₁.knownTrees = cs₂.knownTrees ∧
  ∃ extra : List IndexedBlock,
    cs₂.blocks = cs₁.blocks ++ extra ∧
    (∀ b₁ ∈ cs₁.blocks, ∀ b₂ ∈ extra, b₁.slot < b₂.slot) ∧
    (∀ tx ∈ allCommittedTxs cs₁, ∀ e ∈ tx.events,
      resolveRingProgramId cs₁ e.ringConfig = resolveRingProgramId cs₂ e.ringConfig)

/-- Real wallet two-phase tag synchronization invoking `evalQueryByTags` end-to-end:
runs Phase 1 on `cs₁` to completion, extracts `checkpoint := lastCtx₁.slot`
from the final successful response, builds the resume request
`{ req₁ with slotFilter := afterSlot checkpoint, paginationToken := none }`,
and runs Phase 2 on `cs₂` to completion. -/
def walletTwoPhaseTagSync (cs₁ cs₂ : CommittedState) (req₁ : TagsQuery) :
    QueryResult (List TransactionEventsView) :=
  match collectPagesByTagsWithCtx cs₁ req₁ none with
  | .err e => .err e
  | .ok (r₁, lastCtx₁) =>
      let req₂ : TagsQuery :=
        { req₁ with
          slotFilter := SlotFilter.afterSlot lastCtx₁.slot
          paginationToken := none
          rawPaginationToken := none
          minContextSlot := none }
      match collectPagesByTagsWithCtx cs₂ req₂ none with
      | .err e => .err e
      | .ok (r₂, _) => .ok (r₁ ++ r₂)

/-- Real wallet two-phase nullifier synchronization invoking `evalQueryByNullifiers`. -/
def walletTwoPhaseNullifierSync (cs₁ cs₂ : CommittedState) (req₁ : NullifiersQuery) :
    QueryResult (List TransactionEventsView) :=
  match collectPagesByNullifiersWithCtx cs₁ req₁ none with
  | .err e => .err e
  | .ok (r₁, lastCtx₁) =>
      let req₂ : NullifiersQuery :=
        { req₁ with
          slotFilter := SlotFilter.afterSlot lastCtx₁.slot
          paginationToken := none
          rawPaginationToken := none
          minContextSlot := none }
      match collectPagesByNullifiersWithCtx cs₂ req₂ none with
      | .err e => .err e
      | .ok (r₂, _) => .ok (r₁ ++ r₂)

/-- Real wallet two-phase encrypted-UTXO synchronization invoking `evalQueryEncryptedUtxos`. -/
def walletTwoPhaseEncryptedUtxoSync (cs₁ cs₂ : CommittedState) (req₁ : TagsQuery) :
    QueryResult (List TransactionOutputsView) :=
  match collectPagesEncryptedUtxosWithCtx cs₁ req₁ none with
  | .err e => .err e
  | .ok (r₁, lastCtx₁) =>
      let req₂ : TagsQuery :=
        { req₁ with
          slotFilter := SlotFilter.afterSlot lastCtx₁.slot
          paginationToken := none
          rawPaginationToken := none
          minContextSlot := none }
      match collectPagesEncryptedUtxosWithCtx cs₂ req₂ none with
      | .err e => .err e
      | .ok (r₂, _) => .ok (r₁ ++ r₂)

/-- Real wallet concurrent split-scan: Page 1 executes `evalQueryByTags` on `cs₁`;
if a continuation token `tok₁` is returned, new blocks arrive producing `cs₂`
and the wallet finishes via `collectPagesByTagsWithCtx cs₂` from `some tok₁`. -/
def walletConcurrentSplitTagScan (cs₁ cs₂ : CommittedState) (req₁ : TagsQuery) :
    QueryResult (List TransactionEventsView) :=
  match evalQueryByTags cs₁ { req₁ with paginationToken := none, rawPaginationToken := none } with
  | .err e => .err e
  | .ok page₁ =>
      match page₁.paginationToken with
      | none => .ok page₁.data
      | some tok₁ =>
          match collectPagesByTagsWithCtx cs₂ { req₁ with minContextSlot := none } (some tok₁) with
          | .err e => .err e
          | .ok (rest, _) => .ok (page₁.data ++ rest)

end Photon
