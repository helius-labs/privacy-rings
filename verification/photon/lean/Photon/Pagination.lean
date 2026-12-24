import Photon.Model
import Photon.Ingestion
import Photon.History

/-!
# Pagination Semantics & Evaluator-Coupled Multi-Page Execution

Defines:
- Pure page slicing (`paginate`).
- Complete query evaluators (`evalQueryByTags`, `evalQueryByNullifiers`,
  `evalQueryEncryptedUtxos`, `observeAction`) — the exact functions invoked by
  `photon-validator`.
- **Evaluator-coupled multi-page collectors** (`collectPagesByTagsWithCtx`,
  `collectPagesByNullifiersWithCtx`, `collectPagesEncryptedUtxosWithCtx`) that
  repeatedly invoke the actual query evaluators (`evalQueryByTags`,
  `evalQueryByNullifiers`, `evalQueryEncryptedUtxos`) and follow the returned
  `page.paginationToken` until `none` (fixing Finding #1: Theorem 1 cannot pass
  if `evalQuery*` stops emitting continuation tokens).
-/

namespace Photon

/-! ## Positioning Helpers -/

def txEventsPos (v : TransactionEventsView) : TxPos :=
  { slot := v.slot, signature := v.signature }

def txOutputsPos (v : TransactionOutputsView) : TxPos :=
  { slot := v.slot, signature := v.signature }

/-! ## Pure Page Slicing -/

def remainingAfter {α : Type} (posOf : α → TxPos) (items : List α)
    (token : Option TxPos) : List α :=
  match token with
  | none => items
  | some tok => items.filter (fun x => txPosLt tok (posOf x))

def paginate {α : Type} (posOf : α → TxPos) (items : List α)
    (token : Option TxPos) (limit : Nat) : List α × Option TxPos :=
  let rem := remainingAfter posOf items token
  let page := rem.take limit
  let nextTok :=
    if rem.length > limit then
      page.getLast?.map posOf
    else
      none
  (page, nextTok)

theorem remaining_shrinks_step {α : Type} (posOf : α → TxPos) (items : List α)
    (tok : Option TxPos) (limit : Nat) (nextTok : TxPos)
    (hnext : ((remainingAfter posOf items tok).take limit).getLast?.map posOf = some nextTok) :
    (remainingAfter posOf items (some nextTok)).length < (remainingAfter posOf items tok).length := by
  have hlast_some : ∃ last, ((remainingAfter posOf items tok).take limit).getLast? = some last ∧ posOf last = nextTok := by
    cases hgl : ((remainingAfter posOf items tok).take limit).getLast? with
    | none => rw [hgl] at hnext; cases hnext
    | some last =>
        rw [hgl] at hnext
        simp at hnext
        exact ⟨last, rfl, hnext⟩
  rcases hlast_some with ⟨last, hgl, hpos_last⟩
  have hlast_mem_take : last ∈ (remainingAfter posOf items tok).take limit :=
    List.mem_of_getLast? hgl
  have hlast_mem_rem : last ∈ remainingAfter posOf items tok :=
    List.mem_of_mem_take hlast_mem_take
  have hfilter_eq :
      remainingAfter posOf items (some nextTok) =
        (remainingAfter posOf items tok).filter (fun x => txPosLt nextTok (posOf x)) := by
    cases tok with
    | none => rfl
    | some t =>
        simp only [remainingAfter, List.filter_filter]
        have ht_lt_next : txPosLt t nextTok = true := by
          simp only [remainingAfter, List.mem_filter] at hlast_mem_rem
          rw [← hpos_last]
          exact hlast_mem_rem.2
        congr 1
        funext x
        cases hnx : txPosLt nextTok (posOf x) with
        | false => simp
        | true =>
            have htx : txPosLt t (posOf x) = true := txPosLt_trans ht_lt_next hnx
            simp [htx]
  rw [hfilter_eq]
  have hnot_last : txPosLt nextTok (posOf last) = false := by
    rw [hpos_last]
    exact txPosLt_irrefl nextTok
  exact List.length_filter_lt_length_iff_exists.mpr ⟨last, hlast_mem_rem, by simp [hnot_last]⟩

theorem paginate_next_shrinks {α : Type} (posOf : α → TxPos) (items : List α)
    (tok : Option TxPos) (limit : Nat) (nextTok : TxPos)
    (hnext : (paginate posOf items tok limit).2 = some nextTok) :
    (remainingAfter posOf items (some nextTok)).length < (remainingAfter posOf items tok).length := by
  unfold paginate at hnext
  dsimp only at hnext
  by_cases hmore : (remainingAfter posOf items tok).length > limit
  · simp only [hmore, ↓reduceIte] at hnext
    exact remaining_shrinks_step posOf items tok limit nextTok hnext
  · simp [hmore] at hnext

/-! ## Complete Paginated Query Evaluators -/

def evalQueryByTags (cs : CommittedState) (req : TagsQuery) :
    QueryResult (PageView TransactionEventsView) :=
  match validateTagsRequest req with
  | some err => .err err
  | none =>
      let tok := effectiveTagsToken req
      match checkContextAndResume cs req.minContextSlot tok req.slotFilter with
      | .err err => .err err
      | .ok ctx =>
          let items := canonicalByTags cs req.tags req.ringFilter req.slotFilter
          let (pageData, nextTok) := paginate txEventsPos items tok req.limit
          .ok { context := ctx
                outputTreeId := newestUnpausedTreeId cs.knownTrees
                data := pageData
                paginationToken := nextTok }

def evalQueryByNullifiers (cs : CommittedState) (req : NullifiersQuery) :
    QueryResult (PageView TransactionEventsView) :=
  match validateNullifiersRequest req with
  | some err => .err err
  | none =>
      let tok := effectiveNullifiersToken req
      match checkContextAndResume cs req.minContextSlot tok req.slotFilter with
      | .err err => .err err
      | .ok ctx =>
          let items := canonicalByNullifiers cs req.nullifiers req.slotFilter
          let (pageData, nextTok) := paginate txEventsPos items tok req.limit
          .ok { context := ctx
                outputTreeId := newestUnpausedTreeId cs.knownTrees
                data := pageData
                paginationToken := nextTok }

def evalQueryEncryptedUtxos (cs : CommittedState) (req : TagsQuery) :
    QueryResult (PageView TransactionOutputsView) :=
  match validateTagsRequest req with
  | some err => .err err
  | none =>
      let tok := effectiveTagsToken req
      match checkContextAndResume cs req.minContextSlot tok req.slotFilter with
      | .err err => .err err
      | .ok ctx =>
          let items := canonicalEncryptedUtxos cs req.tags req.ringFilter req.slotFilter
          let (pageData, nextTok) := paginate txOutputsPos items tok req.limit
          .ok { context := ctx
                outputTreeId := newestUnpausedTreeId cs.knownTrees
                data := pageData
                paginationToken := nextTok }

/-! ## Evaluator-Coupled Termination Lemmas & Multi-Page Collectors -/

theorem evalQueryByTags_nextToken_shrinks (cs : CommittedState) (req : TagsQuery)
    (tok : Option TxPos) (page : PageView TransactionEventsView) (nextTok : TxPos)
    (hok : evalQueryByTags cs { req with paginationToken := tok, rawPaginationToken := none } = .ok page)
    (hnext : page.paginationToken = some nextTok) :
    (remainingAfter txEventsPos (canonicalByTags cs req.tags req.ringFilter req.slotFilter) (some nextTok)).length <
      (remainingAfter txEventsPos (canonicalByTags cs req.tags req.ringFilter req.slotFilter) tok).length := by
  unfold evalQueryByTags at hok
  dsimp only at hok
  cases hval : validateTagsRequest { req with paginationToken := tok, rawPaginationToken := none } with
  | some _ => rw [hval] at hok; cases hok
  | none =>
      rw [hval] at hok
      have heff : effectiveTagsToken { req with paginationToken := tok, rawPaginationToken := none } = tok := rfl
      rw [heff] at hok
      cases hchk : checkContextAndResume cs req.minContextSlot tok req.slotFilter with
      | err _ => rw [hchk] at hok; cases hok
      | ok _ =>
          rw [hchk] at hok; cases hok
          exact paginate_next_shrinks txEventsPos _ tok req.limit nextTok hnext

theorem evalQueryByNullifiers_nextToken_shrinks (cs : CommittedState) (req : NullifiersQuery)
    (tok : Option TxPos) (page : PageView TransactionEventsView) (nextTok : TxPos)
    (hok : evalQueryByNullifiers cs { req with paginationToken := tok, rawPaginationToken := none } = .ok page)
    (hnext : page.paginationToken = some nextTok) :
    (remainingAfter txEventsPos (canonicalByNullifiers cs req.nullifiers req.slotFilter) (some nextTok)).length <
      (remainingAfter txEventsPos (canonicalByNullifiers cs req.nullifiers req.slotFilter) tok).length := by
  unfold evalQueryByNullifiers at hok
  dsimp only at hok
  cases hval : validateNullifiersRequest { req with paginationToken := tok, rawPaginationToken := none } with
  | some _ => rw [hval] at hok; cases hok
  | none =>
      rw [hval] at hok
      have heff : effectiveNullifiersToken { req with paginationToken := tok, rawPaginationToken := none } = tok := rfl
      rw [heff] at hok
      cases hchk : checkContextAndResume cs req.minContextSlot tok req.slotFilter with
      | err _ => rw [hchk] at hok; cases hok
      | ok _ =>
          rw [hchk] at hok; cases hok
          exact paginate_next_shrinks txEventsPos _ tok req.limit nextTok hnext

theorem evalQueryEncryptedUtxos_nextToken_shrinks (cs : CommittedState) (req : TagsQuery)
    (tok : Option TxPos) (page : PageView TransactionOutputsView) (nextTok : TxPos)
    (hok : evalQueryEncryptedUtxos cs { req with paginationToken := tok, rawPaginationToken := none } = .ok page)
    (hnext : page.paginationToken = some nextTok) :
    (remainingAfter txOutputsPos (canonicalEncryptedUtxos cs req.tags req.ringFilter req.slotFilter) (some nextTok)).length <
      (remainingAfter txOutputsPos (canonicalEncryptedUtxos cs req.tags req.ringFilter req.slotFilter) tok).length := by
  unfold evalQueryEncryptedUtxos at hok
  dsimp only at hok
  cases hval : validateTagsRequest { req with paginationToken := tok, rawPaginationToken := none } with
  | some _ => rw [hval] at hok; cases hok
  | none =>
      rw [hval] at hok
      have heff : effectiveTagsToken { req with paginationToken := tok, rawPaginationToken := none } = tok := rfl
      rw [heff] at hok
      cases hchk : checkContextAndResume cs req.minContextSlot tok req.slotFilter with
      | err _ => rw [hchk] at hok; cases hok
      | ok _ =>
          rw [hchk] at hok; cases hok
          exact paginate_next_shrinks txOutputsPos _ tok req.limit nextTok hnext

/-- Exhaustively walk `evalQueryByTags` by repeatedly invoking the actual query
evaluator with each returned `page.paginationToken` until `none`, returning
the concatenated transaction list together with the final page's `Context`. -/
def collectPagesByTagsWithCtx (cs : CommittedState) (req : TagsQuery)
    (tok : Option TxPos) : QueryResult (List TransactionEventsView × Context) :=
  match hres : evalQueryByTags cs { req with paginationToken := tok, rawPaginationToken := none } with
  | .err e => .err e
  | .ok page =>
      match hnext : page.paginationToken with
      | none => .ok (page.data, page.context)
      | some nextTok =>
          have _ : (remainingAfter txEventsPos
              (canonicalByTags cs req.tags req.ringFilter req.slotFilter) (some nextTok)).length <
              (remainingAfter txEventsPos
              (canonicalByTags cs req.tags req.ringFilter req.slotFilter) tok).length :=
            evalQueryByTags_nextToken_shrinks cs req tok page nextTok hres hnext
          match collectPagesByTagsWithCtx cs req (some nextTok) with
          | .err e => .err e
          | .ok (rest, finalCtx) => .ok (page.data ++ rest, finalCtx)
termination_by (remainingAfter txEventsPos (canonicalByTags cs req.tags req.ringFilter req.slotFilter) tok).length

def collectPagesByTags (cs : CommittedState) (req : TagsQuery) :
    QueryResult (List TransactionEventsView) :=
  match collectPagesByTagsWithCtx cs req (effectiveTagsToken req) with
  | .err e => .err e
  | .ok (items, _) => .ok items

/-- Exhaustively walk `evalQueryByNullifiers` following its returned tokens. -/
def collectPagesByNullifiersWithCtx (cs : CommittedState) (req : NullifiersQuery)
    (tok : Option TxPos) : QueryResult (List TransactionEventsView × Context) :=
  match hres : evalQueryByNullifiers cs { req with paginationToken := tok, rawPaginationToken := none } with
  | .err e => .err e
  | .ok page =>
      match hnext : page.paginationToken with
      | none => .ok (page.data, page.context)
      | some nextTok =>
          have _ : (remainingAfter txEventsPos
              (canonicalByNullifiers cs req.nullifiers req.slotFilter) (some nextTok)).length <
              (remainingAfter txEventsPos
              (canonicalByNullifiers cs req.nullifiers req.slotFilter) tok).length :=
            evalQueryByNullifiers_nextToken_shrinks cs req tok page nextTok hres hnext
          match collectPagesByNullifiersWithCtx cs req (some nextTok) with
          | .err e => .err e
          | .ok (rest, finalCtx) => .ok (page.data ++ rest, finalCtx)
termination_by (remainingAfter txEventsPos (canonicalByNullifiers cs req.nullifiers req.slotFilter) tok).length

def collectPagesByNullifiers (cs : CommittedState) (req : NullifiersQuery) :
    QueryResult (List TransactionEventsView) :=
  match collectPagesByNullifiersWithCtx cs req (effectiveNullifiersToken req) with
  | .err e => .err e
  | .ok (items, _) => .ok items

/-- Exhaustively walk `evalQueryEncryptedUtxos` following its returned tokens. -/
def collectPagesEncryptedUtxosWithCtx (cs : CommittedState) (req : TagsQuery)
    (tok : Option TxPos) : QueryResult (List TransactionOutputsView × Context) :=
  match hres : evalQueryEncryptedUtxos cs { req with paginationToken := tok, rawPaginationToken := none } with
  | .err e => .err e
  | .ok page =>
      match hnext : page.paginationToken with
      | none => .ok (page.data, page.context)
      | some nextTok =>
          have _ : (remainingAfter txOutputsPos
              (canonicalEncryptedUtxos cs req.tags req.ringFilter req.slotFilter) (some nextTok)).length <
              (remainingAfter txOutputsPos
              (canonicalEncryptedUtxos cs req.tags req.ringFilter req.slotFilter) tok).length :=
            evalQueryEncryptedUtxos_nextToken_shrinks cs req tok page nextTok hres hnext
          match collectPagesEncryptedUtxosWithCtx cs req (some nextTok) with
          | .err e => .err e
          | .ok (rest, finalCtx) => .ok (page.data ++ rest, finalCtx)
termination_by (remainingAfter txOutputsPos (canonicalEncryptedUtxos cs req.tags req.ringFilter req.slotFilter) tok).length

def collectPagesEncryptedUtxos (cs : CommittedState) (req : TagsQuery) :
    QueryResult (List TransactionOutputsView) :=
  match collectPagesEncryptedUtxosWithCtx cs req (effectiveTagsToken req) with
  | .err e => .err e
  | .ok (items, _) => .ok items

/-- Pure list-level collector retained for list-level lemmas and counterexamples. -/
def collectAllPages {α : Type} (posOf : α → TxPos) (items : List α)
    (limit : Nat) (token : Option TxPos) : List α :=
  let rem := remainingAfter posOf items token
  let page := rem.take limit
  if rem.length > limit then
    match hnext : page.getLast?.map posOf with
    | none => page
    | some nextTok =>
        have _ : (remainingAfter posOf items (some nextTok)).length < rem.length :=
          remaining_shrinks_step posOf items token limit nextTok hnext
        page ++ collectAllPages posOf items limit (some nextTok)
  else
    page
termination_by (remainingAfter posOf items token).length

/-- Compute the expected observation for any `Action` in state `s`.
Crucially, every read action observes ONLY `s.committed` (never `s.pending`). -/
def observeAction (s : IndexerState) : Action → Observation
  | .queryByTags req => .txPage (evalQueryByTags s.committed req)
  | .queryNextPageTags req => .txPage (evalQueryByTags s.committed req)
  | .resumeFromCheckpointTags req => .txPage (evalQueryByTags s.committed req)
  | .queryByNullifiers req => .txPage (evalQueryByNullifiers s.committed req)
  | .queryBySignature sig => .sigLookup (evalQueryBySignature s.committed sig)
  | .queryEncryptedUtxos req => .utxoPage (evalQueryEncryptedUtxos s.committed req)
  | _ => .unit

end Photon
