import Photon.Model
import Photon.Ingestion
import Photon.History

/-!
# Pagination Semantics & Canonical Token Validation

Defines:
- Pure page slicing (`paginate`) over any canonical strictly sorted list.
- Exhaustive multi-page collection (`collectAllPages`) with well-founded
  termination for every `limit ≥ 1`.
- Complete query evaluators (`evalQueryByTags`, `evalQueryByNullifiers`,
  `evalQueryEncryptedUtxos`, `observeAction`).
- Canonical v1 pagination token string parser/validator (`isCanonicalTokenStr`).
-/

namespace Photon

/-! ## Positioning Helpers -/

def txEventsPos (v : TransactionEventsView) : TxPos :=
  { slot := v.slot, signature := v.signature }

def txOutputsPos (v : TransactionOutputsView) : TxPos :=
  { slot := v.slot, signature := v.signature }

/-! ## Pure Page Slicing -/

/-- Remaining items strictly after `token` (or all items if `token = none`). -/
def remainingAfter {α : Type} (posOf : α → TxPos) (items : List α)
    (token : Option TxPos) : List α :=
  match token with
  | none => items
  | some tok => items.filter (fun x => txPosLt tok (posOf x))

/-- Slice one page of at most `limit` items from `items`, emitting a
continuation token naming the last returned item iff strictly more than
`limit` items remain after `token`. -/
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

/-! ## Exhaustive Pagination Collector (Well-Founded for `limit ≥ 1`) -/

/-- Helper lemma: whenever `(rem.take limit).getLast?.map posOf = some nextTok`,
strictly fewer items remain after `some nextTok` than remained after `tok`
(because `last ∈ rem` is excluded by irreflexivity of `txPosLt`, while every
item strictly after `nextTok` was already strictly after `tok` by transitivity). -/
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

/-- Exhaustively collect all pages from `items` starting at `token` with page
size `limit`, following each emitted continuation token until `none`. -/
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

/-! ## Complete Paginated Query Evaluators -/

def evalQueryByTags (cs : CommittedState) (req : TagsQuery) :
    QueryResult (PageView TransactionEventsView) :=
  match validateTagsRequest req with
  | some err => .err err
  | none =>
      match checkContextAndResume cs req.minContextSlot req.paginationToken req.slotFilter with
      | .err err => .err err
      | .ok ctx =>
          let items := canonicalByTags cs req.tags req.ringFilter req.slotFilter
          let (pageData, nextTok) := paginate txEventsPos items req.paginationToken req.limit
          .ok { context := ctx
                outputTreeId := newestUnpausedTreeId cs.knownTrees
                data := pageData
                paginationToken := nextTok }

def evalQueryByNullifiers (cs : CommittedState) (req : NullifiersQuery) :
    QueryResult (PageView TransactionEventsView) :=
  match validateNullifiersRequest req with
  | some err => .err err
  | none =>
      match checkContextAndResume cs req.minContextSlot req.paginationToken req.slotFilter with
      | .err err => .err err
      | .ok ctx =>
          let items := canonicalByNullifiers cs req.nullifiers req.slotFilter
          let (pageData, nextTok) := paginate txEventsPos items req.paginationToken req.limit
          .ok { context := ctx
                outputTreeId := newestUnpausedTreeId cs.knownTrees
                data := pageData
                paginationToken := nextTok }

def evalQueryEncryptedUtxos (cs : CommittedState) (req : TagsQuery) :
    QueryResult (PageView TransactionOutputsView) :=
  match validateTagsRequest req with
  | some err => .err err
  | none =>
      match checkContextAndResume cs req.minContextSlot req.paginationToken req.slotFilter with
      | .err err => .err err
      | .ok ctx =>
          let items := canonicalEncryptedUtxos cs req.tags req.ringFilter req.slotFilter
          let (pageData, nextTok) := paginate txOutputsPos items req.paginationToken req.limit
          .ok { context := ctx
                outputTreeId := newestUnpausedTreeId cs.knownTrees
                data := pageData
                paginationToken := nextTok }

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

/-! ## Canonical Pagination Token Wire Format (`1:<slot>:<base58_sig>`) -/

def isBase58Char (c : Char) : Bool :=
  ('1' ≤ c && c ≤ '9') ||
  ('A' ≤ c && c ≤ 'H') || ('J' ≤ c && c ≤ 'N') || ('P' ≤ c && c ≤ 'Z') ||
  ('a' ≤ c && c ≤ 'k') || ('m' ≤ c && c ≤ 'z')

def splitChar (sep : Char) (cs : List Char) : List (List Char) :=
  let rec go (acc : List Char) : List Char → List (List Char)
    | [] => [acc.reverse]
    | c :: rest =>
        if c == sep then acc.reverse :: go [] rest
        else go (c :: acc) rest
  go [] cs

def parseDecimalChars (cs : List Char) : Option Nat :=
  match cs with
  | [] => none
  | ['0'] => some 0
  | '0' :: _ => none -- reject non-canonical leading zeros like "07"
  | _ =>
      cs.foldlM
        (fun acc c =>
          if '0' ≤ c && c ≤ '9' then some (acc * 10 + (c.toNat - '0'.toNat))
          else none)
        0

def parseCanonicalU64 (s : String) : Option Nat :=
  match parseDecimalChars s.toList with
  | none => none
  | some n => if n < 2 ^ 64 then some n else none

/-- Canonical v1 pagination token structural check (`1:<canonical u64>:<base58>`).
Mirrors `spr_indexer_api::PaginationToken::from_str`: length ≤ 112, exactly 3
`:`-separated parts, version `"1"`, canonical u64 decimal slot (no leading
zeros), and non-empty base58 signature of canonical Solana signature length
(64..=88 base58 chars; full 64-byte base58 round-trip is checked by the wire
deserializer). Written over `List Char` so it is kernel-reducible. -/
def isValidTokenFormat (s : String) : Bool :=
  let cs := s.toList
  if cs.length > 112 then false
  else
    match splitChar ':' cs with
    | [ver, slotCs, sigCs] =>
        ver == ['1'] &&
        (match parseDecimalChars slotCs with | some n => decide (n < 2 ^ 64) | none => false) &&
        64 ≤ sigCs.length && sigCs.length ≤ 88 &&
        sigCs.all isBase58Char
    | _ => false

end Photon
