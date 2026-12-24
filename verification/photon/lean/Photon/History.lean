import Photon.Model
import Photon.Ingestion

/-!
# Canonical History Projection, Independent Wire-Token Parser & Query Semantics

Defines:
- Independent canonical Base58 64-byte signature codec and v1 pagination token
  parser (`parsePaginationToken`) — never relying on Photon's Rust parser.
- SQL-independent canonical history projections and request validation for:
  - `getShieldedTransactionsByTags`
  - `getShieldedTransactionsByNullifiers`
  - `getShieldedTransactionsBySignature`
  - `getEncryptedUtxosByTags`
-/

namespace Photon

/-! ## Independent Canonical Base58 & v1 Pagination Token Parser -/

def base58Alphabet : Array Char :=
  "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz".toList.toArray

def base58Digit (c : Char) : Option Nat :=
  if '1' ≤ c && c ≤ '9' then some (c.toNat - '1'.toNat)
  else if 'A' ≤ c && c ≤ 'H' then some (9 + (c.toNat - 'A'.toNat))
  else if 'J' ≤ c && c ≤ 'N' then some (17 + (c.toNat - 'J'.toNat))
  else if 'P' ≤ c && c ≤ 'Z' then some (22 + (c.toNat - 'P'.toNat))
  else if 'a' ≤ c && c ≤ 'k' then some (33 + (c.toNat - 'a'.toNat))
  else if 'm' ≤ c && c ≤ 'z' then some (44 + (c.toNat - 'm'.toNat))
  else none

def isBase58Char (c : Char) : Bool :=
  (base58Digit c).isSome

/-- Encode a positive `Nat` in base58 (big-endian digits) via structural fuel. -/
def natToBase58Chars : Nat → Nat → List Char → List Char
  | 0, _, acc => acc
  | _ + 1, 0, acc => acc
  | fuel + 1, n, acc =>
      let ch := base58Alphabet.getD (n % 58) '1'
      natToBase58Chars fuel (n / 58) (ch :: acc)

/-- Encode a 64-byte raw signature into canonical Bitcoin/Solana Base58. -/
def encodeBase58Bytes (bs : RawBytes) : String :=
  let leadZeros := (bs.takeWhile (· == 0)).length
  let n := bytesToNat bs
  let body := if n == 0 then [] else natToBase58Chars (bs.length * 2 + 4) n []
  String.ofList (List.replicate leadZeros '1' ++ body)

/-- Convert a `Nat` to minimal big-endian bytes via structural fuel. -/
def natToMinimalBytes : Nat → Nat → List UInt8 → List UInt8
  | 0, _, acc => acc
  | _ + 1, 0, acc => acc
  | fuel + 1, n, acc =>
      natToMinimalBytes fuel (n / 256) (UInt8.ofNat (n % 256) :: acc)

/-- Decode a canonical Base58 string into an EXACT 64-byte Solana signature,
verifying both decoded byte length (`= 64`) and canonical round-trip encoding. -/
def decodeBase58Sig64 (s : String) : Option Sig :=
  let cs := s.toList
  if cs.isEmpty || cs.length > 88 then none
  else
    let leadOnes := (cs.takeWhile (· == '1')).length
    match cs.foldlM (fun acc c => (base58Digit c).map (fun d => acc * 58 + d)) 0 with
    | none => none
    | some n =>
        let body := if n == 0 then [] else natToMinimalBytes 70 n []
        let bytes := List.replicate leadOnes (0 : UInt8) ++ body
        if bytes.length == 64 && encodeBase58Bytes bytes == s then
          some bytes
        else none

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

/-- Independent canonical v1 pagination token parser (`1:<u64>:<base58-64B>`).
Mirrors `spr_indexer_api::PaginationToken::from_str` completely independently
of Rust: checks length ≤ 112, exact 3 `:`-separated segments, version `"1"`,
canonical u64 decimal slot, exact 64-byte Base58 signature, and canonical
round-trip formatting. -/
def parsePaginationToken (s : String) : Option TxPos :=
  let cs := s.toList
  if cs.length > 112 then none
  else
    match splitChar ':' cs with
    | [ver, slotCs, sigCs] =>
        if ver != ['1'] then none
        else
          match parseDecimalChars slotCs with
          | none => none
          | some slot =>
              if slot < 2 ^ 64 then
                match decodeBase58Sig64 (String.ofList sigCs) with
                | none => none
                | some sig => some { slot := slot, signature := sig }
              else none
    | _ => none

def isValidTokenFormat (s : String) : Bool :=
  (parsePaginationToken s).isSome

/-! ## Option Max and Slot Filter Semantics -/

def optMax : Option Nat → Option Nat → Option Nat
  | none, y => y
  | x, none => x
  | some a, some b => some (Nat.max a b)

theorem optMax_none_left (y : Option Nat) : optMax none y = y := rfl

theorem optMax_none_right (x : Option Nat) : optMax x none = x := by
  cases x <;> rfl

theorem optMax_ge_left {x y : Option Nat} {m : Nat} (h : x = some m) :
    ∃ r, optMax x y = some r ∧ m ≤ r := by
  subst h
  cases y with
  | none => exact ⟨m, rfl, Nat.le_refl m⟩
  | some b => exact ⟨Nat.max m b, rfl, Nat.le_max_left m b⟩

theorem optMax_ge_right {x y : Option Nat} {m : Nat} (h : y = some m) :
    ∃ r, optMax x y = some r ∧ m ≤ r := by
  subst h
  cases x with
  | none => exact ⟨m, rfl, Nat.le_refl m⟩
  | some a => exact ⟨Nat.max a m, rfl, Nat.le_max_right a m⟩

def SlotFilter.isUnbounded (sf : SlotFilter) : Bool :=
  sf.gt.isNone && sf.gte.isNone && sf.lt.isNone && sf.lte.isNone

def SlotFilter.isUncapped (sf : SlotFilter) : Bool :=
  sf.lt.isNone && sf.lte.isNone

def SlotFilter.contains (sf : SlotFilter) (slot : Slot) : Bool :=
  (match sf.gt with | none => true | some b => b < slot) &&
  (match sf.gte with | none => true | some b => b ≤ slot) &&
  (match sf.lt with | none => true | some b => slot < b) &&
  (match sf.lte with | none => true | some b => slot ≤ b)

/-- Newest slot strictly below the filtered range (`SlotFilter::floor`). -/
def SlotFilter.floor (sf : SlotFilter) : Option Slot :=
  optMax sf.gt (sf.gte.bind (fun b => if b == 0 then none else some (b - 1)))

def SlotFilter.afterSlot (slot : Slot) : SlotFilter :=
  { gt := some slot, gte := none, lt := none, lte := none }

def contextFloor (minContextSlot : Option Slot) (token : Option TxPos)
    (sf : SlotFilter) : Option Slot :=
  optMax (optMax minContextSlot (token.map (·.slot))) sf.floor

/-- Lowest slot required by a resume token or slot filter lower bound, matching
`docs/spec.md` ("a token needs the rest of its own slot, a `gt` or `gte` bound
the slots after its floor") and `services/photon`'s `ensure_resume_indexed`.
Omitted lower bounds and `gte = some 0` both have `floor = none` and succeed as
initial full scans on a nonzero-start index. -/
def resumeRequiredSlot (token : Option TxPos) (sf : SlotFilter) : Option Slot :=
  optMax (token.map (·.slot)) (sf.floor.map (· + 1))

/-! ## Ring Resolution and Event / Output Hydration -/

def resolveRingProgramId (cs : CommittedState) (rc : Option Pubkey) : Option Pubkey :=
  match rc with
  | none => none
  | some cfg =>
      let allRegs := cs.blocks.flatMap (·.ringRegistrations)
      (allRegs.find? (fun r => r.ringConfig == cfg)).map (·.programId)

def hydrateOutputSlot (trees : List TreeMeta) (o : OutputSpec) : OutputSlotView :=
  { viewTag := o.viewTag
    hash := o.utxoHash
    tree := o.outputTree
    treeId := (lookupTreeId trees o.outputTree).getD 0
    leafIndex := o.leafIndex
    payload := o.payload }

def hydrateMessage (m : MessageSpec) : MessageView :=
  { viewTag := m.viewTag, payload := m.payload }

def hydrateEvent (cs : CommittedState) (slot : Slot) (sig : Sig)
    (e : ShieldedEventSpec) : ShieldedEventView :=
  { slot := slot
    signature := sig
    eventIndex := some e.eventIndex
    txViewingPk := e.txViewingPk
    salt := e.salt
    outputSlots := e.outputs.map (hydrateOutputSlot cs.knownTrees)
    messages := e.messages.map hydrateMessage
    nullifiers := e.nullifiers.map (·.nullifier)
    proofless := e.proofless
    ringConfig := e.ringConfig
    ringProgramId := resolveRingProgramId cs e.ringConfig }

/-! ## Selection Predicates -/

def ringMatches (rf : Option RingFilter) (e : ShieldedEventSpec) : Bool :=
  match rf with
  | none => true
  | some r => e.ringConfig == some r.derivedConfig

def eventMatchesTags (tags : List Hash32) (rf : Option RingFilter)
    (e : ShieldedEventSpec) : Bool :=
  ringMatches rf e &&
  (if tags.isEmpty then rf.isSome
   else e.outputs.any (fun o => tags.contains o.viewTag) ||
        e.messages.any (fun m => tags.contains m.viewTag))

def eventMatchesNullifiers (nullifiers : List Hash32) (e : ShieldedEventSpec) : Bool :=
  e.nullifiers.any (fun n => nullifiers.contains n.nullifier)

/-! ## Canonical Filtered History (Pre-Pagination) -/

def allCommittedTxs (cs : CommittedState) : List IndexedTx :=
  cs.blocks.flatMap (·.transactions)

def canonicalByTags (cs : CommittedState) (tags : List Hash32)
    (rf : Option RingFilter) (sf : SlotFilter) : List TransactionEventsView :=
  (allCommittedTxs cs).filterMap (fun tx =>
    if !sf.contains tx.slot then none
    else if tx.events.any (eventMatchesTags tags rf) then
      let visibleEvents := tx.events.filter (ringMatches rf)
      some { slot := tx.slot
             signature := tx.signature
             events := visibleEvents.map (hydrateEvent cs tx.slot tx.signature) }
    else none)

def canonicalByNullifiers (cs : CommittedState) (nullifiers : List Hash32)
    (sf : SlotFilter) : List TransactionEventsView :=
  (allCommittedTxs cs).filterMap (fun tx =>
    if !sf.contains tx.slot then none
    else if tx.events.any (eventMatchesNullifiers nullifiers) then
      some { slot := tx.slot
             signature := tx.signature
             events := tx.events.map (hydrateEvent cs tx.slot tx.signature) }
    else none)

def canonicalEncryptedUtxos (cs : CommittedState) (tags : List Hash32)
    (rf : Option RingFilter) (sf : SlotFilter) : List TransactionOutputsView :=
  (allCommittedTxs cs).filterMap (fun tx =>
    if !sf.contains tx.slot then none
    else
      let matchedOutputs :=
        tx.events.flatMap (fun e =>
          if !ringMatches rf e then []
          else
            let outs :=
              if tags.isEmpty && rf.isSome then e.outputs
              else e.outputs.filter (fun o => tags.contains o.viewTag)
            outs.map (fun o =>
              { slot := tx.slot
                signature := tx.signature
                outputSlot := hydrateOutputSlot cs.knownTrees o
                txViewingPk := e.txViewingPk
                salt := e.salt : EncryptedUtxoView }))
      if matchedOutputs.isEmpty then none
      else some { slot := tx.slot, signature := tx.signature, outputs := matchedOutputs })

/-! ## Request Validation and Pre-Query Guards -/

def validateLimit (limit : Nat) : Option QueryError :=
  if MIN_PAGE_LIMIT ≤ limit && limit ≤ PAGE_LIMIT then none
  else some .invalidLimit

/-- Resolve the request's pagination token independently in Lean when
`rawPaginationToken` is provided on the wire. -/
def resolveRequestToken (parsed : Option TxPos) (raw : Option String) :
    Except QueryError (Option TxPos) :=
  match raw with
  | none => .ok parsed
  | some s =>
      match parsePaginationToken s with
      | some tok => .ok (some tok)
      | none => .error .invalidPaginationToken

def validateTagsRequest (req : TagsQuery) : Option QueryError :=
  match resolveRequestToken req.paginationToken req.rawPaginationToken with
  | .error err => some err
  | .ok _ =>
      match validateLimit req.limit with
      | some err => some err
      | none =>
          if req.tags.isEmpty && req.ringFilter.isNone then some .validationError
          else if req.tags.length > PAGE_LIMIT then some .validationError
          else none

def validateNullifiersRequest (req : NullifiersQuery) : Option QueryError :=
  match resolveRequestToken req.paginationToken req.rawPaginationToken with
  | .error err => some err
  | .ok _ =>
      match validateLimit req.limit with
      | some err => some err
      | none =>
          if req.nullifiers.isEmpty then some .validationError
          else if req.nullifiers.length > PAGE_LIMIT then some .validationError
          else none

def effectiveTagsToken (req : TagsQuery) : Option TxPos :=
  match resolveRequestToken req.paginationToken req.rawPaginationToken with
  | .ok tok => tok
  | .error _ => none

def effectiveNullifiersToken (req : NullifiersQuery) : Option TxPos :=
  match resolveRequestToken req.paginationToken req.rawPaginationToken with
  | .ok tok => tok
  | .error _ => none

/-- Upper slot bounds (`lt`/`lte`) do not enter `contextFloor`, so Photon
rejects values exceeding `i64::MAX` when binding SQL parameters in
`page_sql_conditions` (`bind_u64_as_i64`), after context and history checks. -/
def upperBoundExceedsI64 (sf : SlotFilter) : Bool :=
  (match sf.lt with | some b => b > MAX_I64 | none => false) ||
  (match sf.lte with | some b => b > MAX_I64 | none => false)

def checkContextAndResume (cs : CommittedState) (minContextSlot : Option Slot)
    (token : Option TxPos) (sf : SlotFilter) : QueryResult Context :=
  let finish (ctx : Context) : QueryResult Context :=
    if upperBoundExceedsI64 sf then .err .validationError else .ok ctx
  match latestContext cs with
  | none => .err .noDataIndexed
  | some ctx =>
      match contextFloor minContextSlot token sf with
      | some fl =>
          if ctx.slot < fl then .err (.minimumContextSlot ctx.slot)
          else
            match resumeRequiredSlot token sf with
            | none => finish ctx
            | some needed =>
                match firstIndexedSlot cs with
                | some first =>
                    if needed ≥ first then finish ctx
                    else .err .historyPrecedesIndexed
                | none => .err .historyPrecedesIndexed
      | none =>
          match resumeRequiredSlot token sf with
          | none => finish ctx
          | some needed =>
              match firstIndexedSlot cs with
              | some first =>
                  if needed ≥ first then finish ctx
                  else .err .historyPrecedesIndexed
              | none => .err .historyPrecedesIndexed

/-! ## Signature Lookup Semantics -/

/-- Pure semantics of `getShieldedTransactionsBySignature`.
Reads `context`, `outputTreeId`, and all matching events atomically from the
same committed snapshot `cs`, returning both wrapper `eventIndex` and nested
`transaction.eventIndex = some e.eventIndex`, plus full `ringConfig` and
resolved `ringProgramId`. -/
def evalQueryBySignature (cs : CommittedState) (sig : Sig) :
    QueryResult SignatureLookupView :=
  match latestContext cs with
  | none => .err .noDataIndexed
  | some ctx =>
      let matchedEvents :=
        (allCommittedTxs cs).flatMap (fun tx =>
          if tx.signature == sig then
            tx.events.map (fun e =>
              { wrapperEventIndex := e.eventIndex
                transaction := hydrateEvent cs tx.slot tx.signature e : IndexedEventEntry })
          else [])
      .ok { context := ctx
            outputTreeId := newestUnpausedTreeId cs.knownTrees
            events := matchedEvents }

end Photon
