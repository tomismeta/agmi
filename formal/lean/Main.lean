import Lean.Data.Json
import Agmi

open Lean
open Agmi.AnswerLoop
open Agmi.Lifecycle

private def maxLineBytes : Nat := 16384

private def validCaseIdChar (c : Char) : Bool :=
  c.isAlphanum || c == '.' || c == '_' || c == '-'

private def validCaseId (s : String) : Bool :=
  let n := s.length
  1 ≤ n && n ≤ 64 && s.toList.all validCaseIdChar

private def parseStrictU64Str (s : String) : Except String U64 := do
  let cs := s.toList
  if cs.isEmpty then
    throw "empty integer string"
  if cs.length > 1 && cs.head? == some '0' then
    throw "leading zero in integer string"
  if !cs.all Char.isDigit then
    throw "non-digit in integer string"
  let n := cs.foldl (fun acc c => acc * 10 + (c.toNat - '0'.toNat)) 0
  if h : n < u64Bound then
    pure ⟨n, h⟩
  else
    throw "u64 overflow"

private def parseU64 (j : Json) : Except String U64 := do
  match j with
  | Json.str s => parseStrictU64Str s
  | _ => throw "expected decimal string for u64"

private def parseStrictU32Str (s : String) : Except String Agmi.Fairness.U32 := do
  let cs := s.toList
  if cs.isEmpty then
    throw "empty integer string"
  if cs.length > 1 && cs.head? == some '0' then
    throw "leading zero in integer string"
  if !cs.all Char.isDigit then
    throw "non-digit in integer string"
  let n := cs.foldl (fun acc c => acc * 10 + (c.toNat - '0'.toNat)) 0
  if h : n < 2 ^ 32 then
    pure ⟨n, h⟩
  else
    throw "u32 overflow"

private def parseU32 (j : Json) : Except String Agmi.Fairness.U32 := do
  match j with
  | Json.str s => parseStrictU32Str s
  | _ => throw "expected decimal string for u32"

private def parseStrictU8Str (s : String) : Except String Agmi.AnswerLoop.U8 := do
  let cs := s.toList
  if cs.isEmpty then
    throw "empty integer string"
  if cs.length > 1 && cs.head? == some '0' then
    throw "leading zero in integer string"
  if !cs.all Char.isDigit then
    throw "non-digit in integer string"
  let n := cs.foldl (fun acc c => acc * 10 + (c.toNat - '0'.toNat)) 0
  if h : n < 256 then
    pure ⟨n, h⟩
  else
    throw "u8 overflow"

private def parseU8 (j : Json) : Except String Agmi.AnswerLoop.U8 := do
  match j with
  | Json.str s => parseStrictU8Str s
  | _ => throw "expected decimal string for u8"

private def parseStrictU16Str (s : String) : Except String Agmi.Reconciliation.U16 := do
  let cs := s.toList
  if cs.isEmpty then
    throw "empty integer string"
  if cs.length > 1 && cs.head? == some '0' then
    throw "leading zero in integer string"
  if !cs.all Char.isDigit then
    throw "non-digit in integer string"
  let n := cs.foldl (fun acc c => acc * 10 + (c.toNat - '0'.toNat)) 0
  if h : n < 2 ^ 16 then
    pure ⟨n, h⟩
  else
    throw "u16 overflow"

private def parseU16 (j : Json) : Except String Agmi.Reconciliation.U16 := do
  match j with
  | Json.str s => parseStrictU16Str s
  | _ => throw "expected decimal string for u16"

private def encodeI64 (v : Agmi.Reconciliation.I64) : Json :=
  Json.str (toString (Agmi.Reconciliation.i64ToInt v))

private def parseStrictI64Str (s : String) : Except String Agmi.Fairness.I64 := do
  let cs := s.toList
  if cs.isEmpty then
    throw "empty integer string"
  match cs with
  | '-' :: rest =>
    if rest.isEmpty then
      throw "lone minus in integer string"
    if rest.head? == some '0' then
      throw "leading zero or negative zero in integer string"
    if !rest.all Char.isDigit then
      throw "non-digit in integer string"
    let mag := rest.foldl (fun acc c => acc * 10 + (c.toNat - '0'.toNat)) 0
    if mag > Agmi.Fairness.i64Bias then
      throw "i64 underflow"
    let biased := Agmi.Fairness.i64Bias - mag
    if h : biased < u64Bound then
      pure ⟨biased, h⟩
    else
      throw "i64 range error"
  | _ =>
    if cs.length > 1 && cs.head? == some '0' then
      throw "leading zero in integer string"
    if !cs.all Char.isDigit then
      throw "non-digit in integer string"
    let mag := cs.foldl (fun acc c => acc * 10 + (c.toNat - '0'.toNat)) 0
    if mag ≥ Agmi.Fairness.i64Bias then
      throw "i64 overflow"
    let biased := Agmi.Fairness.i64Bias + mag
    if h : biased < u64Bound then
      pure ⟨biased, h⟩
    else
      throw "i64 range error"

private def parseI64 (j : Json) : Except String Agmi.Fairness.I64 := do
  match j with
  | Json.str s => parseStrictI64Str s
  | _ => throw "expected decimal string for i64"

private def encodeU8 (v : Fin 256) : Json :=
  Json.str (toString v.val)

private def parseBool (j : Json) : Except String Bool := do
  match j with
  | Json.bool b => pure b
  | _ => throw "expected bool"

private def parseUnitOrdinal (j : Json) (limit : Nat) : Except String Nat := do
  match j with
  | Json.arr elems =>
    if elems.size != 1 then
      throw "unit enum expects 1-element array"
    match elems[0]! with
    | Json.num n =>
      if n.exponent != 0 || n.mantissa < 0 then
        throw "enum ordinal must be non-negative integer"
      let v := n.mantissa.toNat
      if v < limit then
        pure v
      else
        throw "enum ordinal out of range"
    | _ => throw "enum ordinal must be number"
  | _ => throw "expected array for enum"

private def parsePhase (j : Json) : Except String Phase := do
  match ← parseUnitOrdinal j 7 with
  | 0 => pure Phase.none
  | 1 => pure Phase.prepared
  | 2 => pure Phase.quiescing
  | 3 => pure Phase.converting
  | 4 => pure Phase.runtimeReady
  | 5 => pure Phase.restoring
  | 6 => pure Phase.complete
  | _ => throw "invalid Phase ordinal"

private def parseSelection (j : Json) : Except String Selection := do
  match ← parseUnitOrdinal j 4 with
  | 0 => pure Selection.source
  | 1 => pure Selection.target
  | 2 => pure Selection.same
  | 3 => pure Selection.foreign
  | _ => throw "invalid Selection ordinal"

private def parseConversion (j : Json) : Except String Conversion := do
  match ← parseUnitOrdinal j 8 with
  | 0 => pure Conversion.compatible
  | 1 => pure Conversion.needed
  | 2 => pure Conversion.decision
  | 3 => pure Conversion.approved
  | 4 => pure Conversion.journalReady
  | 5 => pure Conversion.configCommitted
  | 6 => pure Conversion.sealedComplete
  | 7 => pure Conversion.conflict
  | _ => throw "invalid Conversion ordinal"

private def parseShift (j : Json) : Except String Shift := do
  match ← parseUnitOrdinal j 4 with
  | 0 => pure Shift.exact
  | 1 => pure Shift.uniform
  | 2 => pure Shift.partialRefresh
  | 3 => pure Shift.unsupported
  | _ => throw "invalid Shift ordinal"

private def parseInit (j : Json) : Except String Init := do
  match ← parseUnitOrdinal j 6 with
  | 0 => pure Init.fresh
  | 1 => pure Init.privateReady
  | 2 => pure Init.published
  | 3 => pure Init.bound
  | 4 => pure Init.established
  | 5 => pure Init.broken
  | _ => throw "invalid Init ordinal"

private def parseMutation (j : Json) : Except String Mutation := do
  match ← parseUnitOrdinal j 4 with
  | 0 => pure Mutation.inspect
  | 1 => pure Mutation.rejected
  | 2 => pure Mutation.validated
  | 3 => pure Mutation.inherited
  | _ => throw "invalid Mutation ordinal"

private def parseLifecycleState (j : Json) : Except String Agmi.Lifecycle.State := do
  match j with
  | Json.arr elems =>
    if elems.size != 8 then
      throw "L.State expects 8 elements"
    let phase ← parsePhase elems[0]!
    let selected ← parseSelection elems[1]!
    let conversion ← parseConversion elems[2]!
    let shift ← parseShift elems[3]!
    let init ← parseInit elems[4]!
    let cancelled ← parseBool elems[5]!
    let pausePending ← parseBool elems[6]!
    let decision ← parseBool elems[7]!
    pure { phase, selected, conversion, shift, init, cancelled, pausePending, decision }
  | _ => throw "expected array for L.State"

private def parseLifecycleEvidence (j : Json) : Except String Evidence := do
  match j with
  | Json.arr elems =>
    if elems.size != 21 then
      throw "L.Evidence expects 21 elements"
    let lease ← parseBool elems[0]!
    let nonce ← parseBool elems[1]!
    let pins ← parseBool elems[2]!
    let compatible ← parseBool elems[3]!
    let authority ← parseBool elems[4]!
    let approved ← parseBool elems[5]!
    let stopped ← parseBool elems[6]!
    let inputs ← parseBool elems[7]!
    let definitions ← parseBool elems[8]!
    let loaded ← parseBool elems[9]!
    let ready ← parseBool elems[10]!
    let ownedPause ← parseBool elems[11]!
    let sourceUnchanged ← parseBool elems[12]!
    let noSeal ← parseBool elems[13]!
    let exactDestination ← parseBool elems[14]!
    let shiftProven ← parseBool elems[15]!
    let explicitResume ← parseBool elems[16]!
    let absentBinding ← parseBool elems[17]!
    let emptyMarker ← parseBool elems[18]!
    let absentFinal ← parseBool elems[19]!
    let activeIntentCurrent ← parseBool elems[20]!
    pure {
      lease, nonce, pins, compatible, authority, approved, stopped, inputs,
      definitions, loaded, ready, ownedPause, sourceUnchanged, noSeal,
      exactDestination, shiftProven, explicitResume, absentBinding,
      emptyMarker, absentFinal, activeIntentCurrent
    }
  | _ => throw "expected array for L.Evidence"

private def encodeStep (st : Step) : Json :=
  let ord : Nat := match st with
    | Step.hold => 0
    | Step.awaitDecision => 1
    | Step.adoptAndRepreview => 2
    | Step.quiesce => 3
    | Step.pause => 4
    | Step.switch => 5
    | Step.convert => 6
    | Step.resume => 7
    | Step.finishShift => 8
    | Step.markReady => 9
    | Step.restore => 10
    | Step.verifyComplete => 11
    | Step.clearSource => 12
    | Step.clearTarget => 13
    | Step.clearComplete => 14
    | Step.«initialize» => 15
    | Step.publish => 16
    | Step.bind => 17
    | Step.markEstablished => 18
    | Step.ready => 19
  Json.arr #[Json.num ord]

private def parseAllowance (j : Json) : Except String Allowance := do
  match j with
  | Json.arr elems =>
    if elems.size != 2 then
      throw "Allowance expects 2 elements"
    let approved ← parseU64 elems[0]!
    let spent ← parseU64 elems[1]!
    pure { approved, spent }
  | _ => throw "expected array for Allowance"

private def encodeU64 (v : U64) : Json :=
  Json.str (toString v.val)

private def encodeAllowance (a : Allowance) : Json :=
  Json.arr #[encodeU64 a.approved, encodeU64 a.spent]

private def encodeOption (f : α → Json) : Option α → Json
  | none => Json.arr #[]
  | some v => Json.arr #[f v]

private def parseOption (f : Json → Except String α) (j : Json) : Except String (Option α) := do
  match j with
  | Json.arr elems =>
    if elems.size == 0 then
      pure none
    else if elems.size == 1 then
      let v ← f elems[0]!
      pure (some v)
    else
      throw "option expects 0 or 1 element array"
  | _ => throw "expected array for option"

private def parseLane (j : Json) : Except String Agmi.Outcome.Lane := do
  match ← parseUnitOrdinal j 3 with
  | 0 => pure Agmi.Outcome.Lane.answer
  | 1 => pure Agmi.Outcome.Lane.judge
  | 2 => pure Agmi.Outcome.Lane.mine
  | _ => throw "invalid Lane ordinal"

private def parseSource (j : Json) : Except String Agmi.Outcome.Source := do
  match ← parseUnitOrdinal j 4 with
  | 0 => pure Agmi.Outcome.Source.submit
  | 1 => pure Agmi.Outcome.Source.bound
  | 2 => pure Agmi.Outcome.Source.receipt
  | 3 => pure Agmi.Outcome.Source.registration
  | _ => throw "invalid Source ordinal"

private def parseHttp (j : Json) : Except String Agmi.Outcome.Http := do
  match ← parseUnitOrdinal j 9 with
  | 0 => pure Agmi.Outcome.Http.h200
  | 1 => pure Agmi.Outcome.Http.h202
  | 2 => pure Agmi.Outcome.Http.h400
  | 3 => pure Agmi.Outcome.Http.h403
  | 4 => pure Agmi.Outcome.Http.h408
  | 5 => pure Agmi.Outcome.Http.h409
  | 6 => pure Agmi.Outcome.Http.h429
  | 7 => pure Agmi.Outcome.Http.h503
  | 8 => pure Agmi.Outcome.Http.other
  | _ => throw "invalid Http ordinal"

private def parseDecode (j : Json) : Except String Agmi.Outcome.Decode := do
  match ← parseUnitOrdinal j 3 with
  | 0 => pure Agmi.Outcome.Decode.object
  | 1 => pure Agmi.Outcome.Decode.bad
  | 2 => pure Agmi.Outcome.Decode.expiryOpposition
  | _ => throw "invalid Decode ordinal"

private def parseFlag (j : Json) : Except String Agmi.Outcome.Flag := do
  match ← parseUnitOrdinal j 4 with
  | 0 => pure Agmi.Outcome.Flag.absent
  | 1 => pure Agmi.Outcome.Flag.no
  | 2 => pure Agmi.Outcome.Flag.yes
  | 3 => pure Agmi.Outcome.Flag.invalid
  | _ => throw "invalid Flag ordinal"

private def parseBinding (j : Json) : Except String Agmi.Outcome.Binding := do
  match ← parseUnitOrdinal j 5 with
  | 0 => pure Agmi.Outcome.Binding.absent
  | 1 => pure Agmi.Outcome.Binding.newSafe
  | 2 => pure Agmi.Outcome.Binding.exact
  | 3 => pure Agmi.Outcome.Binding.mismatch
  | 4 => pure Agmi.Outcome.Binding.invalid
  | _ => throw "invalid Binding ordinal"

private def parseTx (j : Json) : Except String Agmi.Outcome.Tx := do
  match ← parseUnitOrdinal j 5 with
  | 0 => pure Agmi.Outcome.Tx.none
  | 1 => pure Agmi.Outcome.Tx.answer
  | 2 => pure Agmi.Outcome.Tx.judge
  | 3 => pure Agmi.Outcome.Tx.exactReceipt
  | 4 => pure Agmi.Outcome.Tx.other
  | _ => throw "invalid Tx ordinal"

private def parseOutcomeState (j : Json) : Except String Agmi.Outcome.State := do
  match ← parseUnitOrdinal j 7 with
  | 0 => pure Agmi.Outcome.State.absent
  | 1 => pure Agmi.Outcome.State.queued
  | 2 => pure Agmi.Outcome.State.running
  | 3 => pure Agmi.Outcome.State.processing
  | 4 => pure Agmi.Outcome.State.done
  | 5 => pure Agmi.Outcome.State.expired
  | 6 => pure Agmi.Outcome.State.other
  | _ => throw "invalid Outcome.State ordinal"

private def parseStatus (j : Json) : Except String Agmi.Outcome.Status := do
  match ← parseUnitOrdinal j 8 with
  | 0 => pure Agmi.Outcome.Status.absent
  | 1 => pure Agmi.Outcome.Status.pending
  | 2 => pure Agmi.Outcome.Status.processing
  | 3 => pure Agmi.Outcome.Status.included
  | 4 => pure Agmi.Outcome.Status.rejected
  | 5 => pure Agmi.Outcome.Status.expired
  | 6 => pure Agmi.Outcome.Status.refused
  | 7 => pure Agmi.Outcome.Status.other
  | _ => throw "invalid Status ordinal"

private def parseCode (j : Json) : Except String Agmi.Outcome.Code := do
  match ← parseUnitOrdinal j 12 with
  | 0 => pure Agmi.Outcome.Code.none
  | 1 => pure Agmi.Outcome.Code.duplicateFlight
  | 2 => pure Agmi.Outcome.Code.closing
  | 3 => pure Agmi.Outcome.Code.exactHalt
  | 4 => pure Agmi.Outcome.Code.expired
  | 5 => pure Agmi.Outcome.Code.answerDuplicate
  | 6 => pure Agmi.Outcome.Code.judgeDenied
  | 7 => pure Agmi.Outcome.Code.staleSeed
  | 8 => pure Agmi.Outcome.Code.length
  | 9 => pure Agmi.Outcome.Code.sealedGrade
  | 10 => pure Agmi.Outcome.Code.other
  | 11 => pure Agmi.Outcome.Code.conflict
  | _ => throw "invalid Code ordinal"

private def parseFacts (j : Json) : Except String Agmi.Outcome.Facts := do
  match j with
  | Json.arr elems =>
    if elems.size != 33 then
      throw "O.Facts expects 33 elements"
    let lane ← parseLane elems[0]!
    let source ← parseSource elems[1]!
    let http ← parseHttp elems[2]!
    let decode ← parseDecode elems[3]!
    let job ← parseBinding elems[4]!
    let tx ← parseTx elems[5]!
    let state ← parseOutcomeState elems[6]!
    let status ← parseStatus elems[7]!
    let code ← parseCode elems[8]!
    let ok ← parseFlag elems[9]!
    let success ← parseFlag elems[10]!
    let accepted ← parseFlag elems[11]!
    let queued ← parseFlag elems[12]!
    let processed ← parseFlag elems[13]!
    let halted ← parseFlag elems[14]!
    let nonce ← parseOption parseU64 elems[15]!
    let attested ← parseOption parseU64 elems[16]!
    let nonceBad ← parseBool elems[17]!
    let attestedBad ← parseBool elems[18]!
    let nestedOpposition ← parseBool elems[19]!
    let hasError ← parseBool elems[20]!
    let expiryFlat ← parseBool elems[21]!
    let boundCurrent ← parseBool elems[22]!
    let disputed ← parseBool elems[23]!
    let addressMatches ← parseBool elems[24]!
    let credentialFields ← parseBool elems[25]!
    let validCredentials ← parseBool elems[26]!
    let proofFields ← parseBool elems[27]!
    let badDelay ← parseBool elems[28]!
    let checkpoint ← parseFlag elems[29]!
    let window ← parseFlag elems[30]!
    let header ← parseOption parseU64 elems[31]!
    let body ← parseOption parseU64 elems[32]!
    pure {
      lane, source, http, decode, job, tx, state, status, code,
      ok, success, accepted, queued, processed, halted,
      nonce, attested, nonceBad, attestedBad, nestedOpposition,
      hasError, expiryFlat, boundCurrent, disputed, addressMatches,
      credentialFields, validCredentials, proofFields, badDelay,
      checkpoint, window, header, body
    }
  | _ => throw "expected array for O.Facts"

private def encodeDecision (d : Agmi.Outcome.Decision) : Json :=
  match d with
  | Agmi.Outcome.Decision.unknown => Json.arr #[Json.num 0]
  | Agmi.Outcome.Decision.conflict => Json.arr #[Json.num 1]
  | Agmi.Outcome.Decision.mismatch => Json.arr #[Json.num 2]
  | Agmi.Outcome.Decision.pendingBound => Json.arr #[Json.num 3]
  | Agmi.Outcome.Decision.queue => Json.arr #[Json.num 4]
  | Agmi.Outcome.Decision.include => Json.arr #[Json.num 5]
  | Agmi.Outcome.Decision.reject => Json.arr #[Json.num 6]
  | Agmi.Outcome.Decision.processed => Json.arr #[Json.num 7]
  | Agmi.Outcome.Decision.processedUncertain => Json.arr #[Json.num 8]
  | Agmi.Outcome.Decision.retry after => Json.arr #[Json.num 9, encodeU64 after]
  | Agmi.Outcome.Decision.expire => Json.arr #[Json.num 10]
  | Agmi.Outcome.Decision.mined => Json.arr #[Json.num 11]
  | Agmi.Outcome.Decision.receiptOpen => Json.arr #[Json.num 12]
  | Agmi.Outcome.Decision.receiptFinal => Json.arr #[Json.num 13]
  | Agmi.Outcome.Decision.receiptRejected => Json.arr #[Json.num 14]
  | Agmi.Outcome.Decision.registered => Json.arr #[Json.num 15]
  | Agmi.Outcome.Decision.registrationRejected delay => Json.arr #[Json.num 16, encodeU64 delay]

private def encodeScope (sc : Agmi.Outcome.Scope) : Json :=
  let ord : Nat := match sc with
    | Agmi.Outcome.Scope.none => 0
    | Agmi.Outcome.Scope.account => 1
    | Agmi.Outcome.Scope.resource => 2
    | Agmi.Outcome.Scope.answerJudgeEffects => 3
  Json.arr #[Json.num ord]

private def encodeResultFacts (r : Agmi.Outcome.ResultFacts) : Json :=
  Json.arr #[
    encodeDecision r.decision,
    encodeScope r.scope,
    encodeOption encodeU64 r.minimum,
    Json.bool r.usable
  ]

private def parseExec (j : Json) : Except String Agmi.AnswerLoop.Exec := do
  match ← parseUnitOrdinal j 4 with
  | 0 => pure Agmi.AnswerLoop.Exec.reserved
  | 1 => pure Agmi.AnswerLoop.Exec.notStarted
  | 2 => pure Agmi.AnswerLoop.Exec.completed
  | 3 => pure Agmi.AnswerLoop.Exec.unknown
  | _ => throw "invalid Exec ordinal"

private def parseOrder (j : Json) : Except String Agmi.AnswerLoop.Order := do
  match ← parseUnitOrdinal j 2 with
  | 0 => pure Agmi.AnswerLoop.Order.incumbentFirst
  | 1 => pure Agmi.AnswerLoop.Order.challengerFirst
  | _ => throw "invalid Order ordinal"

private def parsePick (j : Json) : Except String Agmi.AnswerLoop.Pick := do
  match ← parseUnitOrdinal j 3 with
  | 0 => pure Agmi.AnswerLoop.Pick.a
  | 1 => pure Agmi.AnswerLoop.Pick.b
  | 2 => pure Agmi.AnswerLoop.Pick.tie
  | _ => throw "invalid Pick ordinal"

private def parseReason (j : Json) : Except String Agmi.AnswerLoop.Reason := do
  match ← parseUnitOrdinal j 7 with
  | 0 => pure Agmi.AnswerLoop.Reason.strongerMechanism
  | 1 => pure Agmi.AnswerLoop.Reason.betterConstraintFit
  | 2 => pure Agmi.AnswerLoop.Reason.higherOriginality
  | 3 => pure Agmi.AnswerLoop.Reason.clearerPrecision
  | 4 => pure Agmi.AnswerLoop.Reason.tieEquivalent
  | 5 => pure Agmi.AnswerLoop.Reason.challengerRegression
  | 6 => pure Agmi.AnswerLoop.Reason.insufficientEvidence
  | _ => throw "invalid Reason ordinal"

private def parseVerdict (j : Json) : Except String Agmi.AnswerLoop.Verdict := do
  match j with
  | Json.arr elems =>
    if elems.size != 8 then
      throw "A.Verdict expects 8 elements"
    let order ← parseOrder elems[0]!
    let pick ← parsePick elems[1]!
    let reason ← parseReason elems[2]!
    let gradeA ← parseU8 elems[3]!
    let gradeB ← parseU8 elems[4]!
    let rulesA ← parseBool elems[5]!
    let rulesB ← parseBool elems[6]!
    let strict ← parseBool elems[7]!
    pure { order, pick, reason, gradeA, gradeB, rulesA, rulesB, strict }
  | _ => throw "expected array for A.Verdict"

private def parseExposure (j : Json) : Except String Agmi.AnswerLoop.Exposure := do
  match j with
  | Json.arr elems =>
    if elems.size != 4 then
      throw "A.Exposure expects 4 elements"
    let runCap ← parseU64 elems[0]!
    let workCap ← parseU64 elems[1]!
    let runUsed ← parseU64 elems[2]!
    let workUsed ← parseU64 elems[3]!
    pure { runCap, workCap, runUsed, workUsed }
  | _ => throw "expected array for A.Exposure"

private def parseProgress (j : Json) : Except String Agmi.AnswerLoop.Progress := do
  match j with
  | Json.arr elems =>
    if elems.size != 13 then
      throw "A.Progress expects 13 elements"
    let reserved ← parseBool elems[0]!
    let unknown ← parseBool elems[1]!
    let expired ← parseBool elems[2]!
    let incumbent ← parseBool elems[3]!
    let challenger ← parseBool elems[4]!
    let selectNotStarted ← parseBool elems[5]!
    let pitchNotStarted ← parseBool elems[6]!
    let sharpenNotStarted ← parseBool elems[7]!
    let pitches ← parseU8 elems[8]!
    let pitchLimit ← parseU8 elems[9]!
    let sharpens ← parseU8 elems[10]!
    let sharpenLimit ← parseU8 elems[11]!
    let exposure ← parseExposure elems[12]!
    pure {
      reserved, unknown, expired, incumbent, challenger,
      selectNotStarted, pitchNotStarted, sharpenNotStarted,
      pitches, pitchLimit, sharpens, sharpenLimit, exposure
    }
  | _ => throw "expected array for A.Progress"

private def encodeStage (st : Agmi.AnswerLoop.Stage) : Json :=
  let ord : Nat := match st with
    | Agmi.AnswerLoop.Stage.pitch => 0
    | Agmi.AnswerLoop.Stage.sharpen => 1
    | Agmi.AnswerLoop.Stage.select => 2
  Json.arr #[Json.num ord]

private def encodeReason (r : Agmi.AnswerLoop.Reason) : Json :=
  let ord : Nat := match r with
    | Agmi.AnswerLoop.Reason.strongerMechanism => 0
    | Agmi.AnswerLoop.Reason.betterConstraintFit => 1
    | Agmi.AnswerLoop.Reason.higherOriginality => 2
    | Agmi.AnswerLoop.Reason.clearerPrecision => 3
    | Agmi.AnswerLoop.Reason.tieEquivalent => 4
    | Agmi.AnswerLoop.Reason.challengerRegression => 5
    | Agmi.AnswerLoop.Reason.insufficientEvidence => 6
  Json.arr #[Json.num ord]

private def encodeRuling (r : Agmi.AnswerLoop.Ruling) : Json :=
  match r with
  | Agmi.AnswerLoop.Ruling.promote reason => Json.arr #[Json.num 0, encodeReason reason]
  | Agmi.AnswerLoop.Ruling.disqualify => Json.arr #[Json.num 1]
  | Agmi.AnswerLoop.Ruling.keep reason => Json.arr #[Json.num 2, encodeReason reason]
  | Agmi.AnswerLoop.Ruling.tie => Json.arr #[Json.num 3]
  | Agmi.AnswerLoop.Ruling.contradictory => Json.arr #[Json.num 4]
  | Agmi.AnswerLoop.Ruling.rules => Json.arr #[Json.num 5]
  | Agmi.AnswerLoop.Ruling.noImprovement => Json.arr #[Json.num 6]
  | Agmi.AnswerLoop.Ruling.lower => Json.arr #[Json.num 7]

private def encodeStop (s : Agmi.AnswerLoop.Stop) : Json :=
  let ord : Nat := match s with
    | Agmi.AnswerLoop.Stop.planCompleted => 0
    | Agmi.AnswerLoop.Stop.budgetHeadroomExhausted => 1
    | Agmi.AnswerLoop.Stop.deadlineReachedWithIncumbent => 2
    | Agmi.AnswerLoop.Stop.incumbentKeptAfterSlotUnknown => 3
    | Agmi.AnswerLoop.Stop.prelaunchStoppedSelect => 4
    | Agmi.AnswerLoop.Stop.prelaunchStoppedAdditionalPitches => 5
    | Agmi.AnswerLoop.Stop.prelaunchStoppedSharpen => 6
    | Agmi.AnswerLoop.Stop.noValidCandidate => 7
    | Agmi.AnswerLoop.Stop.abortedBudget => 8
    | Agmi.AnswerLoop.Stop.abortedDeadline => 9
    | Agmi.AnswerLoop.Stop.abortedUnknown => 10
    | Agmi.AnswerLoop.Stop.abortedPrelaunch => 11
  Json.arr #[Json.num ord]

private def encodeDirective (d : Agmi.AnswerLoop.Directive) : Json :=
  match d with
  | Agmi.AnswerLoop.Directive.wait => Json.arr #[Json.num 0]
  | Agmi.AnswerLoop.Directive.run st => Json.arr #[Json.num 1, encodeStage st]
  | Agmi.AnswerLoop.Directive.commit stop => Json.arr #[Json.num 2, encodeStop stop]
  | Agmi.AnswerLoop.Directive.close stop => Json.arr #[Json.num 3, encodeStop stop]

private def parseBid (j : Json) : Except String Agmi.Fairness.Bid := do
  match j with
  | Json.arr elems =>
    if elems.size != 4 then
      throw "F.Bid expects 4 elements"
    let served ← parseBool elems[0]!
    let remainingS ← parseU64 elems[1]!
    let subsecNs ← parseU32 elems[2]!
    let dueAt ← parseI64 elems[3]!
    pure { served, remainingS, subsecNs, dueAt }
  | _ => throw "expected array for F.Bid"

private def parseBids (j : Json) : Except String Agmi.Fairness.Bids := do
  match j with
  | Json.arr elems =>
    if elems.size != 3 then
      throw "F.Bids expects 3 elements"
    let b0 ← parseOption parseBid elems[0]!
    let b1 ← parseOption parseBid elems[1]!
    let b2 ← parseOption parseBid elems[2]!
    pure { b0, b1, b2 }
  | _ => throw "expected array for F.Bids"

private def encodeChoice (c : Agmi.Fairness.Choice) : Json :=
  Json.arr #[encodeU8 c.winner, encodeU8 c.resetMask]

private def parseTarget (j : Json) : Except String Agmi.Reconciliation.Target := do
  match ← parseUnitOrdinal j 3 with
  | 0 => pure Agmi.Reconciliation.Target.none
  | 1 => pure Agmi.Reconciliation.Target.pending
  | 2 => pure Agmi.Reconciliation.Target.prepared
  | _ => throw "invalid Target ordinal"

private def parsePage (j : Json) : Except String Agmi.Reconciliation.Page := do
  match ← parseUnitOrdinal j 5 with
  | 0 => pure Agmi.Reconciliation.Page.none
  | 1 => pure Agmi.Reconciliation.Page.found
  | 2 => pure Agmi.Reconciliation.Page.completeAbsent
  | 3 => pure Agmi.Reconciliation.Page.partialPage
  | 4 => pure Agmi.Reconciliation.Page.invalid
  | _ => throw "invalid Page ordinal"

private def encodeJudgeAction (a : Agmi.Reconciliation.JudgeAction) : Json :=
  let ord : Nat := match a with
    | Agmi.Reconciliation.JudgeAction.idle => 0
    | Agmi.Reconciliation.JudgeAction.consume => 1
    | Agmi.Reconciliation.JudgeAction.confirmAbsent => 2
    | Agmi.Reconciliation.JudgeAction.pace => 3
    | Agmi.Reconciliation.JudgeAction.refresh => 4
  Json.arr #[Json.num ord]

private def parseStreak (j : Json) : Except String Agmi.Reconciliation.Streak := do
  match ← parseUnitOrdinal j 3 with
  | 0 => pure Agmi.Reconciliation.Streak.zero
  | 1 => pure Agmi.Reconciliation.Streak.one
  | 2 => pure Agmi.Reconciliation.Streak.two
  | _ => throw "invalid Streak ordinal"

private def encodeStreak (s : Agmi.Reconciliation.Streak) : Json :=
  let ord : Nat := match s with
    | Agmi.Reconciliation.Streak.zero => 0
    | Agmi.Reconciliation.Streak.one => 1
    | Agmi.Reconciliation.Streak.two => 2
  Json.arr #[Json.num ord]

private def parseResponse (j : Json) : Except String Agmi.Reconciliation.Response := do
  match ← parseUnitOrdinal j 5 with
  | 0 => pure Agmi.Reconciliation.Response.missing404
  | 1 => pure Agmi.Reconciliation.Response.other404
  | 2 => pure Agmi.Reconciliation.Response.server5xx
  | 3 => pure Agmi.Reconciliation.Response.transport
  | 4 => pure Agmi.Reconciliation.Response.other
  | _ => throw "invalid Response ordinal"

private def parseObservation (j : Json) : Except String Agmi.Reconciliation.Observation := do
  match j with
  | Json.arr elems =>
    if elems.size != 3 then
      throw "R.Observation expects 3 elements"
    let response ← parseResponse elems[0]!
    let complete ← parseBool elems[1]!
    let cancelled ← parseBool elems[2]!
    pure { response, complete, cancelled }
  | _ => throw "expected array for R.Observation"

private def parseJob (j : Json) : Except String Agmi.Reconciliation.Job := do
  match j with
  | Json.arr elems =>
    if elems.size != 22 then
      throw "R.Job expects 22 elements"
    let pendingJob ← parseBool elems[0]!
    let noTx ← parseBool elems[1]!
    let revisionMatch ← parseBool elems[2]!
    let authorityMatch ← parseBool elems[3]!
    let trustedClock ← parseBool elems[4]!
    let currentEvidence ← parseBool elems[5]!
    let historical ← parseBool elems[6]!
    let nonblocking ← parseBool elems[7]!
    let openCapacity ← parseBool elems[8]!
    let inFlight ← parseBool elems[9]!
    let activeSequence ← parseBool elems[10]!
    let obsPreserves ← parseBool elems[11]!
    let readPreserves ← parseBool elems[12]!
    let streak ← parseStreak elems[13]!
    let boundSince ← parseOption parseI64 elems[14]!
    let first ← parseI64 elems[15]!
    let lastResult ← parseI64 elems[16]!
    let started ← parseI64 elems[17]!
    let now ← parseI64 elems[18]!
    let lastJobOk ← parseOption parseI64 elems[19]!
    let lastOriginOk ← parseOption parseI64 elems[20]!
    let jitter ← parseU16 elems[21]!
    pure {
      pendingJob, noTx, revisionMatch, authorityMatch, trustedClock,
      currentEvidence, historical, nonblocking, openCapacity, inFlight,
      activeSequence, obsPreserves, readPreserves, streak, boundSince,
      first, lastResult, started, now, lastJobOk, lastOriginOk, jitter
    }
  | _ => throw "expected array for R.Job"

private def encodeDecay (d : Agmi.Reconciliation.Decay) : Json :=
  match d with
  | Agmi.Reconciliation.Decay.ordinary => Json.arr #[Json.num 0]
  | Agmi.Reconciliation.Decay.paced cadence dueAt =>
    Json.arr #[Json.num 1, encodeI64 cadence, encodeI64 dueAt]
  | Agmi.Reconciliation.Decay.retired => Json.arr #[Json.num 2]

private def parseSettlement (j : Json) : Except String Agmi.Reconciliation.Settlement := do
  match j with
  | Json.arr elems =>
    if elems.size != 6 then
      throw "R.Settlement expects 6 elements"
    let confirmed ← parseBool elems[0]!
    let tx ← parseBool elems[1]!
    let epoch ← parseOption parseU64 elems[2]!
    let latest ← parseOption parseU64 elems[3]!
    let updated ← parseI64 elems[4]!
    let now ← parseI64 elems[5]!
    pure { confirmed, tx, epoch, latest, updated, now }
  | _ => throw "expected array for R.Settlement"

private def parseDispatch (j : Json) : Except String Agmi.Reconciliation.Dispatch := do
  match j with
  | Json.arr elems =>
    if elems.size != 15 then
      throw "R.Dispatch expects 15 elements"
    let authority ← parseBool elems[0]!
    let account ← parseBool elems[1]!
    let lane ← parseBool elems[2]!
    let generation ← parseBool elems[3]!
    let revision ← parseBool elems[4]!
    let workCurrent ← parseBool elems[5]!
    let enabled ← parseBool elems[6]!
    let permit ← parseBool elems[7]!
    let deadline ← parseBool elems[8]!
    let cadence ← parseBool elems[9]!
    let floor ← parseBool elems[10]!
    let capacity ← parseBool elems[11]!
    let risk ← parseBool elems[12]!
    let committed ← parseBool elems[13]!
    let witness ← parseBool elems[14]!
    pure {
      authority, account, lane, generation, revision, workCurrent, enabled,
      permit, deadline, cadence, floor, capacity, risk, committed, witness
    }
  | _ => throw "expected array for R.Dispatch"

private def parseUVersion (j : Json) : Except String Agmi.UpdatePolicy.Version := do
  match ← parseUnitOrdinal j 3 with
  | 0 => pure Agmi.UpdatePolicy.Version.older
  | 1 => pure Agmi.UpdatePolicy.Version.equal
  | 2 => pure Agmi.UpdatePolicy.Version.newer
  | _ => throw "invalid U.Version ordinal"

private def parseUProbe (j : Json) : Except String Agmi.UpdatePolicy.Probe := do
  match j with
  | Json.arr elems =>
    if elems.size != 7 then
      throw "U.Probe expects 7 elements"
    let protocol ← parseU64 elems[0]!
    let version ← parseUVersion elems[1]!
    let sameDigest ← parseBool elems[2]!
    let dirty ← parseBool elems[3]!
    let prerelease ← parseBool elems[4]!
    let metadata ← parseBool elems[5]!
    let sameCommit ← parseBool elems[6]!
    pure { protocol, version, sameDigest, dirty, prerelease, metadata, sameCommit }
  | _ => throw "expected array for U.Probe"

private def parseUStatus (j : Json) : Except String Agmi.UpdatePolicy.Status := do
  match ← parseUnitOrdinal j 3 with
  | 0 => pure Agmi.UpdatePolicy.Status.ahead
  | 1 => pure Agmi.UpdatePolicy.Status.behind
  | 2 => pure Agmi.UpdatePolicy.Status.other
  | _ => throw "invalid U.Status ordinal"

private def parseUMerge (j : Json) : Except String Agmi.UpdatePolicy.Merge := do
  match ← parseUnitOrdinal j 4 with
  | 0 => pure Agmi.UpdatePolicy.Merge.invalid
  | 1 => pure Agmi.UpdatePolicy.Merge.installed
  | 2 => pure Agmi.UpdatePolicy.Merge.published
  | 3 => pure Agmi.UpdatePolicy.Merge.other
  | _ => throw "invalid U.Merge ordinal"

private def parseUComparison (j : Json) : Except String Agmi.UpdatePolicy.Comparison := do
  match j with
  | Json.arr elems =>
    if elems.size != 6 then
      throw "U.Comparison expects 6 elements"
    let urlExact ← parseBool elems[0]!
    let baseExact ← parseBool elems[1]!
    let status ← parseUStatus elems[2]!
    let merge ← parseUMerge elems[3]!
    let aheadBy ← parseOption parseU64 elems[4]!
    let behindBy ← parseOption parseU64 elems[5]!
    pure { urlExact, baseExact, status, merge, aheadBy, behindBy }
  | _ => throw "expected array for U.Comparison"

private def encodeUOrder (o : Agmi.UpdatePolicy.Order) : Json :=
  let ord : Nat := match o with
    | Agmi.UpdatePolicy.Order.unsupported => 0
    | Agmi.UpdatePolicy.Order.identical => 1
    | Agmi.UpdatePolicy.Order.installedNewer => 2
    | Agmi.UpdatePolicy.Order.dirty => 3
    | Agmi.UpdatePolicy.Order.unreleased => 4
    | Agmi.UpdatePolicy.Order.rebuilt => 5
    | Agmi.UpdatePolicy.Order.versionConflict => 6
    | Agmi.UpdatePolicy.Order.compare => 7
    | Agmi.UpdatePolicy.Order.badBinding => 8
    | Agmi.UpdatePolicy.Order.unverified => 9
    | Agmi.UpdatePolicy.Order.installedAhead => 10
    | Agmi.UpdatePolicy.Order.available => 11
  Json.arr #[Json.num ord]

private def parseUScope (j : Json) : Except String Agmi.UpdatePolicy.Scope := do
  match ← parseUnitOrdinal j 3 with
  | 0 => pure Agmi.UpdatePolicy.Scope.otherPins
  | 1 => pure Agmi.UpdatePolicy.Scope.activeDifferent
  | 2 => pure Agmi.UpdatePolicy.Scope.activeExact
  | _ => throw "invalid U.Scope ordinal"

private def parseUCache (j : Json) : Except String Agmi.UpdatePolicy.Cache := do
  match j with
  | Json.arr elems =>
    if elems.size != 9 then
      throw "U.Cache expects 9 elements"
    let scope ← parseUScope elems[0]!
    let attemptActive ← parseBool elems[1]!
    let selectedDigest ← parseBool elems[2]!
    let success ← parseBool elems[3]!
    let available ← parseBool elems[4]!
    let checked ← parseI64 elems[5]!
    let finished ← parseOption parseI64 elems[6]!
    let due ← parseI64 elems[7]!
    let atTime ← parseI64 elems[8]!
    pure {
      scope, attemptActive, selectedDigest, success, available,
      checked, finished, due, atTime
    }
  | _ => throw "expected array for U.Cache"

private def encodeUNotice (n : Agmi.UpdatePolicy.Notice) : Json :=
  let ord : Nat := match n with
    | Agmi.UpdatePolicy.Notice.hidden => 0
    | Agmi.UpdatePolicy.Notice.stale => 1
    | Agmi.UpdatePolicy.Notice.current => 2
    | Agmi.UpdatePolicy.Notice.available => 3
  Json.arr #[Json.num ord]

private def parseORRequestKind (j : Json) : Except String Agmi.OriginRouting.RequestKind := do
  match ← parseUnitOrdinal j 3 with
  | 0 => pure Agmi.OriginRouting.RequestKind.readGet
  | 1 => pure Agmi.OriginRouting.RequestKind.readNonGet
  | 2 => pure Agmi.OriginRouting.RequestKind.effect
  | _ => throw "invalid OR.RequestKind ordinal"

private def parseOROutcome (j : Json) : Except String Agmi.OriginRouting.AttemptOutcome := do
  match ← parseUnitOrdinal j 7 with
  | 0 => pure Agmi.OriginRouting.AttemptOutcome.preConnectFailure
  | 1 => pure Agmi.OriginRouting.AttemptOutcome.readConnectOrHeaderTimeout
  | 2 => pure Agmi.OriginRouting.AttemptOutcome.stalePooledSocket
  | 3 => pure Agmi.OriginRouting.AttemptOutcome.edgeOutageHttp
  | 4 => pure Agmi.OriginRouting.AttemptOutcome.restrictionOrTerminalHttp
  | 5 => pure Agmi.OriginRouting.AttemptOutcome.postSendOrBodyFailure
  | 6 => pure Agmi.OriginRouting.AttemptOutcome.success
  | _ => throw "invalid OR.AttemptOutcome ordinal"

private def encodeORDisposition (d : Agmi.OriginRouting.Disposition) : Json :=
  let ord : Nat := match d with
    | Agmi.OriginRouting.Disposition.complete => 0
    | Agmi.OriginRouting.Disposition.retryStaleSocket => 1
    | Agmi.OriginRouting.Disposition.advanceOrigin => 2
    | Agmi.OriginRouting.Disposition.stop => 3
  Json.arr #[Json.num ord]

private def parseORGuard (j : Json) : Except String Agmi.OriginRouting.StepGuard := do
  match j with
  | Json.arr elems =>
    if elems.size != 3 then
      throw "OR.StepGuard expects 3 elements"
    let fenceAllowsSecondary ← parseBool elems[0]!
    let deadlineRemaining ← parseBool elems[1]!
    let effectCutoffValid ← parseBool elems[2]!
    pure { fenceAllowsSecondary, deadlineRemaining, effectCutoffValid }
  | _ => throw "expected array for OR.StepGuard"

private def parseORBudget (j : Json) : Except String Agmi.OriginRouting.AttemptBudget := do
  match j with
  | Json.arr elems =>
    if elems.size != 5 then
      throw "OR.AttemptBudget expects 5 elements"
    let originCount := (← parseU8 elems[0]!).val
    let maxAttempts := (← parseU8 elems[1]!).val
    let visitedOrigins := (← parseU8 elems[2]!).val
    let attemptsUsed := (← parseU8 elems[3]!).val
    let staleRetryUsed ← parseBool elems[4]!
    pure { originCount, maxAttempts, visitedOrigins, attemptsUsed, staleRetryUsed }
  | _ => throw "expected array for OR.AttemptBudget"

private def encodeORBudget (b : Agmi.OriginRouting.AttemptBudget) : Json :=
  Json.arr #[
    Json.str (toString b.originCount),
    Json.str (toString b.maxAttempts),
    Json.str (toString b.visitedOrigins),
    Json.str (toString b.attemptsUsed),
    Json.bool b.staleRetryUsed
  ]

private def parseORSticky (j : Json) : Except String Agmi.OriginRouting.StickyState := do
  match j with
  | Json.arr elems =>
    if elems.size != 6 then
      throw "OR.StickyState expects 6 elements"
    let originCount := (← parseU8 elems[0]!).val
    let preferred := (← parseU8 elems[1]!).val
    let stickyActive ← parseBool elems[2]!
    let stickyExpired ← parseBool elems[3]!
    let probeInFlight ← parseBool elems[4]!
    let generation := (← parseU64 elems[5]!).val
    pure { originCount, preferred, stickyActive, stickyExpired, probeInFlight, generation }
  | _ => throw "expected array for OR.StickyState"

private def encodeORSticky (s : Agmi.OriginRouting.StickyState) : Json :=
  Json.arr #[
    Json.str (toString s.originCount),
    Json.str (toString s.preferred),
    Json.bool s.stickyActive,
    Json.bool s.stickyExpired,
    Json.bool s.probeInFlight,
    Json.str (toString s.generation)
  ]

private def encodeORBegin (r : Agmi.OriginRouting.BeginRoute) : Json :=
  Json.arr #[
    encodeORSticky r.state,
    Json.str (toString r.startOrigin),
    Json.bool r.claimedProbe
  ]

private def parseRBBinding (j : Json) : Except String Agmi.Rebind.BindingState := do
  match ← parseUnitOrdinal j 6 with
  | 0 => pure .absent
  | 1 => pure .absentWithEstablishedMarker
  | 2 => pure .presentValid
  | 3 => pure .presentLegacyUnanchored
  | 4 => pure .presentMismatchedIdentityOrDb
  | 5 => pure .malformedOrContradictory
  | _ => throw "invalid RB.BindingState ordinal"

private def parseRBAnchor (j : Json) : Except String Agmi.Rebind.AnchorState := do
  match ← parseUnitOrdinal j 5 with
  | 0 => pure .allExact
  | 1 => pure .uniformDeviceShift
  | 2 => pure .inodesChangedOrMissing
  | 3 => pure .laneGatesOnlyChangedOrMissing
  | 4 => pure .invalidOrUnsafe
  | _ => throw "invalid RB.AnchorState ordinal"

private def parseRBLocation (j : Json) : Except String Agmi.Rebind.LocationRelation := do
  match ← parseUnitOrdinal j 3 with
  | 0 => pure .same
  | 1 => pure .movedOldAbsent
  | 2 => pure .movedOldPresentOrUncertain
  | _ => throw "invalid RB.LocationRelation ordinal"

private def parseRBIntent (j : Json) : Except String Agmi.Rebind.IntentState := do
  match ← parseUnitOrdinal j 6 with
  | 0 => pure .none
  | 1 => pure .matchingPreCommit
  | 2 => pure .matchingCommitted
  | 3 => pure .matchingPublishedUnmarked
  | 4 => pure .matchingFullyPublished
  | 5 => pure .divergentOrCorrupt
  | _ => throw "invalid RB.IntentState ordinal"

private def parseRBObs (j : Json) : Except String Agmi.Rebind.RebindObservation := do
  match j with
  | Json.arr elems =>
    if elems.size != 12 then
      throw "RB.RebindObservation expects 12 elements"
    let journalValid ← parseBool elems[0]!
    let controllerStopped ← parseBool elems[1]!
    let pendingManagedUpdate ← parseBool elems[2]!
    let journalDispatchSeq := (← parseU64 elems[3]!).val
    let bindingDispatchSeq := (← parseU64 elems[4]!).val
    let binding ← parseRBBinding elems[5]!
    let anchors ← parseRBAnchor elems[6]!
    let location ← parseRBLocation elems[7]!
    let intent ← parseRBIntent elems[8]!
    let intentIsLostWitness ← parseBool elems[9]!
    let incrementsSafe ← parseBool elems[10]!
    let bindingSizeSafe ← parseBool elems[11]!
    pure {
      journalValid, controllerStopped, pendingManagedUpdate,
      journalDispatchSeq, bindingDispatchSeq, binding, anchors,
      location, intent, intentIsLostWitness, incrementsSafe, bindingSizeSafe
    }
  | _ => throw "expected array for RB.RebindObservation"

private def encodeRBRefuse (r : Agmi.Rebind.RefuseReason) : Json :=
  let ord : Nat := match r with
    | .journalInvalidOrUnsupported => 0
    | .controllerActiveOrPendingUpdate => 1
    | .witnessAheadOfJournal => 2
    | .identityOrDatabaseMismatch => 3
    | .oldLocationNotAbsent => 4
    | .unsafeOrCorruptAuthority => 5
    | .intentDiverged => 6
    | .approvalMismatch => 7
    | .lostWitnessUnacknowledged => 8
    | .integerOverflow => 9
    | .bindingSizeExceeded => 10
  Json.arr #[Json.num ord]

private def encodeRBClassification (c : Agmi.Rebind.Classification) : Json :=
  match c with
  | .alreadyBound => Json.arr #[Json.num 0]
  | .useExistingAdopt => Json.arr #[Json.num 1]
  | .useExistingDeviceRefresh => Json.arr #[Json.num 2]
  | .relocation => Json.arr #[Json.num 3]
  | .inodeRepair => Json.arr #[Json.num 4]
  | .combinedRelocationAndRepair => Json.arr #[Json.num 5]
  | .laneRepair => Json.arr #[Json.num 6]
  | .lostWitness => Json.arr #[Json.num 7]
  | .interruptedRebind => Json.arr #[Json.num 8]
  | .refuse r => Json.arr #[Json.num 9, encodeRBRefuse r]

private def encodeRBStep (s : Agmi.Rebind.RebindStep) : Json :=
  match s with
  | .refuse r => Json.arr #[Json.num 0, encodeRBRefuse r]
  | .noOpAlreadyBound => Json.arr #[Json.num 1]
  | .delegatedToAdopt => Json.arr #[Json.num 2]
  | .delegatedToDeviceRefresh => Json.arr #[Json.num 3]
  | .syncAnchorsAndStageIntent => Json.arr #[Json.num 4]
  | .commitJournal => Json.arr #[Json.num 5]
  | .publishBinding => Json.arr #[Json.num 6]
  | .markWriter => Json.arr #[Json.num 7]
  | .verifyAndClearIntent => Json.arr #[Json.num 8]
  | .complete => Json.arr #[Json.num 9]
  | .outcomeUncertain => Json.arr #[Json.num 10]

private def parseRBPhase (j : Json) : Except String Agmi.Rebind.ProtocolPhase := do
  match ← parseUnitOrdinal j 6 with
  | 0 => pure .readyToStage
  | 1 => pure .intentPreCommit
  | 2 => pure .journalCommitted
  | 3 => pure .bindingPublished
  | 4 => pure .writerMarked
  | 5 => pure .complete
  | _ => throw "invalid RB.ProtocolPhase ordinal"

private def encodeRBPhase (p : Agmi.Rebind.ProtocolPhase) : Json :=
  let ord : Nat := match p with
    | .readyToStage => 0
    | .intentPreCommit => 1
    | .journalCommitted => 2
    | .bindingPublished => 3
    | .writerMarked => 4
    | .complete => 5
  Json.arr #[Json.num ord]

private def parseRBProtocolState (j : Json) : Except String Agmi.Rebind.ProtocolState := do
  match j with
  | Json.arr elems =>
    if elems.size != 9 then
      throw "RB.ProtocolState expects 9 elements"
    let phase ← parseRBPhase elems[0]!
    let journalPaused ← parseBool elems[1]!
    let journalCommitted ← parseBool elems[2]!
    let anchorsDurable ← parseBool elems[3]!
    let intentDurable ← parseBool elems[4]!
    let bindingPublished ← parseBool elems[5]!
    let writerMarked ← parseBool elems[6]!
    let verified ← parseBool elems[7]!
    let lostWitness ← parseBool elems[8]!
    pure {
      phase, journalPaused, journalCommitted, anchorsDurable,
      intentDurable, bindingPublished, writerMarked, verified, lostWitness
    }
  | _ => throw "expected array for RB.ProtocolState"

private def encodeRBProtocolState (s : Agmi.Rebind.ProtocolState) : Json :=
  Json.arr #[
    encodeRBPhase s.phase,
    Json.bool s.journalPaused,
    Json.bool s.journalCommitted,
    Json.bool s.anchorsDurable,
    Json.bool s.intentDurable,
    Json.bool s.bindingPublished,
    Json.bool s.writerMarked,
    Json.bool s.verified,
    Json.bool s.lostWitness
  ]

private def encodeRBProtocolOutcome (o : Agmi.Rebind.ProtocolOutcome) : Json :=
  match o with
  | .advanced s => Json.arr #[Json.num 0, encodeRBProtocolState s]
  | .refused r => Json.arr #[Json.num 1, encodeRBRefuse r]
  | .outcomeUncertain => Json.arr #[Json.num 2]

private def parseReadDemand (j : Json) : Except String Agmi.ReadDemand.ReadDemand := do
  match j with
  | Json.arr elems =>
    if elems.size != 7 then
      throw "D.ReadDemand expects 7 elements"
    let floor ← parseU64 elems[0]!
    let serviceAt ← parseU64 elems[1]!
    let latestStart ← parseU64 elems[2]!
    let validBefore ← parseOption parseU64 elems[3]!
    let ordinal ← parseU8 elems[4]!
    let urgency ← match ordinal.val with
      | 0 => pure Agmi.ReadDemand.Urgency.blocking
      | 1 => pure Agmi.ReadDemand.Urgency.targeted
      | 2 => pure Agmi.ReadDemand.Urgency.discovery
      | 3 => pure Agmi.ReadDemand.Urgency.background
      | _ => throw "invalid D.Urgency"
    let group ← parseU8 elems[5]!
    let «class» ← parseU8 elems[6]!
    pure { floor, serviceAt, latestStart, validBefore, urgency, group, «class» }
  | _ => throw "expected array for D.ReadDemand"

private def parseAdmission (j : Json) : Except String Agmi.ReadDemand.Admission := do
  match j with
  | Json.arr elems =>
    if elems.size != 7 then
      throw "D.Admission expects 7 elements"
    let current ← parseBool elems[0]!
    let joinable ← parseBool elems[1]!
    let slotFree ← parseBool elems[2]!
    let pressureUntil ← parseU64 elems[3]!
    let probeRequired ← parseBool elems[4]!
    let probeFree ← parseBool elems[5]!
    let reconsiderAt ← parseU64 elems[6]!
    pure { current, joinable, slotFree, pressureUntil, probeRequired, probeFree, reconsiderAt }
  | _ => throw "expected array for D.Admission"

private def encodeReadPlan (plan : Agmi.ReadDemand.Plan) : Json :=
  let (code, tick) : Fin 256 × Option U64 := match plan with
    | .dispatch => (0, none)
    | .join => (1, none)
    | .deferUntil t => (2, some t)
    | .probe => (3, none)
  Json.arr #[encodeU8 code, encodeOption encodeU64 tick]

private def parseBreaker (j : Json) : Except String Agmi.CircuitBreaker.Breaker := do
  match j with
  | Json.arr elems =>
    if elems.size != 6 then
      throw "C.Breaker expects 6 elements"
    let state ← match (← parseU8 elems[0]!).val with
      | 0 => pure Agmi.CircuitBreaker.State.closed
      | 1 => pure Agmi.CircuitBreaker.State.suspect
      | 2 => pure Agmi.CircuitBreaker.State.open
      | 3 => pure Agmi.CircuitBreaker.State.halfOpen
      | _ => throw "invalid C.State"
    let strikes ← parseU8 elems[1]!
    let lastFailure ← parseOption parseU64 elems[2]!
    let «until» ← parseU64 elems[3]!
    let owner ← parseOption parseU64 elems[4]!
    let lastAppliedStartSeq ← parseU64 elems[5]!
    pure { state, strikes, lastFailure, «until», owner, lastAppliedStartSeq }
  | _ => throw "expected array for C.Breaker"

private def encodeBreaker (b : Agmi.CircuitBreaker.Breaker) : Json :=
  let state : Fin 256 := match b.state with
    | .closed => 0
    | .suspect => 1
    | .open => 2
    | .halfOpen => 3
  Json.arr #[encodeU8 state, encodeU8 b.strikes, encodeOption encodeU64 b.lastFailure,
    encodeU64 b.until, encodeOption encodeU64 b.owner, encodeU64 b.lastAppliedStartSeq]

private def parseCEvent (j : Json) : Except String Agmi.CircuitBreaker.Event := do
  match (← parseU8 j).val with
  | 0 => pure .success
  | 1 => pure .outage
  | 2 => pure .serviceUnavailable
  | 3 => pure .neutral
  | 4 => pure .cancelled
  | _ => throw "invalid C.Event"

private def encodeCEvent (e : Agmi.CircuitBreaker.Event) : Json :=
  encodeU8 (match e with
    | .success => 0
    | .outage => 1
    | .serviceUnavailable => 2
    | .neutral => 3
    | .cancelled => 4)

private def parseCObservation (j : Json) : Except String Agmi.CircuitBreaker.ObservationKind := do
  match (← parseU8 j).val with
  | 0 => pure .transportOutage
  | 1 => pure .structured503
  | 2 => pure .http2xxValid
  | 3 => pure .http2xxUnresolved
  | 4 => pure .other
  | _ => throw "invalid C.ObservationKind"

private def parseConcurrencyWindow (j : Json) : Except String Agmi.CircuitBreaker.ConcurrencyWindow := do
  match j with
  | Json.arr elems =>
    if elems.size != 3 then
      throw "C.ConcurrencyWindow expects 3 elements"
    let limit ← parseU8 elems[0]!
    let good ← parseU8 elems[1]!
    let lastCut ← parseOption parseU64 elems[2]!
    pure { limit, good, lastCut }
  | _ => throw "expected array for C.ConcurrencyWindow"

private def encodeConcurrencyWindow (w : Agmi.CircuitBreaker.ConcurrencyWindow) : Json :=
  Json.arr #[encodeU8 w.limit, encodeU8 w.good, encodeOption encodeU64 w.lastCut]

namespace SP

open Agmi.SpoolArbiter

private def parseEnum (values : Array α) (j : Json) : Except String α := do
  let n := (← parseU8 j).val
  if h : n < values.size then
    pure values[n]
  else
    throw "invalid SP enum ordinal"

private def parseIo : Json → Except String IoOutcome :=
  parseEnum (α := IoOutcome) #[.durable, .notCreated, .visibleUncertain, .alreadyExists, .failedUnknown]

private def parseCleanup : Json → Except String CleanupOutcome :=
  parseEnum (α := CleanupOutcome) #[.unlinked, .alreadyAbsent, .synced, .failed, .uncertain]

private def parseCleanupPhase : Json → Except String CleanupPhase :=
  parseEnum (α := CleanupPhase) #[.live, .tombstoneDurable, .liveEntriesRemoved, .dependenciesRemoved,
    .dependenciesSynced, .tombstoneRemoved]

private def encodePhase (p : CleanupPhase) : Json :=
  encodeU8 (match p with
    | .live => 0
    | .tombstoneDurable => 1
    | .liveEntriesRemoved => 2
    | .dependenciesRemoved => 3
    | .dependenciesSynced => 4
    | .tombstoneRemoved => 5)

private def parseDeadline (j : Json) : Except String TimeBand := do
  match j with
  | Json.arr elems =>
    if elems.size != 5 then
      throw "SP deadline expects 5 elements"
    let now ← parseU64 elems[0]!
    let cutoff ← parseU64 elems[1]!
    let expires ← parseU64 elems[2]!
    let minClaim ← parseU64 elems[3]!
    let remaining ← parseU64 elems[4]!
    pure (timeBand now cutoff expires minClaim remaining)
  | _ => throw "expected array for SP deadline"

private def encodeTime (t : TimeBand) : Json :=
  encodeU8 (match t with | .claimable => 0 | .pastClaimCutoff => 1 | .expired => 2)

private def parseObs (j : Json)
    (parseTime : Json → Except String TimeBand :=
      parseEnum (α := TimeBand) #[.claimable, .pastClaimCutoff, .expired]) :
    Except String Observation := do
  match j with
  | Json.arr elems =>
    if elems.size != 12 then
      throw "SP.Observation expects 12 elements"
    let publication ← parseEnum (α := Publication)
      #[.absent, .indexOnly, .visibleUncertain, .visibleDurable, .retired] elems[0]!
    let arbiter ← parseEnum (α := Arbiter)
      #[.missing, .void, .claim, .corrupt, .unreadable] elems[1]!
    let binding ← parseEnum (α := ClaimBinding) #[.matching, .foreign, .unknown] elems[2]!
    let waiter ← parseEnum (α := Waiter) #[.alive, .dead, .unknown] elems[3]!
    let response ← parseEnum (α := ResponseObs)
      #[.missing, .boundOnTime, .boundLate, .malformed, .unbound, .unreadable] elems[4]!
    let terminal ← parseEnum (α := Terminal)
      #[.none, .done, .late, .void, .abandoned, .corrupt] elems[5]!
    let replay ← parseEnum (α := ReplayRelation) #[.identical, .different, .unknown] elems[6]!
    let time ← parseTime elems[7]!
    let policy ← parseEnum (α := TimeoutPolicy) #[.free, .hold] elems[8]!
    let rootMatches ← parseBool elems[9]!
    let requestMatches ← parseBool elems[10]!
    let indexReadable ← parseBool elems[11]!
    pure (Observation.mk publication arbiter binding waiter response terminal replay time
      policy rootMatches requestMatches indexReadable)
  | _ => throw "expected array for SP.Observation"

private def encodeObs (o : Observation) : Json :=
  Json.arr #[
    encodeU8 (match o.publication with
      | .absent => 0 | .indexOnly => 1 | .visibleUncertain => 2 | .visibleDurable => 3 | .retired => 4),
    encodeU8 (match o.arbiter with
      | .missing => 0 | .void => 1 | .claim => 2 | .corrupt => 3 | .unreadable => 4),
    encodeU8 (match o.binding with | .matching => 0 | .foreign => 1 | .unknown => 2),
    encodeU8 (match o.waiter with | .alive => 0 | .dead => 1 | .unknown => 2),
    encodeU8 (match o.response with
      | .missing => 0 | .boundOnTime => 1 | .boundLate => 2
      | .malformed => 3 | .unbound => 4 | .unreadable => 5),
    encodeU8 (match o.terminal with
      | .none => 0 | .done => 1 | .late => 2 | .void => 3 | .abandoned => 4 | .corrupt => 5),
    encodeU8 (match o.replay with | .identical => 0 | .different => 1 | .unknown => 2),
    encodeTime o.time,
    encodeU8 (match o.policy with | .free => 0 | .hold => 1),
    Json.bool o.rootMatches, Json.bool o.requestMatches, Json.bool o.indexReadable]

private def parseProtocolState (j : Json) : Except String ProtocolState := do
  match j with
  | Json.arr elems =>
    if elems.size != 4 then
      throw "SP.ProtocolState expects 4 elements"
    let obs ← parseObs elems[0]!
    let phase ← parseCleanupPhase elems[1]!
    let everClaimed ← parseBool elems[2]!
    let everVisible ← parseBool elems[3]!
    pure { obs, phase, everClaimed, everVisible }
  | _ => throw "expected array for SP.ProtocolState"

private def parseEvent (j : Json) : Except String Agmi.SpoolArbiter.Event := do
  match j with
  | Json.arr elems =>
    if elems.isEmpty then
      throw "empty SP.Event"
    match (← parseU8 elems[0]!).val, elems.size with
    | 0, 4 => pure (.publish (← parseIo elems[1]!) (← parseU8 elems[2]!) (← parseU8 elems[3]!))
    | 1, 2 => pure (.claim (← parseIo elems[1]!))
    | 2, 2 => pure (.withdraw (← parseIo elems[1]!))
    | 3, 1 => pure .respond
    | 4, 1 => pure .collect
    | 5, 1 => pure .crash
    | 6, 1 => pure .timeout
    | 7, 2 => pure (.recover (← parseBool elems[1]!))
    | 8, 2 => pure (.cleanup (← parseCleanup elems[1]!))
    | _, _ => throw "invalid SP.Event"
  | _ => throw "expected array for SP.Event"

private def encodeMeta (s : ProtocolState) : Json :=
  let state := Json.arr #[encodeObs s.obs, encodePhase s.phase,
    Json.bool s.everClaimed, Json.bool s.everVisible]
  Json.arr #[state, Json.bool (supportedState s), Json.bool (notStarted s),
    Json.bool (terminalFence s.obs), Json.str (toString (progressRank s.phase))]

private def encodeCleanup (a : CleanupAction) : Json :=
  let (code, next) : Fin 256 × Option CleanupPhase := match a with
    | .advance p => (0, some p)
    | .retrySamePhase => (1, none)
    | .stopUncertain => (2, none)
  Json.arr #[encodeU8 code, encodeOption encodePhase next]

end SP

private def encodeShift (s : Shift) : Json :=
  let ord : Nat := match s with
    | .exact => 0
    | .uniform => 1
    | .partialRefresh => 2
    | .unsupported => 3
  Json.arr #[Json.num ord]

private def parseLaneGate (j : Json) : Except String Agmi.StoreControl.LaneGate := do
  match j with
  | Json.arr elems =>
    if elems.size != 3 then
      throw "SC.LaneGate expects 3 elements"
    let device ← parseI64 elems[0]!
    let liveDevice ← parseI64 elems[1]!
    let inodeMatches ← parseBool elems[2]!
    pure { device, liveDevice, inodeMatches }
  | _ => throw "expected array for SC.LaneGate"

private def encodeLaneCas (d : Agmi.StoreControl.LaneCasDecision) : Json :=
  let code : Fin 256 := match d.outcome with
    | .invalidRevision => 0
    | .stale => 1
    | .noop => 2
    | .overflow => 3
    | .committed => 4
    | .commitUncertain => 5
  Json.arr #[encodeU8 code, encodeI64 d.revision, Json.bool d.paused]

private def parseSeal (j : Json) : Except String Agmi.StoreControl.SealObservation := do
  match j with
  | Json.arr elems =>
    if elems.isEmpty then
      throw "empty SC.SealObservation"
    match (← parseU8 elems[0]!).val, elems.size with
    | 0, 1 => pure .absent
    | 1, 1 => pure .unreadable
    | 2, 7 =>
      let source ← parseI64 elems[1]!
      let target ← parseOption parseI64 elems[2]!
      let exactKeys ← parseBool elems[3]!
      let evidenceValid ← parseBool elems[4]!
      let tokenMatches ← parseBool elems[5]!
      let complete ← parseBool elems[6]!
      pure (.present { source, target, exactKeys, evidenceValid, tokenMatches, complete })
    | _, _ => throw "invalid SC.SealObservation"
  | _ => throw "expected array for SC.SealObservation"

private def encodeSeal (a : Agmi.StoreControl.SealAdmissibility) : Json :=
  let (code, complete, target) : Fin 256 × Option Bool × Option Agmi.Fairness.I64 := match a with
    | .absent => (0, none, none)
    | .unreadable => (1, none, none)
    | .invalid => (2, none, none)
    | .tokenMismatch c => (3, some c, none)
    | .recoverable t => (4, none, some t)
  Json.arr #[encodeU8 code, encodeOption Json.bool complete, encodeOption encodeI64 target,
    Json.bool (Agmi.StoreControl.blocksCleanup a)]

private def parsePsPhase (j : Json) : Except String Agmi.ProfileSwitch.Phase := do
  match (← parseU8 j).val with
  | 0 => pure .none
  | 1 => pure .prepared
  | 2 => pure .draining
  | 3 => pure .quiesced
  | 4 => pure .selected
  | 5 => pure .restoring
  | 6 => pure .complete
  | n => throw s!"invalid ProfileSwitch.Phase {n}"

private def parsePsSelected (j : Json) : Except String Agmi.ProfileSwitch.SelectedProfile := do
  match (← parseU8 j).val with
  | 0 => pure .source
  | 1 => pure .target
  | 2 => pure .foreign
  | 3 => pure .corrupt
  | n => throw s!"invalid ProfileSwitch.SelectedProfile {n}"

private def parsePsState (j : Json) : Except String Agmi.ProfileSwitch.SwitchState := do
  match j with
  | Json.arr a =>
    if a.size != 6 then
      throw "SwitchState expects 6 elements"
    pure {
      phase := ← parsePsPhase a[0]!
      selected := ← parsePsSelected a[1]!
      cancelled := ← parseBool a[2]!
      targetOriginallyPaused := ← parseBool a[3]!
      explicitResume := ← parseBool a[4]!
      updatePending := ← parseBool a[5]!
    }
  | _ => throw "expected array for SwitchState"

private def parsePsEvidence (j : Json) : Except String Agmi.ProfileSwitch.SwitchEvidence := do
  match j with
  | Json.arr a =>
    if a.size != 10 then
      throw "SwitchEvidence expects 10 elements"
    pure {
      leaseHeld := ← parseBool a[0]!
      sourceAuthorityMatches := ← parseBool a[1]!
      targetAuthorityMatches := ← parseBool a[2]!
      targetValid := ← parseBool a[3]!
      drainVerified := ← parseBool a[4]!
      stoppedVerified := ← parseBool a[5]!
      sourcePauseMatches := ← parseBool a[6]!
      targetIntentMatches := ← parseBool a[7]!
      targetRunningVerified := ← parseBool a[8]!
      targetProfileAware := ← parseBool a[9]!
    }
  | _ => throw "expected array for SwitchEvidence"

private def encodePsAction (a : Agmi.ProfileSwitch.SwitchAction) : Json :=
  let code : Fin 256 := match a with
    | .prepare => 0
    | .drainSource => 1
    | .quiesceSource => 2
    | .commitSelection => 3
    | .restoreSourceAndTarget => 4
    | .verifyAndFinish => 5
    | .recoverSource => 6
    | .hold => 7
  encodeU8 code

private def checkVersionOne (j : Json) : Except String Unit := do
  match j with
  | Json.num n =>
    if n.mantissa == 1 && n.exponent == 0 then
      pure ()
    else
      throw "unsupported protocol version"
  | _ => throw "protocol version must be number"

private def dispatch (op : String) (args : Array Json) : Except String Json := do
  match op with
  | "A.approve" =>
    if args.size != 3 then
      throw "A.approve expects 3 arguments"
    let a ← parseAllowance args[0]!
    let loopMax ← parseU64 args[1]!
    let comparison ← parseBool args[2]!
    pure (Json.bool (approve a loopMax comparison))
  | "A.debit" =>
    if args.size != 1 then
      throw "A.debit expects 1 argument"
    let a ← parseAllowance args[0]!
    pure (encodeOption encodeAllowance (debit a))
  | "A.resolve_verdict" =>
    if args.size != 1 then
      throw "A.resolve_verdict expects 1 argument"
    let v ← parseVerdict args[0]!
    pure (encodeRuling (Agmi.AnswerLoop.resolveVerdict v))
  | "A.eligible" =>
    if args.size != 3 then
      throw "A.eligible expects 3 arguments"
    let valid ← parseBool args[0]!
    let slotVeto ← parseBool args[1]!
    let digestVeto ← parseBool args[2]!
    pure (Json.bool (Agmi.AnswerLoop.eligible valid slotVeto digestVeto))
  | "A.charged" =>
    if args.size != 2 then
      throw "A.charged expects 2 arguments"
    let exec ← parseExec args[0]!
    let launched ← parseBool args[1]!
    pure (Json.bool (Agmi.AnswerLoop.charged exec launched))
  | "A.remaining" =>
    if args.size != 1 then
      throw "A.remaining expects 1 argument"
    let x ← parseExposure args[0]!
    pure (encodeU64 (Agmi.AnswerLoop.remaining x))
  | "A.next_directive" =>
    if args.size != 1 then
      throw "A.next_directive expects 1 argument"
    let p ← parseProgress args[0]!
    pure (encodeDirective (Agmi.AnswerLoop.nextDirective p))
  | "A.clamp" =>
    if args.size != 3 then
      throw "A.clamp expects 3 arguments"
    let slotNs ← parseU64 args[0]!
    let wallNs ← parseU64 args[1]!
    let monoNs ← parseU64 args[2]!
    pure (encodeOption encodeU64 (Agmi.AnswerLoop.clamp slotNs wallNs monoNs))
  | "F.choose" =>
    if args.size != 1 then
      throw "F.choose expects 1 argument"
    let bids ← parseBids args[0]!
    pure (encodeOption encodeChoice (Agmi.Fairness.choose bids))
  | "R.child_depth" =>
    if args.size != 3 then
      throw "R.child_depth expects 3 arguments"
    let depth ← parseU8 args[0]!
    let complete ← parseBool args[1]!
    let cycle ← parseBool args[2]!
    pure (encodeOption encodeU8 (Agmi.Reconciliation.childDepth depth complete cycle))
  | "R.judge" =>
    if args.size != 4 then
      throw "R.judge expects 4 arguments"
    let target ← parseTarget args[0]!
    let page ← parsePage args[1]!
    let current ← parseBool args[2]!
    let due ← parseBool args[3]!
    pure (encodeJudgeAction (Agmi.Reconciliation.judge target page current due))
  | "R.streak" =>
    if args.size != 2 then
      throw "R.streak expects 2 arguments"
    let before ← parseStreak args[0]!
    let obs ← parseObservation args[1]!
    pure (encodeStreak (Agmi.Reconciliation.streak before obs))
  | "R.decay" =>
    if args.size != 1 then
      throw "R.decay expects 1 argument"
    let job ← parseJob args[0]!
    pure (encodeDecay (Agmi.Reconciliation.decay job))
  | "R.closed" =>
    if args.size != 1 then
      throw "R.closed expects 1 argument"
    let s ← parseSettlement args[0]!
    pure (Json.bool (Agmi.Reconciliation.closed s))
  | "R.admit" =>
    if args.size != 1 then
      throw "R.admit expects 1 argument"
    let d ← parseDispatch args[0]!
    pure (Json.bool (Agmi.Reconciliation.eligibleDispatch d))
  | "R.send" =>
    if args.size != 1 then
      throw "R.send expects 1 argument"
    let d ← parseDispatch args[0]!
    pure (Json.bool (Agmi.Reconciliation.send d))
  | "L.cancel" =>
    if args.size != 4 then
      throw "L.cancel expects 4 arguments"
    let old ← parseBool args[0]!
    let command ← parseMutation args[1]!
    let lease ← parseBool args[2]!
    let nonce ← parseBool args[3]!
    pure (Json.bool (cancel old command lease nonce))
  | "L.startup" =>
    if args.size != 2 then
      throw "L.startup expects 2 arguments"
    let s ← parseLifecycleState args[0]!
    let e ← parseLifecycleEvidence args[1]!
    pure (Json.bool (startup s e))
  | "L.initialize" =>
    if args.size != 2 then
      throw "L.initialize expects 2 arguments"
    let s ← parseLifecycleState args[0]!
    let e ← parseLifecycleEvidence args[1]!
    pure (encodeStep («initialize» s e))
  | "L.migration" =>
    if args.size != 2 then
      throw "L.migration expects 2 arguments"
    let s ← parseLifecycleState args[0]!
    let e ← parseLifecycleEvidence args[1]!
    pure (encodeStep (migration s e))
  | "L.advance" =>
    if args.size != 2 then
      throw "L.advance expects 2 arguments"
    let s ← parseLifecycleState args[0]!
    let e ← parseLifecycleEvidence args[1]!
    pure (encodeStep (advance s e))
  | "O.minimum" =>
    if args.size != 2 then
      throw "O.minimum expects 2 arguments"
    let a ← parseOption parseU64 args[0]!
    let b ← parseOption parseU64 args[1]!
    pure (encodeOption encodeU64 (Agmi.Outcome.minimum a b))
  | "O.pending" =>
    if args.size != 1 then
      throw "O.pending expects 1 argument"
    let f ← parseFacts args[0]!
    pure (Json.bool (Agmi.Outcome.pending f))
  | "O.decide" =>
    if args.size != 1 then
      throw "O.decide expects 1 argument"
    let f ← parseFacts args[0]!
    pure (encodeResultFacts (Agmi.Outcome.decide f))
  | "O.registration_floor" =>
    if args.size != 2 then
      throw "O.registration_floor expects 2 arguments"
    let received ← parseU64 args[0]!
    let delay ← parseU64 args[1]!
    pure (encodeU64 (Agmi.Outcome.registrationFloor received delay))
  | "U.order" =>
    if args.size != 2 then
      throw "U.order expects 2 arguments"
    let p ← parseUProbe args[0]!
    let c ← parseOption parseUComparison args[1]!
    pure (encodeUOrder (Agmi.UpdatePolicy.order p c))
  | "U.notice" =>
    if args.size != 1 then
      throw "U.notice expects 1 argument"
    let c ← parseUCache args[0]!
    pure (encodeUNotice (Agmi.UpdatePolicy.notice c))
  | "OR.decide" =>
    if args.size != 4 then
      throw "OR.decide expects 4 arguments"
    let k ← parseORRequestKind args[0]!
    let o ← parseOROutcome args[1]!
    let g ← parseORGuard args[2]!
    let b ← parseORBudget args[3]!
    pure (encodeORDisposition (Agmi.OriginRouting.decideStep k o g b))
  | "OR.budget_next" =>
    if args.size != 1 then
      throw "OR.budget_next expects 1 argument"
    let b ← parseORBudget args[0]!
    pure (encodeOption encodeORBudget (Agmi.OriginRouting.takeNextOrigin b))
  | "OR.budget_stale" =>
    if args.size != 1 then
      throw "OR.budget_stale expects 1 argument"
    let b ← parseORBudget args[0]!
    pure (encodeOption encodeORBudget (Agmi.OriginRouting.claimStaleSocketRetry b))
  | "OR.fence_capture" =>
    if args.size != 2 then
      throw "OR.fence_capture expects 2 arguments"
    let cur := (← parseU64 args[0]!).val
    let pend := (← parseU64 args[1]!).val
    let res := Agmi.OriginRouting.fenceCapture cur pend
    pure (Json.arr #[Json.str (toString res.1), Json.bool res.2])
  | "OR.fence_allows" =>
    if args.size != 4 then
      throw "OR.fence_allows expects 4 arguments"
    let tok := (← parseU64 args[0]!).val
    let elig ← parseBool args[1]!
    let cur := (← parseU64 args[2]!).val
    let pend := (← parseU64 args[3]!).val
    pure (Json.bool (Agmi.OriginRouting.fenceAllows tok elig cur pend))
  | "OR.fence_note" =>
    if args.size != 2 then
      throw "OR.fence_note expects 2 arguments"
    let cur := (← parseU64 args[0]!).val
    let pend := (← parseU64 args[1]!).val
    let res := Agmi.OriginRouting.fenceNoteRestriction cur pend
    pure (Json.arr #[Json.str (toString res.1), Json.str (toString res.2)])
  | "OR.fence_revoke" =>
    if args.size != 2 then
      throw "OR.fence_revoke expects 2 arguments"
    let cur := (← parseU64 args[0]!).val
    let pend := (← parseU64 args[1]!).val
    let res := Agmi.OriginRouting.fenceRevokeAuthority cur pend
    pure (Json.arr #[Json.str (toString res.1), Json.str (toString res.2)])
  | "OR.fence_ack" =>
    if args.size != 2 then
      throw "OR.fence_ack expects 2 arguments"
    let cur := (← parseU64 args[0]!).val
    let pend := (← parseU64 args[1]!).val
    let res := Agmi.OriginRouting.fenceAckDrain cur pend
    pure (Json.arr #[Json.str (toString res.1), Json.str (toString res.2)])
  | "OR.begin" =>
    if args.size != 2 then
      throw "OR.begin expects 2 arguments"
    let s ← parseORSticky args[0]!
    let allowProbe ← parseBool args[1]!
    pure (encodeORBegin (Agmi.OriginRouting.beginRoute s allowProbe))
  | "OR.complete" =>
    if args.size != 6 then
      throw "OR.complete expects 6 arguments"
    let s ← parseORSticky args[0]!
    let startGen := (← parseU64 args[1]!).val
    let wasProbe ← parseBool args[2]!
    let chosen := (← parseU8 args[3]!).val
    let failedOver ← parseBool args[4]!
    let stickyEnabled ← parseBool args[5]!
    pure (encodeORSticky (Agmi.OriginRouting.completeRoute s startGen wasProbe chosen failedOver stickyEnabled))
  | "OR.release" =>
    if args.size != 2 then
      throw "OR.release expects 2 arguments"
    let s ← parseORSticky args[0]!
    let startGen := (← parseU64 args[1]!).val
    pure (encodeORSticky (Agmi.OriginRouting.releaseCancelledProbe s startGen))
  | "RB.classify" =>
    if args.size != 1 then
      throw "RB.classify expects 1 argument"
    let obs ← parseRBObs args[0]!
    pure (encodeRBClassification (Agmi.Rebind.classify obs))
  | "RB.decide" =>
    if args.size != 7 then
      throw "RB.decide expects 7 arguments"
    let obs ← parseRBObs args[0]!
    let approval ← parseBool args[1]!
    let acked ← parseBool args[2]!
    let anchorsSynced ← parseBool args[3]!
    let bindingMatches ← parseBool args[4]!
    let writerMarked ← parseBool args[5]!
    let verifyOk ← parseOption parseBool args[6]!
    pure (encodeRBStep (Agmi.Rebind.decideStep obs approval acked anchorsSynced bindingMatches writerMarked verifyOk))
  | "RB.step" =>
    if args.size != 4 then
      throw "RB.step expects 4 arguments"
    let s ← parseRBProtocolState args[0]!
    let approval ← parseBool args[1]!
    let acked ← parseBool args[2]!
    let verifyOk ← parseBool args[3]!
    pure (encodeRBProtocolOutcome (Agmi.Rebind.protocolStep s approval acked verifyOk))
  | "RB.meta" =>
    if args.size != 1 then
      throw "RB.meta expects 1 argument"
    let s ← parseRBProtocolState args[0]!
    pure (Json.arr #[
      Json.bool (Agmi.Rebind.supportedState s),
      Json.bool (Agmi.Rebind.ordinaryUnpausedWriterCanDispatch s),
      Json.str (toString (Agmi.Rebind.progressRank s.phase))
    ])
  | "P.base_cadence" =>
    if args.size != 5 then
      throw "P.base_cadence expects 5 arguments"
    let poll ← parseU64 args[0]!
    let maxAge ← parseU64 args[1]!
    let jitter ← parseU64 args[2]!
    let purposeOrd ← parseU8 args[3]!
    let purpose ← match purposeOrd.val with
      | 0 => pure Agmi.Pacing.ReadPurpose.ordinary
      | 1 => pure Agmi.Pacing.ReadPurpose.targeted
      | _ => throw "invalid Pacing.ReadPurpose"
    let rawStagger ← parseU64 args[4]!
    let res := Agmi.Pacing.baseCadence poll maxAge jitter purpose rawStagger
    pure (Json.arr #[
      Json.str (toString res.delay.val),
      Json.str (toString res.maxDelay.val),
      Json.str (toString res.spreadWindow.val)
    ])
  | "P.failure_base" =>
    if args.size != 4 then
      throw "P.failure_base expects 4 arguments"
    let configured ← parseU64 args[0]!
    let poll ← parseU64 args[1]!
    let maxAge ← parseU64 args[2]!
    let ordinary ← parseBool args[3]!
    let res := Agmi.Pacing.discoveryFailureBase configured poll maxAge ordinary
    pure (Json.str (toString res.val))
  | "P.clamp_deadline" =>
    if args.size != 6 then
      throw "P.clamp_deadline expects 6 arguments"
    let persistedNextAt ← parseStrictI64Str (← match args[0]! with | Json.str s => pure s | _ => throw "expected i64 str")
    let lastSuccessAt ← parseOption (fun j => match j with | Json.str s => parseStrictI64Str s | _ => throw "expected i64 str") args[1]!
    let backoffFailures ← parseU32 args[2]!
    let backoffNextAt ← parseStrictI64Str (← match args[3]! with | Json.str s => pure s | _ => throw "expected i64 str")
    let serverNotBefore ← parseStrictI64Str (← match args[4]! with | Json.str s => pure s | _ => throw "expected i64 str")
    let maxCeilingSeconds ← parseU64 args[5]!
    let res := Agmi.Pacing.clampDurableDeadline {
      persistedNextAt := persistedNextAt,
      lastSuccessAt := lastSuccessAt,
      backoffFailures := backoffFailures,
      backoffNextAt := backoffNextAt,
      serverNotBefore := serverNotBefore,
      maxCeilingSeconds := maxCeilingSeconds
    }
    pure (encodeI64 res)
  | "P.extension_cap" =>
    if args.size != 8 then
      throw "P.extension_cap expects 8 arguments"
    let poll ← parseU64 args[0]!
    let maxAge ← parseU64 args[1]!
    let jitter ← parseU64 args[2]!
    let configuredCap ← parseU64 args[3]!
    let baseDelay ← parseU64 args[4]!
    let cycleFloorCap ← parseU64 args[5]!
    let participationRemaining ← parseOption parseU64 args[6]!
    let eligible ← parseBool args[7]!
    let res := Agmi.Pacing.optionalExtensionCap {
      poll := poll,
      maxAge := maxAge,
      jitter := jitter,
      configuredCap := configuredCap,
      baseDelay := baseDelay,
      cycleFloorCap := cycleFloorCap,
      participationRemaining := participationRemaining,
      eligible := eligible
    }
    pure (Json.str (toString res.val))
  | "D.plan" =>
    if args.size != 3 then
      throw "D.plan expects 3 arguments"
    let now ← parseU64 args[0]!
    let demand ← parseReadDemand args[1]!
    let admission ← parseAdmission args[2]!
    pure (encodeReadPlan (Agmi.ReadDemand.admitRead now demand admission))
  | "D.mask" =>
    if args.size != 4 then
      throw "D.mask expects 4 arguments"
    let mask ← parseU8 args[0]!
    let winner ← parseOption parseU8 args[1]!
    let resetMask ← parseU8 args[2]!
    let committed ← parseBool args[3]!
    pure (encodeU8 (Agmi.ReadDemand.fairCommitMask mask winner resetMask committed))
  | "D.history" =>
    if args.size != 11 then
      throw "D.history expects 11 arguments"
    let input : Agmi.ReadDemand.HistoryInput := {
      observedOpen := ← parseBool args[0]!
      settlementOpen := ← parseBool args[1]!
      historical := ← parseBool args[2]!
      nonblocking := ← parseBool args[3]!
      capacity := ← parseBool args[4]!
      trusted := ← parseBool args[5]!
      bindingCurrent := ← parseBool args[6]!
      automatic := ← parseBool args[7]!
      lastSuccessS := Agmi.Reconciliation.i64ToInt (← parseI64 args[8]!)
      nowS := Agmi.Reconciliation.i64ToInt (← parseI64 args[9]!)
      repeats := ← parseU8 args[10]!
    }
    pure (encodeOption (fun n => Json.str (toString n)) (Agmi.ReadDemand.historyElectiveDeadline input))
  | "D.idle" =>
    if args.size != 7 then
      throw "D.idle expects 7 arguments"
    let input : Agmi.ReadDemand.IdlePollInput := {
      now := ← parseU64 args[0]!
      base := ← parseU64 args[1]!
      grantUntil := ← parseU64 args[2]!
      evidenceUntil := ← parseU64 args[3]!
      current := ← parseBool args[4]!
      eligible := ← parseBool args[5]!
      invalidated := ← parseBool args[6]!
    }
    let view := Agmi.ReadDemand.evalIdlePoll input
    pure (Json.arr #[encodeU64 view.due, Json.bool view.scheduled, Json.bool view.expired])
  | "D.wake" =>
    if args.size != 3 then
      throw "D.wake expects 3 arguments"
    let floor ← parseU64 args[0]!
    let due ← parseU64 args[1]!
    let wake ← parseU64 args[2]!
    pure (encodeU64 (Agmi.ReadDemand.applyCausalWake floor due wake))
  | "C.event" =>
    if args.size != 8 then
      throw "C.event expects 8 arguments"
    let b ← parseBreaker args[0]!
    let e ← parseCEvent args[1]!
    let now ← parseU64 args[2]!
    let seq ← parseU64 args[3]!
    let owner ← parseOption parseU64 args[4]!
    let gen ← parseBool args[5]!
    let immediate ← parseBool args[6]!
    let stagger ← parseU8 args[7]!
    pure (encodeBreaker (Agmi.CircuitBreaker.applyEvent b e now seq owner gen immediate stagger))
  | "C.claim" =>
    if args.size != 3 then
      throw "C.claim expects 3 arguments"
    let b ← parseBreaker args[0]!
    let now ← parseU64 args[1]!
    let owner ← parseU64 args[2]!
    let res := Agmi.CircuitBreaker.claimProbe b now owner
    pure (Json.arr #[encodeBreaker res.breaker, Json.bool res.won])
  | "C.claim_scopes" =>
    if args.size != 5 then
      throw "C.claim_scopes expects 5 arguments"
    let aggregate ← parseBreaker args[0]!
    let origin ← parseBreaker args[1]!
    let «class» ← parseBreaker args[2]!
    let now ← parseU64 args[3]!
    let owner ← parseU64 args[4]!
    let res := Agmi.CircuitBreaker.claimScopes aggregate origin «class» now owner
    pure (Json.arr #[encodeBreaker res.aggregate, encodeBreaker res.origin, encodeBreaker res.class,
      encodeU8 res.acquiredMask, Json.bool res.won])
  | "C.release" =>
    if args.size != 5 then
      throw "C.release expects 5 arguments"
    let b ← parseBreaker args[0]!
    let owner ← parseU64 args[1]!
    let gen ← parseBool args[2]!
    let sent ← parseBool args[3]!
    let now ← parseU64 args[4]!
    pure (encodeBreaker (Agmi.CircuitBreaker.releaseProbe b owner gen sent now))
  | "C.scope" =>
    if args.size != 2 then
      throw "C.scope expects 2 arguments"
    let kind ← parseCObservation args[0]!
    let restricted ← parseBool args[1]!
    let res := Agmi.CircuitBreaker.routeObservationScope kind restricted
    pure (Json.arr #[encodeOption encodeCEvent res.originEvent, encodeOption encodeCEvent res.classEvent,
      encodeCEvent res.windowEvent])
  | "C.window" =>
    if args.size != 4 then
      throw "C.window expects 4 arguments"
    let w ← parseConcurrencyWindow args[0]!
    let now ← parseU64 args[1]!
    let e ← parseCEvent args[2]!
    let aggregateOpen ← parseBool args[3]!
    pure (encodeConcurrencyWindow (Agmi.CircuitBreaker.updateWindow w now e aggregateOpen))
  | "C.budget" =>
    if args.size != 4 then
      throw "C.budget expects 4 arguments"
    let n ← parseU8 args[0]!
    let maximum ← parseU8 args[1]!
    let active ← parseU8 args[2]!
    let probe ← parseBool args[3]!
    pure (encodeU8 (Agmi.CircuitBreaker.filteredAttemptBudget n maximum active probe))
  | "C.keep" =>
    if args.size != 5 then
      throw "C.keep expects 5 arguments"
    let effect ← parseBool args[0]!
    let isFirst ← parseBool args[1]!
    let now ← parseU64 args[2]!
    let first ← parseOption parseU64 args[3]!
    let candidate ← parseOption parseU64 args[4]!
    pure (Json.bool (Agmi.CircuitBreaker.keepCandidate effect isFirst now first candidate))
  | "SP.publish" =>
    if args.size != 1 then
      throw "SP.publish expects 1 argument"
    let outcome ← SP.parseIo args[0]!
    pure (encodeU8 (match Agmi.SpoolArbiter.classifyPublish outcome with
      | .notStarted => 0 | .«await» => 1 | .unknown => 2))
  | "SP.claim" =>
    if args.size != 1 then
      throw "SP.claim expects 1 argument"
    let obs ← SP.parseObs args[0]! SP.parseDeadline
    let code : Fin 256 := match Agmi.SpoolArbiter.claimAction obs with
      | .publish => 0 | .confirmOwner => 1 | .tooLate => 2 | .gone => 3
      | .lost => 4 | .conflict => 5 | .fault => 6
    pure (Json.arr #[SP.encodeTime obs.time, encodeU8 code])
  | "SP.withdraw" =>
    if args.size != 2 then
      throw "SP.withdraw expects 2 arguments"
    let obs ← SP.parseObs args[0]!
    let outcome ← SP.parseIo args[1]!
    pure (encodeU8 (match Agmi.SpoolArbiter.withdrawAction obs outcome with
      | .provenVoid => 0 | .claimedOrUncertain => 1 | .fault => 2))
  | "SP.collect" =>
    if args.size != 1 then
      throw "SP.collect expects 1 argument"
    let obs ← SP.parseObs args[0]!
    pure (encodeU8 (match Agmi.SpoolArbiter.collectAction obs with
      | .wait => 0 | .recordDone => 1 | .recordLate => 2 | .rejectUnknown => 3))
  | "SP.replay" =>
    if args.size != 1 then
      throw "SP.replay expects 1 argument"
    let obs ← SP.parseObs args[0]!
    pure (encodeU8 (match Agmi.SpoolArbiter.replayAction obs with
      | .acknowledge => 0 | .conflict => 1 | .void => 2 | .fault => 3 | .publish => 4))
  | "SP.recover" =>
    if args.size != 2 then
      throw "SP.recover expects 2 arguments"
    let obs ← SP.parseObs args[0]!
    let confirmed ← parseBool args[1]!
    pure (encodeU8 (match Agmi.SpoolArbiter.recoveryAction obs confirmed with
      | .retain => 0 | .voidDead => 1 | .terminalizeLate => 2
      | .abandonExpired => 3 | .quarantine => 4 | .refuse => 5))
  | "SP.cleanup" =>
    if args.size != 2 then
      throw "SP.cleanup expects 2 arguments"
    let phase ← SP.parseCleanupPhase args[0]!
    let outcome ← SP.parseCleanup args[1]!
    pure (SP.encodeCleanup (Agmi.SpoolArbiter.cleanupStep phase outcome))
  | "SP.meta" =>
    if args.size != 2 then
      throw "SP.meta expects 2 arguments"
    let state ← SP.parseProtocolState args[0]!
    let event ← SP.parseEvent args[1]!
    pure (SP.encodeMeta (Agmi.SpoolArbiter.stepTransition state event))
  | "SC.anchor" =>
    if args.size != 2 then
      throw "SC.anchor expects 2 arguments"
    let writer ← parseOption parseBool args[0]!
    let admission ← parseOption parseBool args[1]!
    pure (encodeShift (Agmi.StoreControl.classifyAnchorShift writer admission))
  | "SC.lane" =>
    if args.size != 8 then
      throw "SC.lane expects 8 arguments"
    let answer ← parseLaneGate args[0]!
    let judge ← parseLaneGate args[1]!
    let mine ← parseLaneGate args[2]!
    let stateValid ← parseBool args[3]!
    let shiftPermitted ← parseBool args[4]!
    let parentMatches ← parseBool args[5]!
    let bindingMatches ← parseBool args[6]!
    let anchorsMatch ← parseBool args[7]!
    pure (encodeShift (Agmi.StoreControl.classifyLaneShift
      { answer, judge, mine, stateValid, shiftPermitted, parentMatches, bindingMatches, anchorsMatch }))
  | "SC.combine" =>
    if args.size != 3 then
      throw "SC.combine expects 3 arguments"
    let lane ← parseShift args[0]!
    let anchor ← parseShift args[1]!
    let version ← parseI64 args[2]!
    pure (encodeShift (Agmi.StoreControl.combineSourceShifts lane anchor version))
  | "SC.cas" =>
    if args.size != 5 then
      throw "SC.cas expects 5 arguments"
    let revision ← parseI64 args[0]!
    let paused ← parseBool args[1]!
    let requested ← parseBool args[2]!
    let tokenMatches ← parseBool args[3]!
    let postCommitVerified ← parseBool args[4]!
    pure (encodeLaneCas (Agmi.StoreControl.decideLaneCas
      { revision, paused, requested, tokenMatches, postCommitVerified }))
  | "SC.seal" =>
    if args.size != 1 then
      throw "SC.seal expects 1 argument"
    let obs ← parseSeal args[0]!
    pure (encodeSeal (Agmi.StoreControl.classifySealAdmissibility obs))
  | "PS.next" =>
    if args.size != 2 then
      throw "PS.next expects 2 arguments"
    let s ← parsePsState args[0]!
    let e ← parsePsEvidence args[1]!
    pure (encodePsAction (Agmi.ProfileSwitch.nextAction s e))
  | "PS.startup" =>
    if args.size != 5 then
      throw "PS.startup expects 5 arguments"
    let sm ← parseBool args[0]!
    let rv ← parseBool args[1]!
    let ph ← parsePsPhase args[2]!
    let up ← parseBool args[3]!
    let am ← parseBool args[4]!
    pure (Json.bool (Agmi.ProfileSwitch.startupAllowed sm rv ph up am))
  | "PS.restore_source" =>
    if args.size != 3 then
      throw "PS.restore_source expects 3 arguments"
    let s ← parsePsState args[0]!
    let e ← parsePsEvidence args[1]!
    let owned ← parseBool args[2]!
    pure (Json.bool (Agmi.ProfileSwitch.mayRestoreSourcePause s e owned))
  | "PS.resume_target" =>
    if args.size != 2 then
      throw "PS.resume_target expects 2 arguments"
    let s ← parsePsState args[0]!
    let e ← parsePsEvidence args[1]!
    pure (Json.bool (Agmi.ProfileSwitch.mayResumeTarget s e))
  | "PS.downgrade" =>
    if args.size != 3 then
      throw "PS.downgrade expects 3 arguments"
    let na ← parseBool args[0]!
    let ta ← parseBool args[1]!
    let sp ← parseBool args[2]!
    pure (Json.bool (Agmi.ProfileSwitch.downgradeAllowed na ta sp))
  | _ => throw s!"unknown op {op}"

private def handleLine (line : String) : Except String String := do
  let parsed ← Json.parse line
  match parsed with
  | Json.arr elems =>
    if elems.size != 4 then
      throw "request must be 4-element array"
    checkVersionOne elems[0]!
    let caseId ← match elems[1]! with
      | Json.str s =>
        if validCaseId s then pure s else throw "invalid case id"
      | _ => throw "case id must be string"
    let op ← match elems[2]! with
      | Json.str s => pure s
      | _ => throw "op must be string"
    let args ← match elems[3]! with
      | Json.arr a => pure a
      | _ => throw "args must be array"
    let result ← dispatch op args
    let reply := Json.arr #[Json.num 1, Json.str caseId, Json.arr #[result]]
    pure reply.compress
  | _ => throw "request must be JSON array"

private def readBoundedLine (stdin : IO.FS.Stream) : IO (Option (Except String String)) := do
  let mut buf : ByteArray := ByteArray.empty
  let mut sawLf := false
  while true do
    let chunk ← stdin.read 1
    if chunk.isEmpty then
      if buf.isEmpty then
        return none
      else
        return some (Except.error "partial final line without LF")
    let b := chunk[0]!
    if b == 10 then
      sawLf := true
      break
    if buf.size >= maxLineBytes then
      return some (Except.error "line exceeds 16384 byte limit")
    buf := buf.push b
  if !sawLf then
    return some (Except.error "missing LF terminator")
  match String.fromUTF8? buf with
  | none => return some (Except.error "invalid UTF-8")
  | some s => return some (Except.ok s)

def main : IO UInt32 := do
  let stdin ← IO.getStdin
  let stdout ← IO.getStdout
  let stderr ← IO.getStderr
  let mut lineNo : Nat := 0
  while true do
    let next ← readBoundedLine stdin
    match next with
    | none => break
    | some (Except.error err) =>
      lineNo := lineNo + 1
      stderr.putStrLn s!"line {lineNo}: {err}"
      return 1
    | some (Except.ok raw) =>
      lineNo := lineNo + 1
      match handleLine raw with
      | Except.error err =>
        stderr.putStrLn s!"line {lineNo}: {err}"
        return 1
      | Except.ok out =>
        stdout.putStrLn out
        stdout.flush
  return 0
