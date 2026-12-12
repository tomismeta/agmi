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
