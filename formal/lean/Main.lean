import Lean.Data.Json
import Agmi

open Lean
open Agmi.AnswerLoop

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
