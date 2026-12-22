module
prelude
public import Expected
import Anneal.MirWp
import Anneal.MirSymExec
import Anneal.InitLemmas

namespace Proof

open Trusted.MirAst Trusted.MirSemantics Anneal.MirWp Anneal.MirSymExec Anneal.MirTotal

private abbrev symVar : SymScalar := .var 0 .i32 false
private abbrev symZero : SymScalar := .lit ⟨.i32, false, BitVec.ofNat 128 0⟩
private abbrev symMax : SymScalar := .lit ⟨.i32, false, BitVec.ofNat 128 2147483647⟩
private abbrev zeroVal : SymVal := .conc (.scalar ⟨.i32, false, BitVec.ofNat 128 0⟩)
private abbrev eqZero : SymBool := .cmp .eq symVar symZero
private abbrev gtMax : SymBool := .cmp .gt symVar symMax

private abbrev signalPaths : List (SymBool × SymVal) :=
  [ (.bin .bitAnd (.not eqZero) gtMax, zeroVal),
    (.bin .bitAnd (.not eqZero) (.not gtMax), .scalar symVar),
    (eqZero, zeroVal) ]

private theorem signalPaths_run :
    symRunPaths Captured.body_0 20 (.lit true)
      (symEntry Captured.body_0 [.scalar symVar]) = some signalPaths := rfl

private theorem bits_lt_32 {bits : BitVec 128}
    (hT : truncateBits .i32 bits = bits) : bits.toNat < 2 ^ 32 := by
  have h := congrArg BitVec.toNat hT
  rw [toNat_truncateBits] at h
  rw [← h]
  exact Nat.mod_lt _ (by decide)

private theorem eval_var {bits : BitVec 128}
    (hT : truncateBits .i32 bits = bits) {env : SymEnv}
    (hEnv : env 0 = .scalar ⟨.i32, false, bits⟩) :
    symVar.eval env = ⟨.i32, false, bits⟩ := by
  dsimp only [symVar, SymScalar.eval]
  rw [hEnv]
  dsimp only
  rw [truncateBitsComp_eq, hT]

private theorem eval_zero (env : SymEnv) :
    symZero.eval env = ⟨.i32, false, BitVec.ofNat 128 0⟩ := by
  dsimp only [symZero, SymScalar.eval]
  rfl

private theorem eval_max (env : SymEnv) :
    symMax.eval env = ⟨.i32, false, BitVec.ofNat 128 2147483647⟩ := by
  dsimp only [symMax, SymScalar.eval]
  rfl

private theorem eval_eq_zero {bits : BitVec 128}
    (hT : truncateBits .i32 bits = bits) {env : SymEnv}
    (hEnv : env 0 = .scalar ⟨.i32, false, bits⟩) :
    eqZero.eval env = decide (bits.toNat = 0) := by
  have hLt := bits_lt_32 hT
  have hVar := eval_var hT hEnv
  have hZero := eval_zero env
  dsimp only [eqZero, SymBool.eval]
  rw [hVar, hZero, evalBinOpComp_eq,
    (evalBinOp_cmp_eq .i32 false bits (BitVec.ofNat 128 0)).1]
  dsimp only
  rw [decodeScalar_unsigned_of_lt hLt]
  have h0 : decodeScalar ⟨.i32, false, BitVec.ofNat 128 0⟩ = Int.ofNat 0 := by
    rw [decodeScalar_unsigned_of_lt (by decide)]
    rfl
  rw [h0]
  cases Nat.decEq bits.toNat 0 with
  | isTrue h =>
    rw [h]
    rfl
  | isFalse h =>
    rw [decide_eq_false h]
    change (Int.ofNat bits.toNat == Int.ofNat 0) = false
    cases hb : (Int.ofNat bits.toNat == Int.ofNat 0) with
    | false => rfl
    | true =>
      have hEq : Int.ofNat bits.toNat = Int.ofNat 0 := eq_of_beq hb
      have hEqNat : bits.toNat = 0 := congrArg Int.natAbs hEq
      exact absurd hEqNat h

private theorem gt_decide (n : Nat) :
    decide (Int.ofNat n > Int.ofNat 2147483647) =
      decide (n > 2147483647) := by
  change decide (Int.ofNat 2147483647 < Int.ofNat n) =
    decide (2147483647 < n)
  cases Nat.decLt 2147483647 n with
  | isTrue h =>
    have hi : Int.ofNat 2147483647 < Int.ofNat n :=
      (Anneal.InitLemmas.int_ofNat_lt_iff 2147483647 n).mpr h
    simp [h]
    exact hi
  | isFalse h =>
    have hi : ¬ Int.ofNat 2147483647 < Int.ofNat n :=
      fun hc => h ((Anneal.InitLemmas.int_ofNat_lt_iff 2147483647 n).mp hc)
    simp [h]
    exact hi

private theorem eval_gt_max {bits : BitVec 128}
    (hT : truncateBits .i32 bits = bits) {env : SymEnv}
    (hEnv : env 0 = .scalar ⟨.i32, false, bits⟩) :
    gtMax.eval env = decide (bits.toNat > 2147483647) := by
  have hLt := bits_lt_32 hT
  have hVar := eval_var hT hEnv
  have hMax := eval_max env
  dsimp only [gtMax, SymBool.eval]
  rw [hVar, hMax, evalBinOpComp_eq,
    (evalBinOp_cmp_eq .i32 false bits (BitVec.ofNat 128 2147483647)).2.2.2.2.1]
  dsimp only
  rw [decodeScalar_unsigned_of_lt hLt]
  have hMaxDec :
      decodeScalar ⟨.i32, false, BitVec.ofNat 128 2147483647⟩ =
        Int.ofNat 2147483647 := by
    rw [decodeScalar_unsigned_of_lt (by decide)]
    rfl
  rw [hMaxDec, gt_decide]

private theorem eval_and (a b : SymBool) (env : SymEnv) :
    (SymBool.bin .bitAnd a b).eval env = (a.eval env && b.eval env) := rfl

private theorem eval_not (a : SymBool) (env : SymEnv) :
    (SymBool.not a).eval env = !(a.eval env) := rfl

private theorem paths_result {bits : BitVec 128}
    (hT : truncateBits .i32 bits = bits) {pc : SymBool} {out : SymVal}
    (hMem : (pc, out) ∈ signalPaths) {env : SymEnv}
    (hEnv : env 0 = .scalar ⟨.i32, false, bits⟩)
    (hPc : pc.eval env = true) :
    out.eval env = .scalar ⟨.i32, false, Spec.expectedSignalId bits⟩ := by
  have hEq := eval_eq_zero hT hEnv
  have hGt := eval_gt_max hT hEnv
  unfold signalPaths at hMem
  cases hMem with
  | head _ =>
    have hCond := hPc
    rw [eval_and, eval_not, hEq, hGt] at hCond
    have hGtBits : bits.toNat > 2147483647 := by
      cases hGtD : decide (bits.toNat > 2147483647) with
      | false =>
        rw [hGtD] at hCond
        simp at hCond
      | true => exact of_decide_eq_true hGtD
    dsimp only [SymVal.eval, zeroVal]
    simp [Spec.expectedSignalId, hGtBits]
  | tail _ hTail =>
    cases hTail with
    | head _ =>
      have hCond := hPc
      rw [eval_and, eval_not, eval_not, hEq, hGt] at hCond
      have hNot0 : bits.toNat ≠ 0 := by
        cases hEqD : decide (bits.toNat = 0) with
        | true =>
          rw [hEqD] at hCond
          simp at hCond
        | false => exact of_decide_eq_false hEqD
      have hNotGt : ¬ bits.toNat > 2147483647 := by
        cases hGtD : decide (bits.toNat > 2147483647) with
        | true =>
          rw [hGtD] at hCond
          simp at hCond
        | false => exact of_decide_eq_false hGtD
      dsimp only [SymVal.eval]
      rw [eval_var hT hEnv]
      simp [Spec.expectedSignalId, hNot0, hNotGt]
    | tail _ hTail2 =>
      cases hTail2 with
      | head _ =>
        have hCond := hPc
        rw [hEq] at hCond
        have hZeroBits : bits.toNat = 0 := of_decide_eq_true hCond
        dsimp only [SymVal.eval, zeroVal]
        simp [Spec.expectedSignalId, hZeroBits]
      | tail _ hNil => cases hNil

private theorem args_valid (bits : BitVec 128)
    (hT : truncateBits .i32 bits = bits) :
    ValidEntryArgs Captured.body_0 [.scalar ⟨.i32, false, bits⟩] := by
  unfold ValidEntryArgs
  have hTys :
      (Captured.body_0.locals.drop 1).take Captured.body_0.argumentCount =
        [.int .i32 false] := rfl
  rw [hTys]
  change (checkVal (.scalar ⟨.i32, false, bits⟩) (.int .i32 false) &&
    checkArgsMatch [] []) = true
  rw [checkVal_int_iff.mpr ⟨bits, rfl, hT⟩]
  rfl

private theorem valid_args_inv {args : List Val}
    (h : ValidEntryArgs Captured.body_0 args) :
    ∃ bits : BitVec 128,
      args = [.scalar ⟨.i32, false, bits⟩] ∧ truncateBits .i32 bits = bits := by
  unfold ValidEntryArgs at h
  have hTys :
      (Captured.body_0.locals.drop 1).take Captured.body_0.argumentCount =
        [.int .i32 false] := rfl
  rw [hTys] at h
  have hPeel := checkArgsMatch_cons_iff.mp h
  let ⟨v, rest, hArgs, hv, hRest⟩ := hPeel
  have hRestNil : rest = [] := checkArgsMatch_nil_iff.mp hRest
  rw [hRestNil] at hArgs
  let ⟨outBits, hVal, hTrunc⟩ := checkVal_int_iff.mp hv
  rw [hVal] at hArgs
  exact ⟨outBits, hArgs, hTrunc⟩

private theorem signal_result {bits : BitVec 128}
    (hT : truncateBits .i32 bits = bits) :
    let call : Query := { args := [.scalar ⟨.i32, false, bits⟩] }
    let expected : TerminalOut :=
      .returned ⟨.scalar ⟨.i32, false, Spec.expectedSignalId bits⟩, ⟨[]⟩⟩
    SatisfiesPost (entryProgForBody Captured.program 0) call
        (fun outcome => outcome = expected) ∧
      (¬ Diverges (entryProgForBody Captured.program 0) call) ∧
      Behavior (entryProgForBody Captured.program 0) call expected := by
  let env : SymEnv := fun _ => .scalar ⟨.i32, false, bits⟩
  have hEnv : env 0 = .scalar ⟨.i32, false, bits⟩ := rfl
  have hArgsMap :
      ([.scalar symVar] : List SymVal).map (SymVal.eval env) =
        [.scalar ⟨.i32, false, bits⟩] := by
    dsimp only [List.map, SymVal.eval]
    rw [eval_var hT hEnv]
  have hValid := args_valid bits hT
  have hAdm : BodyStaticAdmitted Captured.program Captured.body_0 = true := rfl
  have hBody :
      Trusted.MirSemantics.getElem? Captured.program.bodies 0 =
        some Captured.body_0 := rfl
  have hSound := symRunPaths_sound rfl signalPaths_run env rfl
  let ⟨res, hMem, hResPc, hExecutes⟩ := hSound
  have hOut := paths_result hT hMem hEnv hResPc
  rw [symEntry_toState, hArgsMap, hOut] at hExecutes
  have hRunsExists : ∃ fuel, RunsFrom Captured.body_0 fuel
      (mkState 0 0 (initLocalsLoop Captured.body_0
        [.scalar ⟨.i32, false, bits⟩] 0 Captured.body_0.locals))
      (.scalar ⟨.i32, false, Spec.expectedSignalId bits⟩) :=
    executes_iff_wpState.mp hExecutes
  let ⟨fuel, hRuns⟩ := hRunsExists
  have hExecProg :
      execProg (entryProgForBody Captured.program 0) fuel
        { args := [.scalar ⟨.i32, false, bits⟩] }
        (fun outcome =>
          outcome = .returned
            ⟨.scalar ⟨.i32, false, Spec.expectedSignalId bits⟩, ⟨[]⟩⟩) := by
    unfold execProg
    rw [initState_entryProgForBody hBody hAdm hValid]
    exact execOutcomeState_entryProg_of_noFault hBody
      (isSingleFrame0_mkState 0 0 _) hRuns
  have hAll := spec_and_behavior_of_wp_eq (wpProg_of_execProg hExecProg)
  exact ⟨hAll.2.2.2 _ rfl, hAll.2.2.1, hAll.2.1⟩

public theorem verify : Expected.claim := by
  refine ⟨rfl, rfl, rfl, rfl, rfl, rfl, ?_, ?_⟩
  · intro defId body hBody
    cases defId with
    | zero =>
      have hz :
          Trusted.MirSemantics.getElem? Captured.program.bodies 0 =
            some Captured.body_0 := rfl
      have hBody' :
          Trusted.MirSemantics.getElem? Captured.program.bodies 0 = some body :=
        hBody
      rw [hz] at hBody'
      have hEq : body = Captured.body_0 := (Option.some.inj hBody').symm
      subst hEq
      refine ⟨rfl, rfl, ?_⟩
      intro args hValid _
      let ⟨bits, hArgs, hT⟩ := valid_args_inv hValid
      rw [hArgs]
      exact (signal_result hT).1.1
    | succ _ => cases hBody
  · intro bits hT
    exact signal_result hT

end Proof
