module
prelude
public import Trusted.MirSemantics

@[expose] public section

namespace Spec

open Trusted.MirAst Trusted.MirSemantics

def expectedSignalId (bits : BitVec 128) : BitVec 128 :=
  if bits.toNat = 0 ∨ 2147483647 < bits.toNat then
    BitVec.ofNat 128 0
  else
    bits

noncomputable def returnsSignalId (program : Program) : Prop :=
  ∀ (bits : BitVec 128),
    truncateBits .i32 bits = bits →
      let input : Val := .scalar ⟨.i32, false, bits⟩
      let call : Query := { args := [input] }
      let entry := entryProgForBody program 0
      let expected : TerminalOut :=
        .returned ⟨.scalar ⟨.i32, false, expectedSignalId bits⟩, ⟨[]⟩⟩
      SatisfiesPost entry call (fun outcome => outcome = expected) ∧
        (¬ Diverges entry call) ∧ Behavior entry call expected

noncomputable def specs : Specs where
  safety := fun _ _ => True
  property := returnsSignalId

end Spec

end
