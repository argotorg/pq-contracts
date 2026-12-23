import LeanSphincs.TraceMain
import FeSphincs.Gas

/-!
# Common facts for the standalone 160-bit verifier

A cursor `RP` records execution from the start of a call to the specified EVM
state, with an upper bound on gas spent apart from expansion of memory.
-/

open Ethereum Ethereum.EVM Reasoning.Theory Reasoning.Reach

namespace FeSphincs

open LeanSphincs leanSphincs leanSphincs.Spec

set_option maxRecDepth 2000000

/-- The stack bound of a block summary. -/
macro "fstk" : tactic => `(tactic| first | omega | (simp only [List.length_cons]; omega))

/-- The word of a Boolean. -/
def bw (b : Bool) : UInt256 := if b then UInt256.ofNat 1 else UInt256.ofNat 0

/-- The two child slots of a node, as the code builds the word. The canonical body keeps it on the stack. -/
abbrev SLW : UInt256 := UInt256.shiftLeft (UInt256.ofNat 5407) (UInt256.ofNat 241)

/-- A level hash stays in the memory of `RP`, on either side. -/
theorem slot_ok1 {s : UInt256} {p : Prop} [Decidable p] (hs : s = if p then UInt256.ofNat 42 else UInt256.ofNat 62) :
    s.toNat + (⟨32⟩ : UInt256).toNat ≤ 32 * maxWords ∧
      (UInt256.sub (UInt256.ofNat 104) s).toNat + (UInt256.ofNat 20).toNat ≤ 32 * maxWords := by
  subst hs; split_ifs <;> decide

theorem slot_ok2 {s : UInt256} {p : Prop} [Decidable p] (hs : s = if p then UInt256.ofNat 42 else UInt256.ofNat 62) :
    s.toNat + (⟨32⟩ : UInt256).toNat ≤ 32 * maxWords ∧
      (UInt256.sub (UInt256.ofNat 104) s).toNat + (UInt256.ofNat 20).toNat ≤ 32 * maxWords ∧ ((UInt256.ofNat 20).toNat + 31) / 32 ≤ 1 := by
  subst hs; split_ifs <;> decide

/-- `P[10:20]` as the top 10 bytes of a word. -/
def PBase (pb : UInt256) (P : Bytes) : Prop := wb32 pb (P.drop 10 ++ List.replicate 22 0)


end FeSphincs
