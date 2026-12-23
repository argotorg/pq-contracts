import FeSphincs.Spec
import LeanSphincs.BytecodeModel

/-! # Agreement with the fixed-ABI Solidity verifier

The two contracts use different selectors and argument layouts. This
comparison uses the same three payloads and each contract's own encoder.
There is no assertion that arbitrary raw calldata means the same thing.
-/

open Ethereum Ethereum.EVM Reasoning.Theory Reasoning.Reach
namespace FeSphincs
open LeanSphincs leanSphincs leanSphincs.Spec
open LeanSphincs.Call (bytesAt wordAt zeros)

namespace Solidity

def padded (x : Bytes) (n : ℕ) := x ++ List.replicate n 0

/-- Four fixed words and a dynamic signature in the original contract. -/
def encode (pk m sig : Bytes) : ByteArray :=
  ⟨(Call.selector ++ padded (pk.take 20) 12 ++ padded (pk.drop 20) 12 ++ m.take 32 ++
    padded (m.drop 32) 24 ++ be 32 160 ++ be 32 6772 ++ sig ++ List.replicate 12 0).toArray⟩

theorem size {pk m sig : Bytes} (hk : pk.length = 40) (hm : m.length = 40) (hs : sig.length = 6772) :
    (encode pk m sig).size = 6980 := by
  rw [← ByteArray.size_data]
  simp [encode, padded, Call.selector, hk, hm, hs, be_length]

set_option maxHeartbeats 1000000 in
theorem call_encode {pk m sig : Bytes} (hk : pk.length = 40) (hm : m.length = 40) (hs : sig.length = 6772) :
    Call.call 0 (encode pk m sig) = some (Tests.Spec.run (verify pk m sig)) := by
  generalize hcd : encode pk m sig = cd
  have sz : cd.size = 6980 := by rw [← hcd, size hk hm hs]
  have all : bytesAt cd 0 6980 = (encode pk m sig).data.toList := by rw [← sz, slice_all, hcd]
  have lp : (pk.take 20).length = 20 := by simp [hk]
  have lr : (pk.drop 20).length = 20 := by simp [hk]
  have lm : (m.take 32).length = 32 := by simp [hm]
  have ln : (m.drop 32).length = 8 := by simp [hm]
  have pad (x : Bytes) (n : ℕ) (h : x.length + n = 32) : (padded x n).length = 32 := by simp [padded, h]
  simp only [encode, List.toList_toArray, List.append_assoc] at all
  rw [slice_eq 0 4 4 6976 6980 (x := Call.selector) rfl rfl rfl,
    slice_eq 4 32 36 6944 6976 (pad _ 12 (by rw [lp])) rfl rfl,
    slice_eq 36 32 68 6912 6944 (pad _ 12 (by rw [lr])) rfl rfl,
    slice_eq 68 32 100 6880 6912 lm rfl rfl,
    slice_eq 100 32 132 6848 6880 (pad _ 24 (by rw [ln])) rfl rfl,
    slice_eq 132 32 164 6816 6848 (be_length 32 160) rfl rfl,
    slice_eq 164 32 196 6784 6816 (be_length 32 6772) rfl rfl,
    slice_eq 196 6772 6968 12 6784 hs rfl rfl] at all
  obtain ⟨sel, p, r, m0, m1, off, len, sg, _⟩ := all
  have w1 : wordAt cd 132 = 160 := by rw [wordAt, off, toNat_be]; norm_num
  have w2 : wordAt cd (160 + 4) = 6772 := by rw [wordAt, len, toNat_be]; norm_num
  unfold Call.call Call.decode?
  dsimp only
  rw [w1, w2, ite_eq_left (by rw [sz]; exact ⟨by decide, by decide, sel, rfl,
    by decide, by decide, by decide, by decide⟩), Option.map_some, p, r, m0, m1, sg]
  have z : ∀ n, zeros (List.replicate n 0) = true := fun n => by simp [zeros]
  simp only [Call.accepts, padded, show Spec.N = 20 from rfl, show MSG_LEN - 32 = 8 from rfl,
    List.drop_left' lp, List.drop_left' lr, List.drop_left' ln, List.take_left' lp,
    List.take_left' lr, List.take_left' ln, z, List.take_append_drop, Bool.true_and]

end Solidity

/-- With enough gas for Fe's call, either the Solidity EVM runs out of
    gas or the two calls both return the specification's 32-byte word.
    In the latter case both leave the accounts unchanged. -/
theorem Refines.fe_equiv_solidity {code : ByteArray} {bound : ℕ} (h : Refines code bound)
    {fork σ σ₀ A As} {If Is : ExecutionEnv} {gf gs : UInt256} {pk m sig : Bytes}
    (hf : If.code = code) (hs : Is.code = leanSphincsBytecode)
    (fc : If.calldata = encodeCall pk m sig) (sc : Is.calldata = Solidity.encode pk m sig)
    (fv : If.weiValue = ⟨0⟩) (sv : Is.weiValue = ⟨0⟩)
    (hk : pk.length = 40) (hm : m.length = 40) (hl : sig.length = 6772) (hg : bound ≤ gf.toNat) :
    Ξ fork σ σ₀ gs As Is = .error .OutOfGass ∨
    ∃ (gf' gs' : UInt256) (As' : Substate),
      Ξ fork σ σ₀ gf A If = .ok (.success (σ, gf', A) (Call.output (Tests.Spec.run (verify pk m sig)))) ∧
      Ξ fork σ σ₀ gs As Is = .ok (.success (σ, gs', As') (Call.output (Tests.Spec.run (verify pk m sig)))) := by
  rcases leanSphincsBytecode_model (fork := fork) (σ := σ) (σ₀ := σ₀) (A := As) (g := gs)
    hs (by rw [sc, Solidity.size hk hm hl]; decide) with oog | sol
  · exact .inl oog
  rw [sv, sc, show (⟨0⟩ : UInt256).toNat = 0 from rfl, Solidity.call_encode hk hm hl] at sol
  obtain ⟨gs', As', hr⟩ := sol
  obtain ⟨gf', _, hfe⟩ := h.feBytecode_verify (fork := fork) (σ := σ) (σ₀ := σ₀) (A := A)
    (g := gf) hf fc fv hk hm hl hg
  exact .inr ⟨gf', gs', As', hfe, hr⟩

end FeSphincs
