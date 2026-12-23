import FeSphincs.Wire

/-! # Public behavior of the standalone verifier

The reference is the verifier from ethereum/lean-sphincs. The envelope
is the strict, nonpayable `verify(bytes,bytes,bytes)` entry point. In
particular, false is a successful return of a zero word. A malformed
call reverts with no bytes.
-/

open Ethereum Ethereum.EVM Reasoning.Theory Reasoning.Reach

namespace FeSphincs
open LeanSphincs leanSphincs leanSphincs.Spec

def feCall (value : ℕ) (cd : ByteArray) : Option Bool :=
  if value = 0 ∧ Canonical cd then
    some (Tests.Spec.run (verify (keyAt cd) (messageAt cd) (signatureAt cd)))
  else none

theorem feCall_encode {pk m sig : Bytes}
    (hk : pk.length = 40) (hm : m.length = 40) (hs : sig.length = 6772) :
    feCall 0 (encodeCall pk m sig) = some (Tests.Spec.run (verify pk m sig)) := by
  obtain ⟨_, h1, h2, h3⟩ := (encoded_iff (encodeCall pk m sig) hk hm hs).mp rfl
  rw [feCall, ite_eq_left ⟨rfl, canonical_encode hk hm hs⟩, h1, h2, h3]

/-- An EVMLean execution may run out of gas only below the bound. Every
    other run has the specified outcome and spends at most the bound. -/
def Refines (code : ByteArray) (bound : ℕ) : Prop :=
  ∀ {fork : Ethereum.Fork} {σ σ₀ A I} {g : UInt256},
    I.code = code → I.calldata.size < 2 ^ 256 →
    (Ξ fork σ σ₀ g A I = .error .OutOfGass ∧ g.toNat < bound) ∨
      ∃ g' : UInt256, g.toNat ≤ g'.toNat + bound ∧
        Ξ fork σ σ₀ g A I = match feCall I.weiValue.toNat I.calldata with
          | some b => .ok (.success (σ, g', A) (Call.output b))
          | none => .ok (.revert g' ByteArray.empty)

namespace Refines
variable {code : ByteArray} {bound : ℕ} {fork : Ethereum.Fork}

theorem exact_run (h : Refines code bound) {σ σ₀ A I} {g : UInt256}
    (hcode : I.code = code) (hsize : I.calldata.size < 2 ^ 256) (hgas : bound ≤ g.toNat) :
    ∃ g' : UInt256, g.toNat ≤ g'.toNat + bound ∧
      Ξ fork σ σ₀ g A I = match feCall I.weiValue.toNat I.calldata with
        | some b => .ok (.success (σ, g', A) (Call.output b))
        | none => .ok (.revert g' ByteArray.empty) := by
  rcases h (fork := fork) (σ := σ) (σ₀ := σ₀) (A := A) (g := g) hcode hsize with ⟨-, hlt⟩ | hr
  · omega
  · exact hr

/-- Any key, message and signature of the specified widths. Both valid
    and invalid signatures return the normative verifier's ABI word. -/
theorem feBytecode_verify (h : Refines code bound) {σ σ₀ A I} {g : UInt256} {pk m sig : Bytes}
    (hcode : I.code = code) (hcd : I.calldata = encodeCall pk m sig) (hv : I.weiValue = ⟨0⟩)
    (hk : pk.length = 40) (hm : m.length = 40) (hs : sig.length = 6772) (hgas : bound ≤ g.toNat) :
    ∃ g' : UInt256, g.toNat ≤ g'.toNat + bound ∧
      Ξ fork σ σ₀ g A I = .ok (.success (σ, g', A) (Call.output (Tests.Spec.run (verify pk m sig)))) := by
  obtain ⟨g', hg, hr⟩ := h.exact_run (fork := fork) (σ := σ) (σ₀ := σ₀) (A := A) (g := g)
    hcode (by rw [hcd, encoded_size hk hm hs]; decide) hgas
  refine ⟨g', hg, ?_⟩
  rw [hr, hv, hcd, show (⟨0⟩ : UInt256).toNat = 0 from rfl, feCall_encode hk hm hs]

/-- The complement of the exact wire format, including nonzero value. -/
theorem feBytecode_revert (h : Refines code bound) {σ σ₀ A I} {g : UInt256}
    (hcode : I.code = code) (hsize : I.calldata.size < 2 ^ 256) (hgas : bound ≤ g.toNat)
    (bad : ¬ (I.weiValue.toNat = 0 ∧ ∃ pk m sig : Bytes, pk.length = 40 ∧ m.length = 40 ∧
      sig.length = 6772 ∧ I.calldata = encodeCall pk m sig)) :
    ∃ g' : UInt256, g.toNat ≤ g'.toNat + bound ∧
      Ξ fork σ σ₀ g A I = .ok (.revert g' ByteArray.empty) := by
  obtain ⟨g', hg, hr⟩ := h.exact_run (fork := fork) (σ := σ) (σ₀ := σ₀) (A := A) (g := g) hcode hsize hgas
  rw [← canonical_iff_exists] at bad
  exact ⟨g', hg, by rw [hr, feCall, ite_eq_right bad]⟩

end Refines
end FeSphincs
