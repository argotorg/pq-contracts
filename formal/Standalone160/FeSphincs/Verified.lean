import FeSphincs.O2.Init
import FeSphincs.O2.Model
import FeSphincs.Os.Init
import FeSphincs.Os.Model
import FeSphincs.Max.Init
import FeSphincs.Max.Model
import FeSphincs.Solidity

/-! # Standalone LeanSPHINCS-160

`feBytecode_verify` is the specification theorem for all three profiles.
`runtime_refines` also covers arbitrary calldata, call value, and gas.
`creation_deploys` links each constructor to that very runtime.
-/

open Ethereum Ethereum.EVM Reasoning.Theory Reasoning.Reach

namespace FeSphincs
open LeanSphincs leanSphincs leanSphincs.Spec

set_option maxHeartbeats 8000000 in
set_option maxRecDepth 100000 in
/-- Ethereum's first four Keccak-256 bytes for the public entry point. -/
theorem selector_eq :
    (Ethereum.KEC (String.toByteArray "verify(bytes,bytes,bytes)")).extract 0 4 =
      (⟨selector.toArray⟩ : ByteArray) := by
  decide +kernel

inductive Profile where
  | o2
  | os
  | maxRuns

def runtime : Profile → ByteArray
  | .o2 => O2.feBytecode
  | .os => Os.feBytecode
  | .maxRuns => Max.feBytecode

def creation : Profile → ByteArray
  | .o2 => O2.creationCode
  | .os => Os.creationCode
  | .maxRuns => Max.creationCode

/-- Bound on gas spent by the body of an EVM message call, including decoding. -/
def gasBound : Profile → ℕ
  | .o2 => 76438
  | .os => 77549
  | .maxRuns => 76300

/-- Bound on gas spent executing the constructor, excluding code deposit. -/
def initGas : Profile → ℕ
  | .o2 => 3125
  | .os => 1786
  | .maxRuns => 3936

theorem creation_deploys (p : Profile) : Deploys (creation p) (runtime p) (initGas p) := by
  cases p
  · exact O2.creation_deploys
  · exact Os.creation_deploys
  · exact Max.creation_deploys

theorem runtime_refines (p : Profile) : Refines (runtime p) (gasBound p) := by
  cases p
  · exact O2.feBytecode_run
  · exact Os.feBytecode_run
  · exact Max.feBytecode_run

/-- The exact word returned by the deployed code on any well-formed call.
    The reference is ethereum/lean-sphincs, instantiated with Keccak-f[1600]. -/
theorem feBytecode_verify (p : Profile) {fork σ σ₀ A I} {g : UInt256} {pk m sig : Bytes}
    (hcode : I.code = runtime p) (hcd : I.calldata = encodeCall pk m sig) (hv : I.weiValue = ⟨0⟩)
    (hk : pk.length = 40) (hm : m.length = 40) (hs : sig.length = 6772) (hg : gasBound p ≤ g.toNat) :
    ∃ g' : UInt256, g.toNat ≤ g'.toNat + gasBound p ∧
      Ξ fork σ σ₀ g A I = .ok (.success (σ, g', A)
        (Call.output (Tests.Spec.run (leanSphincs.Spec.verify pk m sig)))) :=
  Refines.feBytecode_verify (@runtime_refines p) hcode hcd hv hk hm hs hg

/-- Any two profiles agree on status and return data given sufficient gas,
    including on malformed inputs. Remaining gas can differ. -/
theorem profiles_agree (p q : Profile) {fork σ σ₀ A} {I J : ExecutionEnv} {g k : UInt256}
    (hi : I.code = runtime p) (hj : J.code = runtime q)
    (hcd : I.calldata = J.calldata) (hv : I.weiValue = J.weiValue)
    (hs : I.calldata.size < 2 ^ 256) (hg : gasBound p ≤ g.toNat) (hk : gasBound q ≤ k.toNat) :
    ∃ g' k' : UInt256,
      (∃ b : Bool,
        Ξ fork σ σ₀ g A I = .ok (.success (σ, g', A) (Call.output b)) ∧
        Ξ fork σ σ₀ k A J = .ok (.success (σ, k', A) (Call.output b))) ∨
      (Ξ fork σ σ₀ g A I = .ok (.revert g' ByteArray.empty) ∧
       Ξ fork σ σ₀ k A J = .ok (.revert k' ByteArray.empty)) := by
  obtain ⟨g', _, ri⟩ := Refines.exact_run (@runtime_refines p) (fork := fork) (σ := σ) (σ₀ := σ₀) (A := A) hi hs hg
  obtain ⟨k', _, rj⟩ := Refines.exact_run (@runtime_refines q) (fork := fork) (σ := σ) (σ₀ := σ₀) (A := A)
    hj (by rw [← hcd]; exact hs) hk
  rw [hcd, hv] at ri
  refine ⟨g', k', ?_⟩
  cases res : feCall J.weiValue.toNat J.calldata <;> rw [res] at ri rj
  · exact .inr ⟨ri, rj⟩
  · exact .inl ⟨_, ri, rj⟩

end FeSphincs
