import FeSphincs.Gas
import LeanSphincs.Bytes
import LeanSphincs.Common
import Reasoning.Initcode

/-! # Nonpayable constructor

The 20-byte prefix either reverts or copies exactly the runtime bytes.
Execution starts with empty memory. All gas bounds here are for executing
the initcode, before the transaction and code-deposit charges.
-/

open Ethereum Ethereum.EVM Reasoning.Theory Reasoning.Reach
namespace FeSphincs
open LeanSphincs

/-- A successful run deploys the specified runtime. Any appended bytes
    are immaterial, even to the JUMPI destination check. -/
def Deploys (creation runtime : ByteArray) (bound : ℕ) : Prop :=
  ∀ {fork : Ethereum.Fork} {σ σ₀ A I} {g : UInt256} {tail : ByteArray},
    I.code = creation ++ tail →
    (Ξ fork σ σ₀ g A I = .error .OutOfGass ∧ g.toNat < bound) ∨
      ∃ g' : UInt256, g.toNat ≤ g'.toNat + bound ∧
        Ξ fork σ σ₀ g A I = if I.weiValue = UInt256.ofNat 0 then
          .ok (.success (σ, g', A) runtime)
        else .ok (.revert g' ByteArray.empty)

theorem Deploys.exact_run {creation runtime : ByteArray} {bound : ℕ}
    (h : Deploys creation runtime bound) {fork : Ethereum.Fork} {σ σ₀ A I} {g : UInt256}
    {tail : ByteArray} (hcode : I.code = creation ++ tail) (hgas : bound ≤ g.toNat) :
    ∃ g' : UInt256, g.toNat ≤ g'.toNat + bound ∧
      Ξ fork σ σ₀ g A I = if I.weiValue = UInt256.ofNat 0 then
        .ok (.success (σ, g', A) runtime) else .ok (.revert g' ByteArray.empty) := by
  exact (h (fork := fork) (σ := σ) (σ₀ := σ₀) (A := A) (g := g) hcode).resolve_left
    (fun hbad => (Nat.not_lt_of_ge hgas) hbad.2)

namespace Constructor

/-- Instruction facts for the prefix, checked separately on each artifact. -/
structure Ops (c : ByteArray) (n : ℕ) : Prop where
  value : decode c ⟨0⟩ = some (.CALLVALUE, none)
  test : decode c ⟨1⟩ = some (.ISZERO, none)
  target : decode c ⟨2⟩ = some (.Push .PUSH1, some (UInt256.ofNat 8, 1))
  branch : decode c ⟨4⟩ = some (.JUMPI, none)
  valid : (D_J c 0).contains (UInt256.ofNat 8) = true
  emptyLen : decode c ⟨5⟩ = some (.PUSH0, none)
  emptyOff : decode c ⟨6⟩ = some (.PUSH0, none)
  reject : decode c ⟨7⟩ = some (.REVERT, none)
  dest : decode c ⟨8⟩ = some (.JUMPDEST, none)
  start : decode c ⟨9⟩ = some (.Push .PUSH1, some (UInt256.ofNat 20, 1))
  len : decode c ⟨11⟩ = some (.Push .PUSH2, some (UInt256.ofNat n, 2))
  dup : decode c ⟨14⟩ = some (.DUP1, none)
  swap : decode c ⟨15⟩ = some (.SWAP2, none)
  offset : decode c ⟨16⟩ = some (.PUSH0, none)
  copy : decode c ⟨17⟩ = some (.CODECOPY, none)
  out : decode c ⟨18⟩ = some (.PUSH0, none)
  ret : decode c ⟨19⟩ = some (.RETURN, none)

theorem copied {pre runtime : ByteArray} {n : ℕ} (hp : pre.size = 20) (hn : runtime.size = n)
    (tail mem : ByteArray) :
    ((pre ++ (runtime ++ tail)).write 20 mem 0 n).readWithPadding 0 n = runtime := by
  apply byteArray_ext_mb (by rw [readWithPadding_size, hn])
  intro j hj
  rw [readWithPadding_size] at hj
  rw [mb_readWithPadding, ite_eq_left hj,
    mb_write _ _ _ _ _ _ (by rw [ByteArray.size_append, ByteArray.size_append, hp, hn]; omega),
    ite_eq_left (by omega), mb_append, hp, ite_eq_right (by omega),
    show 20 + (0 + j - 0) - 20 = j by omega, mb_append, hn, ite_eq_left hj]

/-- The copy expands memory once. RETURN reads the same interval. -/
def cost (n : ℕ) : ℕ :=
  let len := UInt256.ofNat n
  let words := M ⟨0⟩ ⟨0⟩ len
  33 + (memExpansionCost ⟨0⟩ ⟨0⟩ len + (3 + 3 * ((len.toNat + 31) / 32))) + 2 +
    (Cₘ (M words ⟨0⟩ len) - Cₘ words)

theorem deploys {pre runtime : ByteArray} {n : ℕ} (hp : pre.size = 20) (hn : runtime.size = n)
    (hlt : n < 2 ^ 256) (hop : ∀ rest, Ops (pre ++ rest) n) :
    Deploys (pre ++ runtime) runtime (cost n) := by
  intro fork σ σ₀ A I g tail hcode
  rw [ByteArray.append_assoc] at hcode
  have op := hop (runtime ++ tail)
  have r := RL.initState (fork := fork) (σ := σ) (σ₀ := σ₀) (A := A) (g := Sat256.ofUInt256 g) hcode
  have r := r.callvalue op.value (by decide)
  have r := r.iszero op.test (by decide)
  have r := r.push1 (UInt256.ofNat 8) op.target (by exact of_decide_eq_true rfl)
  by_cases hw : I.weiValue = UInt256.ofNat 0
  · simp only [hw, ↓reduceIte]
    have r := r.jumpiT op.branch ((u256_isZero_ne_zero _).mpr hw) op.valid (by decide)
    have r := r.jumpdest op.dest (by decide)
    have r := r.push1 (UInt256.ofNat 20) op.start (by decide)
    have r := r.push2 (UInt256.ofNat n) op.len (by decide)
    have r := r.dup1 op.dup (by decide)
    have r := r.swap2 op.swap (by decide)
    have r := r.push0 op.offset (by exact of_decide_eq_true rfl)
    have r := r.genCodecopy op.copy (by exact of_decide_eq_true rfl)
    have r := r.push0 op.out (by exact of_decide_eq_true rfl)
    have ret : RPret fork I.code (Sat256.ofUInt256 g) (initState σ σ₀ (Sat256.ofUInt256 g) A I)
        σ runtime (cost n) := by
      have o := r.genRet op.ret (by decide)
      rw [show (UInt256.ofNat 20).toNat = 20 from rfl, show (⟨0⟩ : UInt256).toNat = 0 from rfl,
        UInt256.toNat_ofNat_of_lt hlt, copied hp hn] at o
      rw [hcode]
      unfold cost
      simp only [UInt256.toNat_ofNat_of_lt hlt]
      exact o
    rcases ret with ⟨hoog, hlt'⟩ | ⟨s, hX, ha, hb, hg⟩
    · exact .inl ⟨Xi_error_of_X (g := g) hoog, hlt'⟩
    · exact .inr ⟨s.machineState.gasAvailable.toUInt256, hg,
        by rw [Xi_success_of_X (g := g) hX, ha, hb]; rfl⟩
  · simp only [hw, ↓reduceIte]
    have r := r.jumpiNT op.branch (by by_contra h; exact hw ((u256_isZero_ne_zero _).mp h)) (by decide)
    have r := r.push0 op.emptyLen (by decide)
    have r := r.push0 op.emptyOff (by decide)
    have fail : RPrev fork I.code (Sat256.ofUInt256 g) (initState σ σ₀ (Sat256.ofUInt256 g) A I)
        ByteArray.empty (cost n) := by
      rw [hcode]
      have o := r.genRev op.reject (by decide)
      rw [empty_window] at o
      change RPrev _ _ _ _ _ 22 at o
      exact o.weaken (by dsimp only [cost]; omega)
    rcases fail with ⟨hoog, hlt'⟩ | ⟨g', hX, hg⟩
    · exact .inl ⟨Xi_error_of_X (g := g) hoog, hlt'⟩
    · exact .inr ⟨g', hg, Xi_revert_of_X (g := g) hX⟩

end Constructor
end FeSphincs
