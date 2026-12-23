import Reasoning.Reach

/-!
# The stepper of `PC`

EquiVM's `Reasoning/Reach.lean` has a stepper per opcode the Solidity compiler emits; Fe's jump
tables also use `PC`. This is that rule, in the same shape.
-/

open Ethereum Ethereum.EVM Reasoning.Theory Reasoning.Reach

variable {fork : Ethereum.Fork}

namespace FeSphincs

def stPc (s : State) : State :=
  { s with machineState := { s.machineState with
      pc := s.machineState.pc + ⟨1⟩,
      stack := s.machineState.pc :: s.machineState.stack,
      execLength := s.machineState.execLength + 1,
      gasAvailable := s.machineState.gasAvailable.subNat 2 } }

theorem pc_xstep {s : State} {code : ByteArray} {pcv : UInt256} {rest : List UInt256}
    (hcode : s.executionEnv.code = code) (hpc : s.machineState.pc = pcv)
    (hdec : decode code pcv = some (.PC, .none))
    (hstk : s.machineState.stack = rest) (hov : rest.length + 1 ≤ 1024) :
    Xstep fork (D_J code 0) s
      = (if s.machineState.gasAvailable.toNat < 2 then .error .OutOfGass
         else .ok (stPc s, .none)) := by
  have hd : decode s.executionEnv.code s.machineState.pc = some (.PC, .none) := by
    rw [hcode, hpc]; exact hdec
  have hov' : ¬ (s.machineState.stack.length - 0 + 1 > 1024) := by rw [hstk]; omega
  rw [← hcode, step_pc s hd, ite_eq_right hov']
  simp only [GasConstants.Gbase, stPc]
  rfl

theorem rd_pc {code : ByteArray} {ee : ExecutionEnv} {g : Sat256} {s0 : State}
    {pc : UInt256} {stk : List UInt256} {mem : ByteArray} {aw : UInt256} {rdata : ByteArray}
    {acc : AccountMap} {k C : ℕ}
    (h : RD fork code ee g s0 pc stk mem aw rdata acc k C)
    (hdec : decode code pc = some (.PC, .none))
    (hov : stk.length + 1 ≤ 1024) :
    RD fork code ee g s0 (pc + ⟨1⟩) (pc :: stk) mem aw rdata acc (k + 1) (C + 2) := by
  unfold RD at h ⊢
  rcases h with hoog | ⟨s, hX, hcode, hpc, hstk, hgas, hk, hC, hmem, haw, hrdata, hacc, hee, hσ₀⟩
  · exact Or.inl hoog
  · have st := pc_xstep (fork := fork) hcode hpc hdec hstk hov
    by_cases gg : g.toNat < C + 2
    · exact Or.inl (hX.trans (stepOOG hgas st hk hC (by omega)))
    · refine Or.inr ⟨stPc s,
        hX.trans (stepContinue hgas st hk (Nat.not_lt.mp gg)), ?_, ?_, ?_, ?_, by omega, by omega, ?_, ?_, ?_, ?_, ?_, ?_⟩
      · simp only [stPc]; exact hcode
      · simp only [stPc]; rw [hpc]
      · simp only [stPc]; rw [hpc, hstk]
      · simp only [stPc]; rw [hgas, Sat256.subNat_sub_add_of_sub_sub]
      · simp only [stPc]; exact hmem
      · simp only [stPc]; exact haw
      · simp only [stPc]; exact hrdata
      · simp only [stPc]; exact hacc
      · exact hee
      · exact hσ₀

end FeSphincs
