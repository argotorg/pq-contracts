#!/usr/bin/env python3
"""Compose three unrolled authentication paths and their failure exits."""

import re

from support import imports, module, read_blocks, target

lib = target()
code, pcs, fee = read_blocks(lib)
ret = [pc for pc in pcs if code[pc][:2] == ["JUMPDEST", "ISZERO"]]
assert len(ret) == 3
out_pc = next(p for p in pcs if code[p][-1] == "RETURN")


def cost(k):
    return fee[f"fe_block_{k}"]


def target(pc):
    return int(code[pc][-2], 16)


def after(pc):
    return pcs[pcs.index(pc) + 1]


mem = {}
for path in lib.glob("Blocks_*.lean"):
    for k, body in re.findall(r"^theorem fe_block_(\d+)\w* (.*?):= by\n", path.read_text(), re.M | re.S):
        found = re.search(r"\(hmem : (.*)", body)
        if found:
            mem[int(k)] = found[1].count("∧")
slot_word = "SLW, " if "151f" in code[after(ret[0])] else ""
output = []


def write(s):
    output.append(s.rstrip() + "\n")


write("""import @ns@.CanonFors
@imports@
/-! # Three paths from the WOTS public keys to the verifier's answer

The compiler shares some address construction between layers and some
failure exits. Each path is followed through its actual jump targets.
-/

open Ethereum Ethereum.EVM Reasoning.Theory Reasoning.Reach

namespace @ns@
open Blocks LeanSphincs leanSphincs leanSphincs.Spec Lay

set_option maxRecDepth 100000

variable {fork : Ethereum.Fork} {ee : ExecutionEnv} {g : Sat256} {s0 : State}
    {m rdata : ByteArray} {σ : AccountMap} {C : ℕ}

theorem path_step {P auth pk : Bytes} {layer tree idx L p0 z : ℕ}
    {v s w q pc : UInt256} {rest : List UInt256}
    (hP : P.length = 20) (hal : auth.length = 20 * L) (hauth : memHas ee.calldata p0 auth)
    (hsz : p0 + 20 * L ≤ ee.calldata.size) (hL : L ≤ 20) (hidx : idx < 2 ^ 32) (hz : z < L)
    (hv : wrep v (pval P layer tree idx pk auth z)) (h0 : memHas m 0 (P.take 10)) (h128 : memHas m 128 P)
    (r : RP fork feBytecode ee g s0 pc (keccakWord (⟨0⟩ : UInt256) (UInt256.ofNat 82)
      (levM w q s v ee.calldata m) :: rest) (levM w q s v ee.calldata m) rdata σ C)
    (hs : s = if idx / 2 ^ z % 2 = 0 then UInt256.ofNat 42 else UInt256.ofNat 62) (hq : q.toNat = p0 + 20 * z)
    (hw : wb32 w (P.drop 10 ++ adrs layer tree TREE 0 (z + 1) (idx / 2 ^ (z + 1)))) :
    ∃ v' m', RP fork feBytecode ee g s0 pc (v' :: rest) m' rdata σ C ∧
      Lay.Inv P P layer tree idx pk auth (z + 1) v' m' :=
  ⟨_, _, r, level hP hal hauth hsz hL hidx hz hv h0 h128 hs hq hw⟩
""")
write(f"""abbrev return₁ : ℕ := {ret[1]}
abbrev return₂ : ℕ := {ret[2]}
abbrev answerPC : ℕ := {out_pc}
abbrev returnGas : ℕ := {cost(out_pc)}

theorem to_output {{b : Bool}}
    (h : RP fork feBytecode ee g s0 (UInt256.ofNat answerPC) [bw b] m rdata σ C) :
    RPret fork feBytecode g s0 σ (Call.output b) (C + returnGas + memGas) := by
  have hb : bw b = UInt256.fromBool b := by cases b <;> decide
  have hout := fe_block_{out_pc} (by simp) h
  rwa [hb, output_bool] at hout
""")
stacks = ["pb, t, ts, Rw, l", f"t1, l1, t, {slot_word}Rw, pb", f"t1, t, {slot_word}Rw, pb"]
names = ["return₀", "return₁", "return₂"]
for layer in range(3):
    front = after(ret[layer])
    helper = code[front][-1] == "JUMP"
    setup = [front, target(front)] if helper else []
    base = after(front) if helper else front
    height = [5, 5, 20][layer]
    begin = pcs.index(base)
    levels = pcs[begin : begin + height]
    assert all(code[p][-1] == "KECCAK256" for p in levels)
    end = after(levels[-1])
    assert code[end][-1] == "JUMP"
    success = cost(f"{ret[layer]}_fallthrough") + sum(map(cost, setup + levels + [end]))
    fail = [target(ret[layer])]
    while code[fail[-1]][-1] != "JUMP" and after(fail[-1]) != out_pc:
        fail.append(after(fail[-1]))
    failure = cost(f"{ret[layer]}_taken") + sum(map(cost, fail))
    aux = [f"x{j}" for j in range(len(stacks[layer].split(",")))]
    write(f"""abbrev pathGas{layer} : ℕ := {success}
abbrev failGas{layer} : ℕ := {failure}

theorem canonFail{layer} {{{" ".join(aux)} : UInt256}}
    (r : RP fork feBytecode ee g s0 (UInt256.ofNat {names[layer]})
      [UInt256.ofNat 0, UInt256.ofNat 0, {", ".join(aux)}] m rdata σ C) :
    RP fork feBytecode ee g s0 (UInt256.ofNat answerPC) [bw false] m rdata σ (C + failGas{layer}) := by
  have h := fe_block_{ret[layer]}_taken (by norm_num) (by decide) r""")
    for p in fail:
        write(f"  have h := fe_block_{p} (by norm_num) h")
    write(f"  exact h.cost (by unfold failGas{layer}; omega)\n")
    tree = ["(idx / 32)", "(idx / 1024)", "0"][layer]
    ix = ["(idx % 32)", "(idx / 32 % 32)", "(idx / 1024)"][layer]
    off = [4888, 5792, 6696][layer]
    other = ["ts l", "t1 l1", "t1"][layer]
    head = [
        "(hl : l.toNat = idx % 32) (hts : ts.toNat = idx / 32 * 2 ^ 184)",
        "(ht1 : t1.toNat = idx / 1024) (hl1 : l1.toNat = idx / 32 % 32)",
        "(ht1 : t1.toNat = idx / 1024) (hR : wb32 Rw Rb)",
    ][layer]
    root = f"Pure.climbP (Pure.treeNodeP P {layer} {tree}) pk {ix} (chunks auth N)"
    write(f"""
set_option maxHeartbeats 2000000 in
theorem canonLayer{layer} {{P pk auth{" Rb" if layer == 2 else ""} : Bytes}} {{idx : ℕ}} {{w t {other} pb Rw : UInt256}}
    (hP : P.length = 20) (hw : wrep w pk) (hidx : idx < 2 ^ 30){" (ht : t.toNat = idx / 32)" if layer != 1 else ""}
    {head}
    (hpb : PBase pb P) (hal : auth.length = 20 * {height}) (hauth : memHas ee.calldata {off} auth)
    (hsz : {off} + 20 * {height} ≤ ee.calldata.size)
    (h0 : memHas m 0 (P.take 10)) (h128 : memHas m 128 P)
    (r : RP fork feBytecode ee g s0 (UInt256.ofNat {names[layer]})
      [UInt256.ofNat 1, w, {stacks[layer]}] m rdata σ C) :""")
    if layer < 2:
        extra = " t1 l1" if layer == 0 else ""
        props = "t1.toNat = idx / 1024 ∧ l1.toNat = idx / 32 % 32 ∧ " if layer == 0 else ""
        next_loc = (
            "UInt256.ofNat 1, t1, l1, v, UInt256.ofNat 4988"
            if layer == 0
            else "UInt256.ofNat 2, ⟨0⟩, t1, v, UInt256.ofNat 5892"
        )
        write(f"""    ∃ v{extra} m', RP fork feBytecode ee g s0 (UInt256.ofNat wotsPC)
      [{next_loc}, UInt256.ofNat {names[layer + 1]}, {stacks[layer + 1]}] m' rdata σ (C + pathGas{layer}) ∧
      {props}wrep v ({root}) ∧
      memHas m' 0 P ∧ memHas m' 128 P := by""")
    else:
        write(f"""    ∃ m', RP fork feBytecode ee g s0 (UInt256.ofNat answerPC)
      [bw ({root} == Rb.take 20)] m' rdata σ (C + pathGas2) := by""")
    if layer == 0:
        write(
            """  have hts' : ts.toNat = 0 * 2 ^ 248 + idx / 32 * 2 ^ 184 := by rw [hts, Nat.zero_mul, Nat.zero_add]"""
        )
    elif layer == 1 and not helper:
        write("""  have hts' : (UInt256.lor (UInt256.shiftLeft (UInt256.ofNat 1) (UInt256.ofNat 248))
      (UInt256.shiftLeft t1 (UInt256.ofNat 184))).toNat = 1 * 2 ^ 248 + idx / 1024 * 2 ^ 184 := by
    rw [u_lor, sl _ _ (by decide) (by decide), sl _ _ (by decide) (by omega), ht1, lit_toNat _ (by decide)]
    exact or_add (n := 248) (by norm_num) (by omega)""")
    elif layer == 1:
        write(
            """  have hts' := treeWord_nat (l := UInt256.ofNat 1) (layer := 1) rfl (by decide) ht1 (by omega)"""
        )
    else:
        write("""  have hts' := treeWord_nat (l := UInt256.ofNat 2) (layer := 2) rfl (by decide)
    (t := (⟨0⟩ : UInt256)) (tree := 0) rfl (by decide)""")
    write(f"""  have hB := base01 hpb (by decide) (by omega) hts'
  have r := fe_block_{ret[layer]}_fallthrough (by norm_num) (by decide) r""")
    if helper:
        write(f"""  have r := fe_block_{front} (by norm_num) r
  have r := fe_block_{target(front)} (by norm_num) (feJumpdest rfl rfl) r""")
    for z, p in enumerate(levels):
        x = ["l", "l1", "t"][layer]
        shift = z + (5 if layer == 2 else 0)
        if z == 0:
            bit = (
                "UInt256.land (UInt256.ofNat 1) t1" if layer == 2 else f"UInt256.land {x} (UInt256.ofNat 1)"
            )
            why = "bitR" if layer == 2 else "bitL"
        else:
            bit = f"UInt256.shiftRight {x} (UInt256.ofNat {shift})"
            why = "sr _ _ (by decide)"
            if z + 1 < height:
                bit = f"UInt256.land (UInt256.ofNat 1) ({bit})"
                why = "bitR, " + why
        inv = "hw h0 h128" if z == 0 else "i.hv (memHas_take i.h0 10) i.h128"
        if z + 1 == height:
            adr = f"by rw [show {ix} / 2 ^ ({z} + 1) = 0 by omega]; exact adrTop hP (by decide) (by omega) hB (z := {z + 1}) (by decide) (by decide)"
        else:
            adr = f"adrTree hP (by decide) (by omega) hB (z := {z + 1}) (by decide) (by decide) (by rw [sr _ _ (by decide)]; omega) (by omega)"
        assert mem[p] in (1, 2)
        write(f"""  have hs := slot (b := {bit}) (n := {ix} / 2 ^ {z} % 2)
    (by rw [{why}]; omega) (by omega)
  have r := fe_block_{p} (by norm_num) r (slot_ok{mem[p]} hs)
  obtain ⟨v, m, r, i⟩ := path_step (layer := {layer}) (tree := {tree}) (idx := {ix}) (pk := pk)
    (z := {z}) hP hal hauth hsz (by decide) (by omega) (by decide) {inv} r hs rfl
    ({adr})""")
    write(f"""  have hM := i.hv
  rw [← climb_eq P {layer} {tree} {ix} pk auth {height} hal] at hM
  have r := fe_block_{end} (by norm_num) r""")
    if layer == 0:
        write("""  refine ⟨_, _, _, _, r.cost (by unfold pathGas0; omega), ?_, ?_, hM, i.h0, i.h128⟩
  · rw [sr _ _ (by decide), ht]; omega
  · rw [uland_toNat, ht, show (UInt256.ofNat 31).toNat = 2 ^ 5 - 1 from rfl, Nat.and_two_pow_sub_one_eq_mod]""")
    elif layer == 1:
        write("""  exact ⟨_, _, r.cost (by unfold pathGas1; omega), hM, i.h0, i.h128⟩""")
    else:
        write("""  rw [← cmp_root hM hR]
  exact ⟨_, r.cost (by unfold pathGas2; omega)⟩""")
write("end @ns@")
text = "\n".join(output)
module(lib, "Layers", text.replace("@imports@", imports(lib, text)))
