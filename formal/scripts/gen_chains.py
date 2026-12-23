#!/usr/bin/env python3
"""Prove the WOTS+C dispatch, suffix of each chain, and jumps between chains.

The size build calls a single ladder. The two speed builds use 40 ladders
and PC-relative jumps, with different instruction widths. The generated
proofs meet at step_any, chain_exit, trans_any and trans_0.
"""

from support import SCRIPTS, module, read_blocks, target

lib = target()
code, order, fee = read_blocks(lib)


def cost(pc):
    return fee[f"fe_block_{pc}"]


def nat(n):
    return f"(UInt256.ofNat {n})"


def seq(xs):
    return "[" + ", ".join(map(str, xs)) + "]"


i = next(i for i, pc in enumerate(order) if "MOD" in code[pc])
encode, test, fail, setup, first = order[i - 1 : i + 4]
widths = {"DUP3": 10, "DUP4": 10, "29": 13}
ladders = [
    pc
    for pc in order
    if len(code[pc]) == 9
    and code[pc][0:2] == ["JUMPDEST", "0"]
    and code[pc][3] == "MSTORE8"
    and code[pc][-1] == "KECCAK256"
]
assert len(ladders) in (1, 40)
shared = len(ladders) == 1
width = widths[code[ladders[0]][2]]
literal = width == 13
starts = ladders * 40 if shared else ladders


def spc(s, j):
    return s if j == 0 else s - 1 + width * j


ends = order[i + 4 : i + 44] if shared else [spc(s, 15) for s in starts]
last = ends[-1]
tail = order[order.index(last) + 1]
jumps = [first] + ends[:-1]
table = max(int(t, 16) for t in code[first] if len(t) > 30)
assert all(code[ends[n]][0:3] == ["JUMPDEST", format(170 + 20 * n, "x"), "MSTORE"] for n in range(40))
assert all(cost(spc(s, j)) <= 63 for s in starts for j in range(15))
assert (code[first].count("PC") == 0) == shared
back = spc(starts[0], 15)
ret_gas = cost(back) if shared else 0
fees = [0] + [cost(pc) for pc in ends[:-1]]
used = {spc(s, j) for s in starts for j in range(15)} | set(ends) | {first, tail, setup, encode, test, fail}
if shared:
    used.add(back)
shard = {}
for row in (lib / "Blocks.index").read_text().splitlines():
    parts = row.split("\t")
    if len(parts) > 1 and ".lean:" in parts[1]:
        shard[int(parts[0].split("_")[2])] = parts[1].split(".lean:")[0]
out = ["import FeSphincs.WotsSem", "import @ns@.Jumpdest"] + [
    f"import @ns@.{m}" for m in sorted({shard[p] for p in used})
]


def emit(s):
    out.append(s.rstrip() + "\n")


emit("""
/-! # Dispatch and control flow of the 40 WOTS chains

Generated from the runtime by `gen_chains.py`. Digit 15 skips the
hashes. Digits 0 through 14 run the suffix beginning at that step.
-/
open Ethereum Ethereum.EVM Reasoning.Theory Reasoning.Reach
namespace @ns@
open LeanSphincs Blocks

set_option maxRecDepth 100000
set_option linter.unusedVariables false

variable {fork : Ethereum.Fork} {ee : ExecutionEnv} {g : Sat256} {s0 : State}
  {m rdata : ByteArray} {σ : AccountMap} {C : ℕ} {v K : UInt256} {R : List UInt256}

def tmem (n : ℕ) (m : ByteArray) (v : UInt256) : ByteArray :=
  (⟨#[UInt8.ofNat (UInt256.ofNat n).toNat]⟩ : ByteArray).write 0
    (v.toByteArray.write 0 m (UInt256.ofNat (170 + 20 * (n - 1))).toNat 32) (UInt256.ofNat 37).toNat 1

def tval (n : ℕ) (m : ByteArray) (v : UInt256) : UInt256 :=
  memLoad (UInt256.ofNat (182 + 20 * n)) (v.toByteArray.write 0 m (UInt256.ofNat (170 + 20 * (n - 1))).toNat 32)

def mem0 (cd m : ByteArray) (q : UInt256) : ByteArray :=
  cd.write (UInt256.ofNat 4 + q).toNat m (UInt256.ofNat 182).toNat (UInt256.ofNat 800).toNat
""")
consts = "" if literal else f"{nat(41)} :: {nat(42)} :: {nat(62)} :: {nat(table)} :: "
digits = (
    "(if n < 38 then oW K :: eW K :: R else if n = 38 then eW K :: R else R)"
    if literal
    else "oW K :: eW K :: R"
)
emit(f"""
def spc (s j : ℕ) : ℕ := if j = 0 then s else s - 1 + {width} * j
def cs (n : ℕ) : ℕ := {starts[0] if shared else seq(starts) + ".getD n 0"}
def epc (n : ℕ) : ℕ := {seq(ends) + ".getD n 0" if shared else "spc (cs n) 15"}
def exitStack (n : ℕ) (K : UInt256) (R : List UInt256) : List UInt256 :=
  {consts}{digits}
def stk (n : ℕ) (K : UInt256) (R : List UInt256) : List UInt256 :=
  {"UInt256.ofNat (epc n) :: " if shared else ""}exitStack n K R
def jumpCost (n : ℕ) : ℕ := {seq(fees)}.getD n 0
def jumpSum : ℕ → ℕ
  | 0 => 0
  | n + 1 => jumpSum n + jumpCost (n + 1)
abbrev exitCost : ℕ := {ret_gas}
theorem jumpSum_full : jumpSum 39 = {sum(fees)} := by decide +kernel
""")
if shared:
    emit(f"""theorem land_pc (t : UInt256) (d : ℕ) (ht : t.toNat = d) (hd : d < 16) :
    UInt256.byteAt t {nat(table)} = UInt256.ofNat (spc {starts[0]} d) := by
  have e : t = UInt256.ofNat d := u256_ext (by rw [ht, lit_toNat d (by omega)])
  rw [e]
  interval_cases d <;> decide +kernel
""")
else:
    emit(f"""theorem tbl_byte (d : ℕ) (hd : d < 16) :
    UInt256.byteAt (UInt256.ofNat d) {nat(table)} = UInt256.ofNat (if d = 0 then 3 else 2 + {width} * d) := by
  interval_cases d <;> decide +kernel

theorem land_pc (s : ℕ) (h3 : 3 ≤ s) (hs : s < 2 ^ 20) (t : UInt256) (d : ℕ) (ht : t.toNat = d) (hd : d < 16) :
    UInt256.ofNat (s - 3) + UInt256.byteAt t {nat(table)} = UInt256.ofNat (spc s d) := by
  have e : t = UInt256.ofNat d := u256_ext (by rw [ht, lit_toNat d (by omega)])
  rw [e, tbl_byte d hd]
  apply u256_ext
  unfold spc
  rw [uadd_toNat, lit_toNat (s - 3) (by omega), lit_toNat _ (by split_ifs <;> omega), lit_toNat _ (by split_ifs <;> omega),
    Nat.mod_eq_of_lt (by unfold UInt256.size; split_ifs <;> omega)]
  split_ifs <;> omega
""")


def stack(n, initial=True):
    tail = "oW K :: eW K :: R" if n < 38 or not literal else ("eW K :: R" if n == 38 else "R")
    return (f"{nat(ends[n])} :: " if shared and initial else "") + consts + tail


for n, s in enumerate(ladders):
    entry_stack = f"ret :: {consts}oW K :: eW K :: R" if shared else stack(n)
    generic = "{ret : UInt256} " if shared else ""
    emit(
        f"""theorem jd_{n} (d : ℕ) (hd : d < 16) : (D_J feBytecode 0).contains (UInt256.ofNat (spc {s} d)) = true := by
  interval_cases d <;> exact feJumpdest rfl rfl

theorem step_{n} {generic}(j : ℕ) (hj : j < 15) (hR : R.length + 16 ≤ 1024)
    (r : RP fork feBytecode ee g s0 (UInt256.ofNat (spc {s} j)) (v :: {entry_stack}) m rdata σ C) :
    RP fork feBytecode ee g s0 (UInt256.ofNat (spc {s} (j + 1))) (sval j m v :: {entry_stack}) (smem j m v) rdata σ (C + 63) := by
  interval_cases j"""
        + "".join(
            f"""
  · exact (fe_block_{spc(s, j)} (by fstk) r).weaken (by omega)"""
            for j in range(15)
        )
    )
emit(
    """theorem step_any (n : ℕ) (hn : n < 40) (j : ℕ) (hj : j < 15) (hR : R.length + 16 ≤ 1024)
    (r : RP fork feBytecode ee g s0 (UInt256.ofNat (spc (cs n) j)) (v :: stk n K R) m rdata σ C) :
    RP fork feBytecode ee g s0 (UInt256.ofNat (spc (cs n) (j + 1))) (sval j m v :: stk n K R) (smem j m v) rdata σ (C + 63) := by
"""
    + (
        "  exact step_0 j hj hR r"
        if shared
        else "  interval_cases n" + "".join(f"\n  · exact step_{n} j hj hR r" for n in range(40))
    )
)
emit(
    """theorem chain_exit (n : ℕ) (hn : n < 40) (hR : R.length + 16 ≤ 1024)
    (r : RP fork feBytecode ee g s0 (UInt256.ofNat (spc (cs n) 15)) (v :: stk n K R) m rdata σ C) :
    RP fork feBytecode ee g s0 (UInt256.ofNat (epc n)) (v :: exitStack n K R) m rdata σ (C + exitCost) := by
"""
    + (
        f"""  have hj : (D_J feBytecode 0).contains (UInt256.ofNat (epc n)) = true := by
    interval_cases n <;> exact feJumpdest rfl rfl
  exact fe_block_{back} (by simp only [exitStack, List.length_cons]; omega) hj r"""
        if shared
        else "  exact r"
    )
)
for n, (s, p) in enumerate(zip(starts, jumps)):
    w = "oW" if n % 2 == 0 else "eW"
    dig = f"({w}_dig K {n} {n // 2} (by omega) (by omega))"
    if n < 2:
        dx, pf = f"UInt256.shiftRight ({w} K) (UInt256.ofNat 152)", f"(rd_top _ (nib_lt K _)).trans {dig}"
    elif n < 38:
        dx, pf = f"UInt256.byteAt {nat(12 + n // 2)} ({w} K)", f"(rd_mid _ _ (by norm_num)).trans {dig}"
    else:
        dx, pf = f"UInt256.land (UInt256.ofNat 255) ({w} K)", f"(rd_low _).trans {dig}"
    prefix, args = ("", "") if shared else (f"{nat(s - 3)} + ", f"{s} (by norm_num) (by norm_num) ")
    before = f"v :: {stack(n - 1, False)}" if n else "eW K :: oW K :: q :: R"
    value = f"tval {n} m v" if n else "memLoad (UInt256.ofNat 182) (mem0 ee.calldata m q)"
    mem = (
        f"(tmem {n} m v)"
        if n
        else "((⟨#[UInt8.ofNat (UInt256.ofNat 0).toNat]⟩ : ByteArray).write 0 (mem0 ee.calldata m q) (UInt256.ofNat 37).toNat 1)"
    )
    emit(f"""theorem trans_{n} {"{q : UInt256} " if not n else ""}(hR : R.length + 16 ≤ 1024)
    (r : RP fork feBytecode ee g s0 {nat(p)} ({before}) m rdata σ C) :
    RP fork feBytecode ee g s0 (UInt256.ofNat (spc {s} (wdig K.toNat {n})))
      ({value} :: {stack(n)}) {mem} rdata σ (C + {cost(p)}) := by
  have e : {prefix}UInt256.byteAt ({dx}) {nat(table)} = UInt256.ofNat (spc {s} (wdig K.toNat {n})) :=
    land_pc {args}_ _ ({pf}) (wdig_lt _ _)
  have h := fe_block_{p} (by fstk)
    (by rw [e]; exact jd_{0 if shared else n} _ (wdig_lt _ _)) r
  rw [e] at h
  exact h
""")
emit(
    """theorem trans_any (n : ℕ) (h1 : 1 ≤ n) (hn : n < 40) (hR : R.length + 16 ≤ 1024)
    (r : RP fork feBytecode ee g s0 (UInt256.ofNat (epc (n - 1))) (v :: exitStack (n - 1) K R) m rdata σ C) :
    RP fork feBytecode ee g s0 (UInt256.ofNat (spc (cs n) (wdig K.toNat n))) (tval n m v :: stk n K R) (tmem n m v)
      rdata σ (C + jumpCost n) := by
  interval_cases n"""
    + "".join(f"\n  · exact trans_{n} hR r" for n in range(1, 40))
)
emit("end @ns@")
module(lib, "WotsStep", "\n".join(out))

# The gas proof charges the exact cost of each transition, 63 per hash
# and (only for the shared ladder) the return from each of the 40 calls.
gas = (
    cost(encode)
    + fee[f"fe_block_{test}_taken"]
    + cost(setup)
    + cost(first)
    + 225 * 63
    + sum(fees)
    + 40 * ret_gas
    + cost(last)
    + cost(tail)
)
template = (SCRIPTS / "Wots.lean.in").read_text()
for key, value in dict(
    gas=gas, encode=encode, test=test, enccost=cost(encode), fail=fail, setup=setup, last=last, tail=tail
).items():
    template = template.replace(f"@{key}@", str(value))
module(lib, "Wots", template)
print("WOTS at", encode, "gas bound", gas)
