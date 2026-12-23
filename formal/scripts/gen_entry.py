#!/usr/bin/env python3
"""Follow the ABI guard branches, including the inverted O2 selector jump."""

import re

from support import SOURCE, imports, module, read_blocks, target

lib = target()
code, pcs, fee = read_blocks(lib)
rev = next(p for p in pcs if code[p][-1] == "REVERT")
callvalue = next(p for p in pcs if "CALLVALUE" in code[p])
start = pcs.index(callvalue)
body = next(p for p in pcs if "400" in code[p] and code[p][-1] == "KECCAK256")
branches = [0] + pcs[start : pcs.index(body)]
guards = (SOURCE / "Guards.lean").read_text().split("structure Guards ")[1].split("\n\n")[0]
fields = re.findall(r"^  (\w+) : (.*)$", guards, re.M)
assert len(fields) == len(branches) == 19
inverted = int(code[0][-2], 16) == rev
assert all(code[p][-1] == "JUMPI" and int(code[p][-2], 16) == rev for p in branches[1:])


def gas(k):
    return fee[f"fe_block_{k}"]


entry = sum(gas(f"{p}_taken") for p in branches) + (gas(pcs[1]) if inverted else 0)
out = [
    """import @ns@.Canon
import FeSphincs.Guards
@imports@
/-! # From the selector to the three payload pointers

Every failed guard exits by an empty REVERT. When all the guards hold,
the body receives the three canonical offsets. The generated script
selects the branch proofs by PC. Lean checks each branch condition and
both continuations against the runtime bytes.
-/
open Ethereum Ethereum.EVM Reasoning.Theory Reasoning.Reach

namespace @ns@
open LeanSphincs Blocks

set_option maxRecDepth 100000

variable {fork : Ethereum.Fork} {ee : ExecutionEnv} {g : Sat256} {s0 : State} {σ : AccountMap}
""",
    f"""
abbrev entryGas : ℕ := {entry}
abbrev rejectGas : ℕ := entryGas + {gas(rev)} + memGas

theorem reject {{R : List UInt256}} {{C : ℕ}} (hstack : R.length + 2 ≤ 1024)
    (r : RP fork feBytecode ee g s0 (UInt256.ofNat {rev}) R ByteArray.empty ByteArray.empty σ C)
    (hc : C ≤ entryGas) : RPrev fork feBytecode g s0 ByteArray.empty rejectGas := by
  have h := fe_block_{rev} hstack r
  rw [empty_window] at h
  exact h.weaken (by unfold rejectGas; omega)

set_option maxHeartbeats 2000000 in
theorem entry_walk (r : RP fork feBytecode ee g s0 ⟨0⟩ [] ByteArray.empty ByteArray.empty σ 0)
    (hs : ee.calldata.size < 2 ^ 256) :
    (¬ (ee.weiValue.toNat = 0 ∧ Canonical ee.calldata) ∧ RPrev fork feBytecode g s0 ByteArray.empty rejectGas) ∨
    ((ee.weiValue.toNat = 0 ∧ Canonical ee.calldata) ∧
      RP fork feBytecode ee g s0 (UInt256.ofNat bodyPC) [UInt256.ofNat 324, UInt256.ofNat 228, UInt256.ofNat 132]
        ByteArray.empty ByteArray.empty σ entryGas) := by""",
]
length = "(by exact of_decide_eq_true rfl)"
for (field, prop), pc in zip(fields, branches):
    success, failure = "fallthrough", "taken"
    pass_cond, fail_cond = f"ok_{field}", f"ok_{field}"
    if pc == 0:
        if inverted:
            fail_cond = "((u256_isZero_ne_zero _).mpr (not_not.mp ok_sel))"
            pass_cond = "(by by_contra bad; exact ok_sel ((u256_isZero_ne_zero _).mp bad))"
        else:
            success, failure = "taken", "fallthrough"
            fail_cond = "(not_not.mp ok_sel)"
    out.append(f"""  by_cases ok_{field} : {prop}
  swap
  · have stop := fe_block_{pc}_{failure} {length} {fail_cond} r
    exact .inl ⟨fun h => ok_{field} (guards_of_canonical h).{field}, reject {length} stop (by decide)⟩
  have r := fe_block_{pc}_{success} {length} {pass_cond} r""")
    if pc == 0 and inverted:
        out.append(f"  have r := fe_block_{pcs[1]} {length} r")
out.append("""  have h : Guards ee :=
    ⟨ok_sel, ok_value, ok_head, ok_kHead, ok_kTail, ok_mHead, ok_mTail, ok_sHead, ok_sTail,
      ok_kLen, ok_kPos, ok_kPad, ok_mLen, ok_mPos, ok_mPad, ok_sLen, ok_sPos, ok_sPad, ok_size⟩
  refine .inr ⟨canonical_of_guards hs h, ?_⟩
  rw [← (different_eq _ _).mp h.sPos, ← (different_eq _ _).mp h.mPos, ← (different_eq _ _).mp h.kPos]
  exact r

end @ns@
""")
text = "\n".join(out)
module(lib, "Entry", text.replace("@imports@", imports(lib, text)))
