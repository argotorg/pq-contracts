#!/usr/bin/env python3
"""Write FeSphincs/Gas.lean: the opcode rules with exact gas, from EquiVM's `Reasoning/Reach.lean`.

EquiVM's `RD` says that a run ran out of gas *or* reached a state with `C` gas spent. `RL` is the same
predicate with two facts added: a run that ran out of gas had less than `C`, and the substate is the
initial one. Its rules are EquiVM's, with the same proofs; this script copies them. `RP` hides the
step counter and the active words and keeps the gas spent apart from memory.
"""

import re

from support import PROJECT as root
from support import SCRIPTS

src = (root / ".lake/packages/EquiVM/Reasoning/Reach.lean").read_text()
pc = (root / "FeSphincs/PcStep.lean").read_text()
src += "\n" + pc[pc.index("theorem rd_pc") :].replace("theorem rd_pc", "theorem RD.pc")
WORDS = 36  # H_msg starts at 0x400 and occupies 120 bytes.
SIMPLE = (
    (
        "push0 push1 push2 push4 push20 pushConst jumpdest pop jump jumpiT jumpiNT calldataload calldatasize callvalue "
        "add sub mul mod lt gt slt eq iszero not and or xor byte shl shr"
    ).split()
    + [f"dup{i}" for i in range(1, 17)]
    + [f"swap{i}" for i in range(1, 17)]
)
MEM = [
    "pc",
    "mload",
    "mstore",
    "mstore8",
    "keccak256",
    "calldatacopy",
    "genCodecopy",
    "genKeccak256",
    "genCalldatacopy",
    "terminalOOG",
]


def theorem(n):
    m = re.search(
        rf"^(?:private |protected )?theorem RD\.{n}\b.*?(?=^\S(?!.*\bRD\.{n}\b)|\Z)", src, re.M | re.S
    )
    if not m:
        return None
    t = m.group(0)
    # stop at the first line that starts a new item
    out = []
    for i, line in enumerate(t.splitlines()):
        if i and line and not line[0].isspace():
            break
        out.append(line)
    return "\n".join(out).rstrip() + "\n"


order, seen = [], set()


def need(n):
    if n in seen:
        return
    seen.add(n)
    t = theorem(n)
    if t is None:
        raise ValueError(f"missing EquiVM theorem RD.{n}")
    for d in re.findall(r"\b(?:RD|h)\.(\w+)", t):
        if d != n and d not in ("trans", "symm"):
            need(d)
    order.append((n, t))


for n in SIMPLE + MEM:
    need(n)


def port(t):
    t = re.sub(r"(?<![\w.])RD\b", "RL", t)
    t = t.replace("hee, hσ₀⟩", "hee, hσ₀, hsub⟩").replace("_hee, _hσ₀⟩", "_hee, _hσ₀, _hsub⟩")
    t = t.replace("exact Or.inl hoog", "exact Or.inl ⟨hoog.1, by omega⟩")
    t = re.sub(
        r"exact Or\.inl \((hX\.trans \(stepOOG .*\))\)$", r"exact Or.inl ⟨\1, by omega⟩", t, flags=re.M
    )
    t = re.sub(r"(by omega,\s+(?:\?_, )+\?_|by omega(?:, \?_)+)⟩", r"\1, ?_⟩", t)
    t = re.sub(r"^(\s*)· exact hσ₀$", r"\1· exact hσ₀\n\1· exact hsub", t, flags=re.M)
    return (
        t.replace("private theorem", "theorem")
        .replace("if_pos", "ite_eq_left")
        .replace("if_neg", "ite_eq_right")
    )


rl = "\n".join(port(t) for _, t in order)


# the wrappers
def wrapper(n):
    t = port(dict(order)[n])
    head, _, _ = t.partition(":= by") if ":= by" in t else t.partition(":=")
    head = head.rstrip()
    # the conclusion is the last `RL fork` at the outer level
    j = head.rindex("RL fork")
    concl = head[j:]
    j0 = head.rindex(":", 0, j)
    binders = head[:j0].rstrip()
    binders = binders.replace(f"theorem RL.{n}", f"theorem RP.{n}")
    binders = re.sub(r"\{aw : UInt256\} ?", "", binders)
    binders = binders.replace("{k C : ℕ}", "{C : ℕ}")
    binders = re.sub(r"mem aw rdata acc k C\)", "mem rdata acc C)", binders)
    hyp = re.search(r"\((\w+) : RL fork", binders).group(1)
    binders = binders.replace(f"({hyp} : RL fork", f"({hyp} : RP fork")
    c2 = re.sub(
        r"\(k \+ 1\)", "", concl.replace("mem aw rdata acc", "mem rdata acc").replace("RL fork", "RP fork")
    )
    assert "aw" not in c2, (n, c2)
    names = re.findall(r"\((\w+(?: \w+)*) : ", re.sub(r"\{[^{}]*\}", "", binders))
    names = [x for g in names for x in g.split()]
    named = " ".join(f"({x} := {x})" for x in names if x != hyp)
    return f"{binders} :\n    {c2} := by\n  obtain ⟨aw, k, C0, r, ha, hc⟩ := {hyp}\n  exact ⟨aw, _, _, RL.{n} ({hyp} := r) {named}, ha, by omega⟩\n"


rp = "\n".join(wrapper(n) for n in SIMPLE)
tmpl = (SCRIPTS / "Gas.lean.in").read_text()
(root / "FeSphincs/Gas.lean").write_text(
    tmpl.replace("@RL@", rl).replace("@RP@", rp).replace("@WORDS@", str(WORDS))
)
print(len(order), "rules,", len(SIMPLE), "wrappers")
