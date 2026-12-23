#!/usr/bin/env python3
"""Generate the chain of the unrolled FORS trees, `CanonForsT_*.lean`, from a package's disasm.txt.

Every segment of the disassembly ends with one KECCAK256. This runs the stack of each segment
symbolically, in the terms of the generated block summaries, reads off the node, slot, sibling and
address word of each hash, and writes one theorem per tree that applies `leaf_step` and `lev_step`
of `CanonForsBase.lean`.
"""

import re

from support import SCRIPTS, imports, module, read_blocks, target

lib = target()
PER_FILE = 3
N, K = 20, 17
W = N - 10  # where the address word starts
PAY = N + 22  # where the payload starts
LEAFLEN, LEVLEN = PAY + N, PAY + 2 * N
SIG = 324 + N  # the FORS signature in the calldata
BUF = 128
code, order, GAS = read_blocks(lib)


def nat(n):
    return f"(UInt256.ofNat {n})"


BIN = {
    "ADD": "+",
    "SUB": "sub",
    "AND": "land",
    "OR": "lor",
    "BYTE": "byteAt",
    "SHL": "shiftLeft",
    "SHR": "shiftRight",
}


def run(pc, st):
    """One segment: the stack after it and its memory events. Terms are Lean strings."""
    st = list(st)
    ev = []
    for t in code[pc]:
        if t == "JUMPDEST":
            pass
        elif t == "POP":
            st.pop(0)
        elif t.startswith("DUP"):
            st.insert(0, st[int(t[3:]) - 1])
        elif t.startswith("SWAP"):
            k = int(t[4:])
            st[0], st[k] = st[k], st[0]
        elif t in BIN:
            x, y = st.pop(0), st.pop(0)
            if t in ("SHL", "SHR"):
                x, y = y, x
            st.insert(0, f"({x} + {y})" if t == "ADD" else f"(UInt256.{BIN[t]} {x} {y})")
        elif t == "CALLDATALOAD":
            st.insert(0, ("cdl", st.pop(0)))
        elif t == "MSTORE":
            ev.append(("ms", st.pop(0), st.pop(0)))
        elif t == "CALLDATACOPY":
            ev.append(("cp", st.pop(0), st.pop(0), st.pop(0)))
        elif t == "KECCAK256":
            ev.append(("kec", st.pop(0), st.pop(0)))
            st.insert(0, "v")
        elif t == "0":
            st.insert(0, "(⟨0⟩ : UInt256)")
        elif re.fullmatch("[0-9a-f]+", t):
            st.insert(0, nat(int(t, 16)))
        else:
            raise SystemExit(f"{pc}: {t}")
    return st, ev


def val(t):
    return int(re.fullmatch(r"\(UInt256\.ofNat (\d+)\)", t).group(1))


def args(t):
    """`(f x y)` split at the top level."""
    t = t[1:-1]
    out, d, cur = [], 0, ""
    for ch in t:
        if ch == " " and d == 0:
            out.append(cur)
            cur = ""
            continue
        d += ch == "("
        d -= ch == ")"
        cur += ch
    return out + [cur]


def leaves(t):
    if t.startswith("(UInt256.lor "):
        _, x, y = args(t)
        return leaves(x) + leaves(y)
    return [t]


# The digest is the first hash, the leaf of tree 0 the next one.
start = next(j for j, p in enumerate(order) if "400" in code[p] and "KECCAK256" in code[p])
hashes = [pc for pc in order[start:] if code[pc][-1] == "KECCAK256"]
leaf0 = hashes[1]
first = order[order.index(leaf0) + 1]
pcs = order[order.index(first) : order.index(first) + 10 + 11 * (K - 1) + 1]
assert all(code[p][-1] == "KECCAK256" for p in pcs)

# The state after the leaf of tree 0, by hand from the segments before.
st, ev = run(leaf0, ["B", "TS", "PB", "T", "D", "Rw", "LF"])
SH = "(UInt256.shiftLeft (UInt256.ofNat 5407) (UInt256.ofNat 241))"
st = [x.replace(SH, "K").replace(nat(5407 << 241), "K") for x in st]
assert val(ev[1][2][1]) == SIG


def idx_proof(c, z, t, T):
    """The index term `t` of level z and a proof of its number."""
    if c == 0:
        if t == "(UInt256.byteAt (⟨0⟩ : UInt256) D)":
            assert z == 2
            return "ixb0 D"
        f, x, n = args(t)
        assert f == "UInt256.shiftRight" and x == "D" and val(n) == 246 + z, (c, z, t)
        return f"ix0 D {z} {246 + z} (by omega) (by norm_num)"
    if z == 10 and t == nat(c):
        return f"ix_last D {c} (by omega)"
    if z == 0:
        assert t == T
        return "hT"
    f, x, n = args(t)
    assert f == "UInt256.shiftRight" and x == T and val(n) == z, (c, z, t, T)
    return f"ix_shr hT {z} (by omega)"


MEMC = {}  # whether the copy length of a level comes from the stack
for f in lib.glob("Blocks_*.lean"):
    for n, b in re.findall(r"^theorem fe_block_(\d+)\w* (.*?):= by\n", f.read_text(), re.M | re.S):
        m_ = re.search(r"\(hmem : (.*)", b)
        MEMC[int(n)] = m_.group(1).count("∧") if m_ else 0
out = []
pos = 0


def emit_tree(c):
    global st, pos
    L = []
    st_in = list(st)
    pc_in = pcs[pos]
    T = None
    if c > 0:
        pc = pcs[pos]
        st2, ev = run(pc, st)
        (_, d, v), (_, d10, w), (_, d42, (_, q)), (_, k0, kl) = ev
        assert (
            v == "v"
            and val(d) == BUF + PAY + N * (c - 1)
            and val(d42) == PAY
            and val(d10) == W
            and val(kl) == LEAFLEN
        )
        assert val(q) == SIG + 11 * N * c
        _, x, y = args(w)
        T = x if y == "B" else y
        _, p, r_ = args(T)
        if p.startswith("(UInt256.ofNat"):
            lem, kk, sh = "ixT", val(p), r_
        else:
            lem, kk, sh = "ixT'", val(r_), p
        f, shl, n246 = args(sh)
        assert val(n246) == 246 and kk == c * 1024
        s_ = val(args(shl)[2])
        assert s_ == 10 * c, (c, shl)
        L.append(f"  have hT := {lem} D {c} {s_} {kk} (by omega) (by omega) (by norm_num) (by norm_num)")
        L.append(f"  have r := fe_block_{pc} (by fstk) r")
        L.append(
            f"  obtain ⟨v, m, r, i⟩ := leaf_step h {c} (by omega) (store_mem h (c := {c - 1}) (by omega) (by norm_num) i) r"
        )
        L.append(f"    (by rfl) (adrw0 h {c} (by omega) hT (.{'inl' if x == 'B' else 'inr'} rfl))")
        st = st2
        pos += 1
    for z in range(10):
        pc = pcs[pos]
        st2, ev = run(pc, st)
        (_, slot, v), (_, dst, q, n), (_, d10, w), (_, k0, kl) = ev
        assert v == "v" and val(n) == N and val(d10) == W and val(kl) == LEVLEN, (pc, ev)
        assert dst == f"(UInt256.sub {nat(2 * PAY + N)} {slot})" and val(q) == SIG + 11 * N * c + N * (
            z + 1
        )
        f, t, k = args(slot)
        assert f == "UInt256.byteAt" and k == "K", (pc, slot)
        if t.startswith("(UInt256.land "):
            _, x, y = args(t)
            if x == nat(1):
                b, ar = "land1", y
            else:
                assert y == nat(1)
                b, ar = "land1'", x
            hs = f"(by rw [{b}, {idx_proof(c, z, ar, T)}])"
        else:
            assert z == 9 and c == 0
            hs = f"(by rw [{idx_proof(c, z, t, T)}]; exact ix09 D)"
        ls = leaves(w)
        assert "B" in ls
        # the index is the part that is neither the base nor the height
        if z == 9 and len(ls) == 2:
            hw = f"adrw10 h {c} {10 * 2**32 + c} (by norm_num) (by omega) (.{'inl' if ls[0] == 'B' else 'inr'} rfl)"
        else:
            hc = [x for x in ls if x != "B" and x.startswith("(UInt256.ofNat") and val(x) == (z + 1) << 32]
            assert len(hc) == 1 and len(ls) == 3, (pc, w)
            ar = [x for x in ls if x != "B" and x != hc[0]][0]
            hw = f"adrwG h {c} {z + 1} {(z + 1) << 32} (by norm_num) (by omega) (by omega) ({idx_proof(c, z + 1, ar, T)}) (fun j => by simp only [wbyte_lor]; ac_rfl)"
        L.append(f"  have hs := slot_eq (b := ix D {c} {z}) {hs} h.hK")
        L.append(f"  have r := fe_block_{pc} (by fstk) r (slot_ok{MEMC[pc]} hs)")
        L.append(f"  obtain ⟨v, m, r, i⟩ := lev_step h {c} {z} (by omega) (by omega) i r (by rfl) hs")
        L.append(f"    ({hw})")
        st = st2
        pos += 1
    pc_out = order[order.index(pcs[pos - 1]) + 1]

    def stk(s):
        return " :: ".join(s) + " :: R"

    cost = sum(GAS[f"fe_block_{p}"] for p in pcs[pcs.index(pc_in) : pos])
    prev = "0 0" if c == 0 else f"{c - 1} 10"
    out.append(
        (
            c,
            f"""set_option maxHeartbeats 4000000 in
/-- FORS tree {c}. -/
theorem fors_tree_{c} (h : FCtx ee.calldata P sigF tree leaf D B K A) (hR : R.length + 40 ≤ 1024)
    (i : Inv P A sigF tree leaf D {prev} v m)
    (r : RP fork feBytecode ee g s0 (UInt256.ofNat {pc_in})
      ({stk(st_in)}) m rdata σ C) :
    ∃ v' m', RP fork feBytecode ee g s0 (UInt256.ofNat {pc_out})
      (v' :: {stk(st[1:])}) m' rdata σ (C + {cost}) ∧ Inv P A sigF tree leaf D {c} 10 v' m' := by
"""
            + "\n".join(L)
            + "\n  exact ⟨_, _, r.cost (by omega), i⟩\n",
        )
    )


for c in range(K):
    emit_tree(c)

HEAD = """import FeSphincs.CanonForsBase
{imp}/-! Generated by `scripts/gen_fors.py`: the unrolled FORS trees {lo} to {hi}. -/

open Ethereum Ethereum.EVM Reasoning.Theory Reasoning.Reach

namespace @ns@

open LeanSphincs leanSphincs leanSphincs.Spec Blocks

variable {{fork : Ethereum.Fork}} {{ee : ExecutionEnv}} {{g : Sat256}} {{s0 : State}} {{m : ByteArray}}
  {{rdata : ByteArray}} {{σ : AccountMap}} {{C : ℕ}} {{D B K TS PB T Rw LF v : UInt256}} {{R : List UInt256}}
  {{P A sigF : Bytes}} {{tree leaf : ℕ}}

"""
mods = []
for j in range(0, K, PER_FILE):
    part = out[j : j + PER_FILE]
    name = f"CanonForsT_{j // PER_FILE}"
    mods.append(name)
    body = "\n".join(t for _, t in part)
    header = HEAD.format(imp=imports(lib, body), lo=part[0][0], hi=part[-1][0])
    module(lib, name, header + body + "\nend @ns@\n")
# The other FORS blocks prepare H_msg and its addresses, hash the roots
# and call the first WOTS routine.
words, roots, call, rpc = order[start + 1], order[start + 189], order[start + 190], order[start + 191]
assert roots == pcs[-1] and code[roots][:2] == ["1ea", "MSTORE"]


def cost(p):
    return GAS[f"fe_block_{p}"]


fields = dict(
    start=order[start],
    words=words,
    leaf=leaf0,
    roots=roots,
    call=call,
    rpc=rpc,
    digGas=cost(order[start]),
    wordsGas=cost(words),
    gas=sum(map(cost, order[start : order.index(rpc)])),
    trees="\n".join(f"  obtain ⟨v, m, r, i⟩ := fors_tree_{c} ctx (by decide) i r" for c in range(17)),
    imports="\n".join("import @ns@." + m for m in mods),
)
s = (SCRIPTS / "CanonFors.lean.in").read_text()
for key, value in fields.items():
    s = s.replace(f"@{key}@", str(value))
module(lib, "CanonFors", s)
print("FORS through first WOTS entry", fields["gas"])
