#!/usr/bin/env python3
"""Generate a package's bytecode file and block summaries from a Fe runtime build.

It drives EquiVM's generator with three changes: the PC opcode, a cut after every KECCAK256, so that a
summary is the code of one hash, and the predicate, `RP` of FeSphincs/Gas.lean (`gen_gas.py`) in place
of `RD`. The summary `fe_block_<pc>` of a block adds the gas of the block to the counter. It has the
hypothesis `hmem` when an address comes from the stack: that the block stays in the memory of `RP`.
"""

import dataclasses
import json
import re
import subprocess
import sys
import types

from support import PROJECT, target

lib = target()
root = lib.parent.parent
ns = "FeSphincs." + lib.name
scripts = PROJECT / ".lake/packages/EquiVM/scripts"
sys.path.insert(0, str(scripts))
code = bytes.fromhex((lib / "runtime.hex").read_text())
subprocess.run(
    [
        sys.executable,
        "-B",
        str(scripts / "gen_bytecode.py"),
        "--dir",
        str(lib),
        "--module",
        ns,
        "--contract",
        "FeSphincs",
        "--prefix",
        "fe",
        "--constant-namespace",
        ns,
        "--blocks-namespace",
        ns + ".Blocks",
        "--force",
    ],
    check=True,
    cwd=root,
)

gen_path = scripts / "generate_rd_blocks.py"
src = gen_path.read_text()
# PC is a push of a known constant: reuse the simulator by rewriting its source once.
marker = (
    "        elif 0x80 <= op <= 0x8F:\n            n = op - 0x7F\n            stack.insert(0, stack[n - 1])"
)
assert marker in src
src = src.replace(
    marker,
    "        elif op == 0x58:\n            stack.insert(0, u256_nat(ins.pc))\n"
    '            emit(f"  have {after} := {before}.pushPc {decode} {ov}", "pc")\n' + marker,
    1,
)


def sub(a, b):
    global src
    assert src.count(a) == 1, (src.count(a), a)
    src = src.replace(a, b)


# the memory rules take the bound of the access, and memory is not in the counter
sub(
    "    def next_r() -> tuple[str, str]:",
    """    memconds = []
    def mem_ok(addr, length, words=None):
        props = [f"{addr}.toNat + {length}.toNat ≤ 32 * FeSphincs.maxWords"]
        if words is not None:
            props.append(f"({length}.toNat + 31) / 32 ≤ {words}")
        out = []
        for prop in props:
            if re.search(r"\\bx\\d+\\b|memLoad|keccak|calldata", prop):
                memconds.append(prop); out.append(f"__MEM{len(memconds) - 1}__")
            else:
                out.append("(by decide)")
        return " ".join(out)
    simulate.memconds = memconds

    def next_r() -> tuple[str, str]:""",
)
for op, rule, addr, n in (
    ("0x51", "genMload", "a", "WORD32"),
    ("0x52", "genMstore", "a", "WORD32"),
    ("0x53", "genMstore8", "a", "WORD1"),
):
    sub(
        f'emit(f"  have {{after}} := RD.{rule} {{before}} {{decode}} {{ov}}", "{rule}")',
        f'emit(f"  have {{after}} := FeSphincs.RP.{rule} {{before}} {{decode}} {{ov}} {{mem_ok({addr}, {n})}}", "{rule}")',
    )
sub(
    'emit(f"  have {after} := RD.genKeccak256 {before} {decode} {ov}", "genKeccak256")',
    'emit(f"  have {after} := FeSphincs.RP.genKeccak256 (n := {mem_words(b, 2)}) {before} {decode} {ov} {mem_ok(a, b, mem_words(b, 2))}", "genKeccak256")',
)
sub(
    'emit(f"  have {after} := RD.{rule} {before} {decode} {ov}", rule)\n        elif op == 0x5E:',
    'emit(f"  have {after} := FeSphincs.RP.{rule} (n := {mem_words(c)}) {before} {decode} {ov} {mem_ok(a, c, mem_words(c))}", rule)\n        elif op == 0x5E:',
)
sub(
    'emit(f"  exact RD.genRet {before} {decode} {ov}", "genRet")',
    'emit(f"  exact FeSphincs.RP.genRet {before} {decode} {ov} {mem_ok(off, length)}", "genRet")',
)
sub(
    'emit(f"  exact RD.genRev {before} {decode} {ov}", "genRev")',
    'emit(f"  exact FeSphincs.RP.genRev {before} {decode} {ov} {mem_ok(off, length)}", "genRev")',
)
for n in ("{WORD32}", "{WORD1}", "{b}", "{c}"):
    src = src.replace(f'            costs.append(f"memExpansionCost {{aw}} {{a}} {n}")\n', "")
sub('f"30 + 6 * (({b}.toNat + 31) / 32)"', "30 + 6 * mem_words(b, 2)")
src = src.replace('costs.append(f"3 + 3 * (({c}.toNat + 31) / 32)")', "costs.append(3 + 3 * mem_words(c))")
sub('is_summary = "/-- Automatically generated RD summary" in', 'is_summary = "/-- The block at pc" in')
src += """
def mem_words(term, default=1):
    # Dynamic copies are nodes (20 bytes), dynamic hashes are WOTS steps
    # (62 bytes). RP also requires a proof of the bound at each use.
    v = static_word_value(term)
    return default if v is None else (v + 31) // 32
"""
M = types.ModuleType("gen_rd_patched")
M.__file__ = str(gen_path)
sys.modules["gen_rd_patched"] = M
exec(compile(src, str(gen_path), "exec"), M.__dict__)
M.stack_shape = lambda ins, old=M.stack_shape: (0, 0, 1) if ins.opcode == 0x58 else old(ins)
M.STATIC_COST[0x58] = 2
M.NAMES[0x58] = "pc"
M.ROOT = root


def seg2(block, max_instructions=64):
    # O2 places a single INVALID between a JUMP and the next JUMPDEST.
    # No proof of a normal or reverting trace may step through INVALID.
    if len(block) == 1 and block[0].opcode == 0xFE:
        return []
    out = []
    for piece in M.supported_segments(block):
        if isinstance(piece, M.Instruction):
            out.append(piece)
            continue
        cur = []
        for ins in piece:
            cur.append(ins)
            # Separate the seed/address setup from the first FORS leaf and
            # separate WOTS address writes from the copy and dispatch.
            split_store = (
                ins.opcode == 0x52
                and len(cur) >= 2
                and (
                    (cur[-2].argument == 148 and not any(i.opcode == 0x5B for i in cur))
                    or (cur[-2].argument == 20 and any(i.argument == 148 for i in cur))
                )
            )
            if ins.opcode == 0x20 or len(cur) == 64 or split_store:
                out.append(cur)
                cur = []
        if cur:
            out.append(cur)
    return out


M.bounded_supported_segments = seg2
dis = M.disassembly_of_module(ns + ".Bytecode", code)


def render(prefix, code_term, block, summary, *_, **__):
    """One summary: the statement with `RP`, the explicit gas, and the rule chain."""
    conds = list(M.simulate.memconds)
    name = M.summary_name(prefix, block, summary.branch)
    xs = " ".join(summary.stack_in)
    params = (
        "{ee : ExecutionEnv} {g : Sat256} {s0 : State} {mem rdata : ByteArray} {σ : AccountMap} {C : ℕ}"
        + (f" {{{xs} : UInt256}}" if xs else "")
        + " {R : List UInt256}"
    )
    facts = M.chain_facts(block, summary, dis, "")
    hyps = [f"(hstack : R.length + {summary.max_stack_prefix} ≤ 1024)"]
    hyps += [
        f"({n} : {t.replace('__CODE__', code_term)})"
        for n, t in summary.extra_hypotheses
        if not (n == "hvalid" and facts.valid is not None)
    ]
    hyps.append(
        f"(h : RP fork {code_term} ee g s0 {M.u256_nat(block[0].pc)} {M.stack_term(summary.stack_in)} mem rdata σ C)"
    )
    if conds:
        hyps.append(f"(hmem : {' ∧ '.join(conds)} := by decide)")
    cost = sum(c for c in summary.costs if isinstance(c, int))
    assert all(isinstance(c, int) for c in summary.costs), summary.costs
    lines = []
    if summary.terminal:
        off, length = (
            re.search(r"readWithPadding (\S.*)\.toNat (\S.*)\.toNat\)$", summary.terminal).groups()
            if "RDret" in summary.terminal
            else (None, None)
        )
        if off is None:
            window = "(mem.readWithPadding (⟨0⟩ : UInt256).toNat (⟨0⟩ : UInt256).toNat)"
            result = f"RPrev fork {code_term} g s0 {window} (C + {cost} + memGas)"
        else:
            result = f"RPret fork {code_term} g s0 σ ({summary.mem}.readWithPadding {off}.toNat {length}.toNat) (C + {cost} + memGas)"
    else:
        defs = M.render_final_value_defs(name, summary, code_term, False)
        if defs.lines:
            lines += defs.lines + [""]
        result = f"RP fork {code_term} ee g s0 {summary.pc} {defs.stack} {defs.memory} rdata σ (C + {cost})"
    gas[name] = cost
    lines += (
        [
            f"/-- The block at pc {block[0].pc}{', ' + summary.branch if summary.branch else ''}: {cost} gas. -/",
            f"theorem {name} {params}",
        ]
        + [f"    {h}" for h in hyps]
        + [f"    : {result.replace('__CODE__', code_term)} := by", "  let r0 := h"]
    )

    def proj(i):
        return "hmem" if len(conds) == 1 else "hmem" + ".2" * i + (".1" if i < len(conds) - 1 else "")

    for line in M.chain_lines(block, summary, facts, facts.valid):
        lines.append(
            re.sub(r"__MEM(\d+)__", lambda m: proj(int(m.group(1))), line.replace("__CODE__", code_term))
        )
    if summary.terminal:
        lines[-1] = lines[-1].replace("  exact ", "  exact (") + ").weaken (by omega)"
    else:
        lines.append(f"  exact {summary.last_cursor}.weaken (by omega)")
    return "\n".join(lines)


gas = {}
M.render_summary = render
units = M.generate_unit_records(code, "fe", ns + ".feBytecode", True, True, 64, disassembly=dis)
units = [dataclasses.replace(u, theorem_names=u.theorem_names[:1]) for u in units]
M.write_outputs(
    lib / "Blocks.lean",
    "fe",
    [ns + ".Bytecode", "FeSphincs.Gas"],
    units,
    45,
    False,
    ns + ".feBytecode",
    None,
    None,
    code,
    None,
    False,
    namespace=ns + ".Blocks",
    disassembly=dis,
)

for f in lib.glob("Blocks_*.lean"):
    f.write_text(
        f.read_text().replace(
            "set_option maxRecDepth 10000\n", "set_option maxRecDepth 1000000\n\nopen FeSphincs\n"
        )
    )

ins = M.disassemble(code)
lines = []
for b in M.blocks(ins):
    for seg in M.bounded_supported_segments(b):
        lines.append(
            f"{seg[0].pc}: "
            + " ".join(
                (format(i.argument, "x") if i.argument is not None else "0")
                if 0x5F <= i.opcode <= 0x7F
                else i.name.upper()
                for i in seg
            )
        )
(lib / "disasm.txt").write_text("\n".join(lines) + "\n")
(lib / "gas.json").write_text(json.dumps(gas, indent=0) + "\n")
print(len(code), "bytes,", len(units), "units,", len(list(lib.glob("Blocks_*.lean"))), "shards")
