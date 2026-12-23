"""Common I/O for the bytecode-specific Lean proof generators."""

import json
import re
import sys
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parent
PROJECT = SCRIPTS.parent / "Standalone160"
SOURCE = PROJECT / "FeSphincs"
PACKAGES = PROJECT / ".lake" / "packages"
FIXED = PACKAGES / "lean-sphincs-equivm" / "LeanSphincs"
ARTIFACTS = PROJECT.parent.parent / "verifiers" / "fe-sphincs-160" / "build"
PROFILES = {"O2": "o2", "Os": "os", "Max": "o2-max"}


def target():
    """Each generator runs inside a fresh staging directory."""
    dest = Path(sys.argv[1]).resolve()
    if dest.name not in PROFILES or dest.parent.name != "FeSphincs":
        raise ValueError(f"unknown profile directory {dest}")
    return dest


def read_blocks(dest):
    code = {}
    for line in (dest / "disasm.txt").read_text().splitlines():
        pc, ops = line.split(": ", 1)
        code[int(pc)] = ops.split()
    return code, list(code), json.loads((dest / "gas.json").read_text())


def imports(dest, text):
    shards = {}
    for line in (dest / "Blocks.index").read_text().splitlines():
        theorem, src, *_ = line.split("\t")
        shards[theorem] = src.split(".lean")[0]
    refs = re.findall(r"fe_block_\d+(?:_taken|_fallthrough)?", text)
    names = sorted({shards[name] for name in refs})
    return "\n".join("import @ns@." + name for name in names)


def module(dest, name, text):
    ns = "FeSphincs." + dest.name
    text = text.replace("@ns@", ns)
    unfilled = re.findall(r"@\w+@", text)
    if unfilled:
        raise ValueError(f"{name}: unfilled parameters {unfilled}")
    (dest / f"{name}.lean").write_text(text.rstrip() + "\n")
