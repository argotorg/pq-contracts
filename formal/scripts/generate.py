#!/usr/bin/env python3
"""Generate proof terms from the exact standalone verifier artifacts."""

import hashlib
import os
import subprocess
import sys
import tempfile
from pathlib import Path

import bridge
from support import ARTIFACTS, PROFILES, PROJECT, SCRIPTS, SOURCE, module


def artifacts():
    expected = {}
    for line in (SCRIPTS.parent / "bytecode.sha256").read_text().splitlines():
        digest, filename = line.split()
        if filename in expected:
            raise ValueError(f"duplicate bytecode pin for {filename}")
        expected[filename] = digest
    result = {}
    for profile, suffix in PROFILES.items():
        pair = []
        for kind in ("creation", "runtime"):
            name = f"lean_sphincs_160.sonatina-{suffix}.{kind}.hex"
            data = (ARTIFACTS / name).read_bytes()
            code = bytes.fromhex(data.decode().removeprefix("0x"))
            digest = hashlib.sha256(code).hexdigest()
            if data != ("0x" + code.hex()).encode() or digest != expected.pop(name, None):
                raise ValueError(f"unexpected encoding or bytecode in {name}")
            pair.append(code)
        creation, runtime = pair
        if creation[20:] != runtime:
            raise ValueError(f"{profile}: initcode lacks the expected runtime")
        result[profile] = pair
    if expected:
        raise ValueError(f"unused bytecode pins: {sorted(expected)}")
    return result


def run(script, *args):
    subprocess.run([sys.executable, "-B", SCRIPTS / f"{script}.py", *args], cwd=PROJECT, check=True)


def generate(dest, creation, runtime):
    dest.mkdir(parents=True)
    (dest / "runtime.hex").write_text(runtime.hex() + "\n")
    for name in ("gen_fe", "gen_chains", "gen_fors", "gen_layers", "gen_entry"):
        run(name, dest)
    # Only the disassembly, the prefix, the PUSH2 length and the cost vary.
    # Lean checks the cost by reduction against the opcode rules.
    words = (len(runtime) + 31) // 32
    init = (SCRIPTS / "Init.lean.in").read_text()
    init = init.replace("@PREFIX@", ", ".join(f"0x{b:02x}" for b in creation[:20]))
    init = init.replace("@SIZE@", str(len(runtime))).replace("@CREATION@", str(len(creation)))
    module(dest, "Init", init.replace("@GAS@", str(38 + 6 * words + words**2 // 512)))
    for name in ("Jumpdest", "WotsLoop", "Canon", "Model"):
        module(dest, name, (SCRIPTS / f"{name}.lean.in").read_text())


def prepare():
    if not __debug__:
        raise SystemExit("Run without -O so generator consistency checks are active")
    pairs = artifacts()
    bridge.prepare()
    run("gen_gas")
    with tempfile.TemporaryDirectory(dir=PROJECT / ".lake") as tmp:
        generated = Path(tmp) / "FeSphincs"
        for name, (creation, runtime) in pairs.items():
            print(f"Generating {name}", flush=True)
            generate(generated / name, creation, runtime)

        for name in pairs:
            source, dest = generated / name, SOURCE / name
            dest.mkdir(exist_ok=True)
            for old in dest.glob("*.lean"):
                if not (source / old.name).exists():
                    raise ValueError(f"remove stale generated module {old}")
            for file in source.iterdir():
                target = dest / file.name
                if not target.exists() or target.read_bytes() != file.read_bytes():
                    os.replace(file, target)
    return pairs


if __name__ == "__main__":
    prepare()
