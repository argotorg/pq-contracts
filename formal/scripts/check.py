#!/usr/bin/env python3
"""Build the standalone proofs, check their axioms and compare the Fe and Solidity bytecode."""

import argparse
import os
import subprocess
import tempfile
from pathlib import Path

import generate
from support import FIXED, PROJECT


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--evm", action="store_true", help="also test the proven limits with local Anvil")
    mode.add_argument(
        "--artifacts-only", action="store_true", help="check the hex files against the pins without Lean"
    )
    options = parser.parse_args()
    if options.artifacts_only:
        for profile, (creation, runtime) in generate.artifacts().items():
            print(f"{profile}: matched {len(creation)} creation bytes and {len(runtime)} runtime bytes")
        return
    # All profiles can share one Lake build. Bytecode modules are memory-intensive.
    os.environ.setdefault("LEAN_NUM_THREADS", "3")
    artifacts = generate.prepare()
    subprocess.run(["lake", "build", "FeSphincs.Audit"], cwd=PROJECT, check=True)
    with tempfile.TemporaryDirectory() as directory:
        tmp = Path(directory)
        (tmp / "Solidity.runtime.bin").write_bytes(bytes.fromhex((FIXED / "runtime.hex").read_text()))
        for profile, pair in artifacts.items():
            for kind, binary in zip(("creation", "runtime"), pair, strict=True):
                (tmp / f"{profile}.{kind}.bin").write_bytes(binary)
        subprocess.run(
            ["lake", "env", "lean", "--run", "CheckArtifacts.lean", tmp], cwd=PROJECT, check=True
        )
        if options.evm:
            import evm_check

            evm_check.run(tmp, artifacts)


if __name__ == "__main__":
    main()
