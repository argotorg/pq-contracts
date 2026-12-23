#!/usr/bin/env python3
"""Build the standalone proofs, check their axioms and compare all six Lean constants."""

import argparse
import os
import subprocess
import tempfile
from pathlib import Path

from generate import prepare
from support import PROJECT


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--evm", action="store_true", help="also test the proven limits with local Anvil")
    options = parser.parse_args()
    # All profiles can share one Lake build. Bytecode modules are memory-intensive.
    os.environ.setdefault("LEAN_NUM_THREADS", "3")
    artifacts = prepare()
    subprocess.run(["lake", "build", "FeSphincs.Audit"], cwd=PROJECT, check=True)
    with tempfile.TemporaryDirectory() as tmp:
        for profile, pair in artifacts.items():
            for kind, binary in zip(("creation", "runtime"), pair, strict=True):
                (Path(tmp) / f"{profile}.{kind}.bin").write_bytes(binary)
        subprocess.run(
            ["lake", "env", "lean", "--run", "CheckArtifacts.lean", tmp], cwd=PROJECT, check=True
        )
        if options.evm:
            import evm_check

            evm_check.run(Path(tmp), artifacts)


if __name__ == "__main__":
    main()
