"""Adapt one proof in the pinned EquiVM library to the current upstream spec.

The bridge was written against b8baf1b. In f563f22 the last expression of
Spec.verify uses decidable equality. The corresponding Boolean equality in
the bridge's pure model is equivalent by LawfulBEq. Only the proof changes.
Lake supports a local package override in .lake/package-overrides.json.
"""

import json
import subprocess

from support import PACKAGES, PROJECT

OLD = "        | some M => exact KB.run_pure _"
NEW = """        | some M =>
          simp only [KB.run_pure]
          exact Bool.eq_iff_iff.mpr (by rw [decide_eq_true_iff, beq_iff_eq])"""


def check_checkout(name, commit):
    src = PACKAGES / name
    rev = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=src, text=True).strip()
    if rev != commit:
        raise SystemExit(f"{name} is at {rev}, expected {commit}")
    if subprocess.run(["git", "diff", "--quiet", "HEAD", "--"], cwd=src).returncode:
        raise SystemExit(f"Expected a clean checkout of {name} at {commit}: {src}")
    return src


def prepare():
    manifest = json.loads((PROJECT / "lake-manifest.json").read_text())
    packages = {p["name"].strip("«»"): p for p in manifest["packages"]}
    name = "lean-sphincs-equivm"
    entry = packages[name]
    dest = PROJECT / ".lake" / "bridge"
    override = PROJECT / ".lake" / "package-overrides.json"
    config = {
        "version": manifest["version"],
        "packages": [
            {
                "name": entry["name"],
                "type": "path",
                "dir": ".lake/bridge",
                "configFile": "lakefile.toml",
                "inherited": False,
                "scope": "",
                "manifestFile": "lake-manifest.json",
                "copy": False,
            }
        ],
    }
    if override.exists() and json.loads(override.read_text()) != config:
        raise SystemExit(f"Refusing to replace an unrelated Lake override: {override}")

    # CLI entries take precedence over the path override from an earlier build.
    # Fetch the pinned Git package even if the bridge is missing or the pin changed.
    subprocess.run(
        ["lake", "--packages=lake-manifest.json", "env", "lean", "--version"], cwd=PROJECT, check=True
    )
    checkouts = {dep: check_checkout(dep, pkg["rev"]) for dep, pkg in packages.items()}
    src = checkouts[name]

    # Use tracked sources only. Leave all git dependencies and their manifests intact.
    paths = subprocess.check_output(
        ["git", "ls-files", "LeanSphincs/*.lean", "lakefile.toml", "lake-manifest.json", "lean-toolchain"],
        cwd=src,
        text=True,
    ).splitlines()
    for old in dest.rglob("*.lean"):
        if old.relative_to(dest).as_posix() not in paths:
            raise SystemExit(f"Remove stale proof source before rebuilding: {old}")

    patched = False
    for rel in paths:
        data = (src / rel).read_text()
        if rel == "LeanSphincs/Pure.lean":
            if data.count(OLD) != 1:
                raise SystemExit("Unexpected run_verify proof in dependency")
            data = data.replace(OLD, NEW)
            patched = True
        out = dest / rel
        out.parent.mkdir(parents=True, exist_ok=True)
        if not out.exists() or out.read_text() != data:
            out.write_text(data)
    if not patched:
        raise SystemExit("Missing LeanSphincs/Pure.lean")
    if not override.exists():
        override.write_text(json.dumps(config, indent=2) + "\n")
