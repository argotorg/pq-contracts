import FeSphincs.Verified

/-! # Check all six artifact bindings

Read the actual ByteArray constants in the verified declarations. The
caller supplies the binary files decoded from the PR's hex files.
-/

open FeSphincs

def main (args : List String) : IO Unit := do
  let [dir] := args | throw (IO.userError "expected the binary artifact directory")
  for (name, p) in [("O2", Profile.o2), ("Os", .os), ("Max", .maxRuns)] do
    IO.FS.writeFile (System.FilePath.mk dir / s!"{name}.bounds") s!"{initGas p} {gasBound p}\n"
    for (kind, proved) in [("creation", creation p), ("runtime", runtime p)] do
      let file := System.FilePath.mk dir / s!"{name}.{kind}.bin"
      let input ← IO.FS.readBinFile file
      unless input == proved do
        throw (IO.userError s!"artifact differs from Lean constant: {file}")
      IO.println s!"{name} {kind}: {input.size} bytes match"
