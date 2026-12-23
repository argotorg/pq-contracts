import FeSphincs.Verified

/-! # Check the bytecode bindings

Compare the constants used in the verified declarations with the six Fe
artifacts and the pinned Solidity reference runtime.
-/

open FeSphincs

def checkBytes (dir : System.FilePath) (name kind : String) (proved : ByteArray) : IO Unit := do
  let file := dir / s!"{name}.{kind}.bin"
  let input ← IO.FS.readBinFile file
  unless input == proved do
    throw (IO.userError s!"artifact differs from Lean constant: {file}")
  IO.println s!"{name} {kind}: {input.size} bytes match"

def main (args : List String) : IO Unit := do
  let [path] := args | throw (IO.userError "expected the binary artifact directory")
  let dir := System.FilePath.mk path
  for (name, p) in [("O2", Profile.o2), ("Os", .os), ("Max", .maxRuns)] do
    IO.FS.writeFile (dir / s!"{name}.bounds") s!"{initGas p} {gasBound p}\n"
    checkBytes dir name "creation" (creation p)
    checkBytes dir name "runtime" (runtime p)
  checkBytes dir "Solidity" "runtime" LeanSphincs.leanSphincsBytecode
