# Standalone leanSPHINCS-160 bytecode refinement

For canonical zero-value calls with sufficient gas,
[FeSphincs.feBytecode_verify](Standalone160/FeSphincs/Verified.lean#L70) proves that
all three [Fe runtimes](../verifiers/fe-sphincs-160/build) return the ABI word for
`Tests.Spec.run (leanSphincs.Spec.verify pk m sig)`. The theorem starts at the first EVM
instruction and uses the [official verifier](https://github.com/ethereum/lean-sphincs/blob/f563f22fd4c0b08921627a74915a1b9e7422285d/formal/Scheme/Spec.lean#L280)
with [the upstream Keccak-f[1600] runner](https://github.com/ethereum/lean-sphincs/blob/f563f22fd4c0b08921627a74915a1b9e7422285d/formal/Tests/Spec.lean#L17).
It quantifies over the payload bytes, caller environment and initial state.

| Profile | Fe flags | Creation bytes | Runtime bytes | Initcode gas bound | Runtime gas bound |
| --- | --- | ---: | ---: | ---: | ---: |
| `.o2` | `-O 2` | 14,370 | 14,350 | 3,125 | 76,438 |
| `.os` | `-O s` | 8,574 | 8,554 | 1,786 | 77,549 |
| `.maxRuns` | `-O 2 --optimize-runs max` | 17,637 | 17,617 | 3,936 | 76,300 |

These bounds cover code execution (`Ξ`), including memory expansion, for every input on
the [forks in the pinned EVMLean model](https://github.com/lefterislazar/EVMLean/blob/16297a2252b329b3a645c9bbf21897a5eefad25f/Ethereum/Fork.lean#L23-L32)
(Cancun, Prague, Osaka and BPO1–4). Future gas schedules are outside the proof.
The bounds exclude the surrounding `CALL` or `CREATE`, code deposit and transaction costs.
The warm-call numbers in [BENCHMARKS.md](../BENCHMARKS.md#leansphincs-160-bit-profile)
include the harness and use one accepting input.

## What is proved

- [`creation_deploys`](Standalone160/FeSphincs/Verified.lean) checks the nonpayable
  [constructor](Standalone160/FeSphincs/Constructor.lean). Given sufficient gas, it returns
  the exact runtime at zero value and reverts with empty data at nonzero value.
  Appending bytes to the initcode leaves these results unchanged.
- [`runtime_refines`](Standalone160/FeSphincs/Verified.lean) establishes
  [`Refines`](Standalone160/FeSphincs/Spec.lean) for any gas and any calldata shorter than
  2^256 bytes, the range representable by `CALLDATASIZE`. A run can run out of gas only
  below the bound. Otherwise it returns the specified word with accounts and substate
  unchanged, or reverts with empty data as specified.
- [`canonical_iff_exists`](Standalone160/FeSphincs/Wire.lean) characterizes the accepted
  wire format as precisely the canonical encoding of `verify(bytes,bytes,bytes)` with
  lengths 40, 40 and 6,772. The 7,108 bytes include the selector, the three offsets,
  the lengths, the payloads and zero padding. [`selector_eq`](Standalone160/FeSphincs/Verified.lean)
  checks the selector using Ethereum Keccak. [`Guards.lean`](Standalone160/FeSphincs/Guards.lean)
  connects this format to the decoder's 256-bit arithmetic.
- [`feBytecode_verify`](Standalone160/FeSphincs/Verified.lean) gives the result for
  zero-value canonical calls with the stated gas. An invalid signature returns false.
  [`Refines.feBytecode_revert`](Standalone160/FeSphincs/Spec.lean) covers every other
  encoding and every nonzero call value given sufficient gas.
- [`profiles_agree`](Standalone160/FeSphincs/Verified.lean) relates any two profiles on
  the same calldata and value given sufficient gas. [`Refines.fe_equiv_solidity`](Standalone160/FeSphincs/Solidity.lean)
  compares Fe with the proof library’s [`leanSphincsBytecode`](https://github.com/lefterislazar/lean-sphincs-equivm/blob/7c14df18494d190fd037ac3db379dadd9544af68/LeanSphincs/Bytecode.lean#L8),
  the fixed-ABI Solidity verifier from [`b8baf1b`](https://github.com/ethereum/lean-sphincs/tree/b8baf1bfaf5037632236cad4cb3479dfc36985fb/evm).
  Each contract uses its own selector and layout for the same three payloads. For
  zero-value calls with enough gas for Fe, Solidity either returns the same word or
  runs out of gas.

## Scope and assumptions

The Lean kernel checks the proofs. Interpreting them as a claim about a deployed verifier
relies on EVMLean accurately modeling execution and gas, and on the upstream specification
and Keccak runner expressing the intended verifier. Two definitions describe the ABI
at the boundary. [`encodeCall`](Standalone160/FeSphincs/Wire.lean#L22) builds the input.
The proof library’s [`Call.output`](https://github.com/lefterislazar/lean-sphincs-equivm/blob/7c14df18494d190fd037ac3db379dadd9544af68/LeanSphincs/Call.lean#L86)
writes 31 zero bytes followed by a zero or one.

The theorems concern concrete Lean byte arrays. A separate executable check compares the
six Fe arrays with the published hex and the Solidity array with the proof library’s
[`runtime.hex`](https://github.com/lefterislazar/lean-sphincs-equivm/blob/7c14df18494d190fd037ac3db379dadd9544af68/LeanSphincs/runtime.hex).
The link from that Solidity runtime to its source relies on the library’s build record.
The proof makes no claim about signature security, general compiler correctness or
formal equivalence with Geas. The optional EVM tests compare the Fe and Geas executions.

## Reproduce

Use Git, Python 3.12 or newer and Lean 4.36.0 via elan. The [Lake manifest](Standalone160/lake-manifest.json)
locks the dependencies. From this directory, fetch the Mathlib cache on the first run and check the proof.

```sh
(cd Standalone160 && lake exe cache get)
python3 scripts/check.py
```

`check.py` defaults to three Lean workers. Set `LEAN_NUM_THREADS` lower on memory-constrained
machines. The first build compiles the proof library and the bytecode modules. The
[axiom checks](Standalone160/FeSphincs/Audit.lean) reject extra assumptions including
`sorryAx` and native decision procedures. [CheckArtifacts.lean](Standalone160/CheckArtifacts.lean)
then compares all seven Lean byte arrays with the decoded hex files.
[bytecode.sha256](bytecode.sha256) pins SHA-256 over the binary bytes. The compiler revisions
and commands for rebuilding the hex are in [the verifier guide](../verifiers/README.md#standalone-leansphincs-160-in-fe).

CI runs `python3 formal/scripts/check.py --artifacts-only` from the repository root.
This checks the hashes, hex encoding and embedded runtimes of the six Fe artifacts
without invoking Lean. Rerun the full proof after changing the pins, Lean sources,
generators, toolchain or locked dependencies.

For an independent execution check with Foundry's Anvil on Unix, run
`python3 scripts/check.py --evm`. The test uses a temporary local Prague node. It runs
60 well-formed cases from the pinned reference vectors and 106 malformed inputs
against each Fe runtime and upstream Geas. The 60 well-formed cases also run against
the pinned Solidity runtime in its original ABI. For each Fe constructor and runtime,
the test exercises the bound from the Lean theorem and checks that a peak execution
fails with one gas less.

For an optional replay from an empty kernel environment after building, run the
following in `Standalone160/`. The byte arrays require a large stack. On macOS
we used `ulimit -s 65520` in the shell before running the checker.

```sh
lake env leanchecker --fresh -v FeSphincs.Audit
```

## How the proof is built

[generate.py](scripts/generate.py) builds the three namespaces `FeSphincs.O2`,
`FeSphincs.Os` and `FeSphincs.Max` from the checked-in hex. It generates instruction
and block lemmas, then connects them to the handwritten proofs for the digest,
17 FORS trees, the WOTS+C chains, and the 5, 5 and 20 level authentication paths.
The Lean kernel checks instruction decoding, dynamic jump destinations, memory
ranges, intermediate values and gas bounds. The generated files are ignored by Git.
Run `python3 scripts/generate.py` to inspect them without building the project.

The [pinned EquiVM proof library](https://github.com/lefterislazar/lean-sphincs-equivm/tree/7c14df18494d190fd037ac3db379dadd9544af68)
originally used the spec at `b8baf1b`. The current spec compares the final roots with
`decide (M = root)` where the library's executable model uses `M == root`.
[bridge.py](scripts/bridge.py) creates a local Lake override under `.lake/bridge` and
adapts the final proof step of `LeanSphincs.Pure.run_verify` using `beq_iff_eq`.
Each run first loads the locked Git packages with `--packages=lake-manifest.json`
and checks every revision and tracked file. This lets Lake fetch an updated pin
or rebuild a missing bridge even when the override exists. The official specification,
runner, model definitions and Git dependency checkouts remain unchanged.
