# Comparing leanSPHINCS-160 verifiers

The [Solidity reference](../verifiers/solidity/reference/sphincs-160/LeanSphincs.sol) matches the [source pinned by EquiVM](https://github.com/lefterislazar/lean-sphincs-equivm/blob/7c14df18494d190fd037ac3db379dadd9544af68/LeanSphincs/sources.sha256). The proof relates that compiled runtime to the [Stele specification](https://github.com/lefterislazar/lean-sphincs-equivm/blob/7c14df18494d190fd037ac3db379dadd9544af68/LeanSphincs/Spec.lean). The ongoing [hevm comparison](https://github.com/msooseth/sphincs-eq/tree/aa163fd3ef04ab285087c969827e4b0bfc56d75d) tracks a separate, earlier hand-written Geas implementation.

The [Fe verifier](../verifiers/fe/src/contracts.fe#L266) shares the reference selector `0xf2fd7e98`. [Core Solidity](../verifiers/core-solidity/src/LeanSphincs160.sol) uses `verify(bytes,bytes,bytes)` (`0xde8f50a1`). For a direct ABI match with Core Solidity, substitute [`LeanSphincs160BytesVerifier`](../verifiers/fe/src/contracts.fe#L345) in the Fe command.

Run from the repository root with `SOLCORE_STD` pointing to the Solcore checkout’s `std` directory.

```sh
mkdir -p out
fe build -O 2 --contract LeanSphincs160Verifier --emit geas,runtime-bytecode \
  --out-dir out verifiers/fe
solcore --std-root "$SOLCORE_STD" --evm-version osaka \
  --emit-geas=out/LeanSphincs160.geas verifiers/core-solidity/src/LeanSphincs160.sol
```

Compare deployed runtimes. Fe writes `out/<contract>.runtime.bin`. Both Geas listings include deployment code.

For a new ABI, map both calls to the same 40-byte public key, 40-byte message and 6,772-byte signature. Compare verdicts on valid calls, then check padding, offsets, truncation and the distinction between returning `false` and reverting. New bytecode needs a fresh equivalence check.
