# Comparing leanSPHINCS-160 verifiers

The [Solidity reference](../verifiers/solidity/reference/sphincs-160/LeanSphincs.sol) matches the [source pinned by EquiVM](https://github.com/lefterislazar/lean-sphincs-equivm/blob/7c14df18494d190fd037ac3db379dadd9544af68/LeanSphincs/sources.sha256). The proof relates that compiled runtime to the [Stele specification](https://github.com/lefterislazar/lean-sphincs-equivm/blob/7c14df18494d190fd037ac3db379dadd9544af68/LeanSphincs/Spec.lean).

The ongoing [hevm comparison](https://github.com/msooseth/sphincs-eq/tree/aa163fd3ef04ab285087c969827e4b0bfc56d75d) tracks a separate, earlier hand-written Geas implementation.

Run either example from the repository root.

## Solcore · Dynamic bytes ABI

[LeanSphincs160](../verifiers/core-solidity/src/LeanSphincs160.sol) uses `verify(bytes,bytes,bytes)` (`0xde8f50a1`). Set `SOLCORE_STD` to the Solcore checkout’s `std` directory.

```sh
mkdir -p out
solcore --std-root "$SOLCORE_STD" --evm-version osaka \
  --emit-geas=out/LeanSphincs160.geas verifiers/core-solidity/src/LeanSphincs160.sol
```

To match this ABI in Fe, use [`LeanSphincs160BytesVerifier`](../verifiers/fe/src/contracts.fe#L345) as the `--contract` argument in the Fe command below.

## Fe · Solidity reference ABI

[LeanSphincs160Verifier](../verifiers/fe/src/contracts.fe#L266) uses `verify(bytes32,bytes32,bytes32,bytes32,bytes)` (`0xf2fd7e98`).

```sh
fe build -O 2 --contract LeanSphincs160Verifier --emit geas,runtime-bytecode \
  --out-dir out verifiers/fe
```

Fe writes `out/LeanSphincs160Verifier.geas` and `out/LeanSphincs160Verifier.runtime.bin`.

## Equivalence checks

Compare deployed runtimes. Both Geas listings include deployment code.

- Map both calls to the same 40-byte public key, 40-byte message and 6,772-byte signature.
- Compare verdicts, then check padding, offsets and truncation. Distinguish `false` from a revert.

New bytecode needs a fresh equivalence check.
