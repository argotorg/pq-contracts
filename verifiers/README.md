# Signature verifiers

The multi-scheme verifiers share Keccak, WOTS+C, and Merkle path code across the five schemes. The published EIP-8141 leanSPHINCS design (`ethereum/lean-sphincs` at `e03316d`: 18-byte nodes, 36-byte public keys and messages, 5,646-byte signatures; `sphincs_v2` in Fe, `LeanSphincsV2` in Solidity and Core Solidity) is exposed both through the `verify(bytes,bytes,bytes)` comparison ABI and through the raw 5,746-byte EIP-8141 protocol verifier interface (`LeanSphincsEip8141`: `key || msg || pk || signature`, checking `key == keccak256(pk)`, signing `msg || 0x00000000`, returning empty on accept, reverting on reject). Alongside it, the upstream `sphincs-160` design (`ethereum/lean-sphincs` at `b8baf1b`, PR #90: 20-byte nodes, 40-byte public keys and messages, 6,772-byte signatures, FORS 17×10, layers 5+5+20, WOTS+C 40 chains / target sum 375; `sphincs_160` / `LeanSphincs160` and the proposed 6,876-byte `LeanSphincs160Eip8141` protocol verifier adaptation signing `msg || 0x0000000000000000`) is implemented in all three languages. The earlier pre-2026-12-11 leanSPHINCS design (16-byte nodes, 32-byte key and message, 7,740-byte signature; `sphincs_v1` / `LeanSphincsV1`) and both 128-bit and 144-bit EIP-8483 leanXMSS profiles are kept alongside them for benchmark comparison.

Every implementation passes the reference vectors and mutation sets, including the `ethereum/lean-sphincs@e03316d` Solidity and Lean vectors, `leanEthereum/leanVM@bindings-v0.23.0-beta.3` known answers, `tests-hegota-devnet@v0.1.0` protocol-verifier fixtures, and the `ethereum/lean-sphincs@b8baf1b` (`sphincs-160`) Solidity (37 Python), Lean (4 Spec), and 9 EIP-8141 32-byte-message protocol fixtures. Gas and size per scheme and compiler are in [Benchmarks](../BENCHMARKS.md#signature-verifiers).

Foundry replays the [Fe vectors](fe/src/) and their mutations, and measures one accepting warm call per build on Osaka. The upstream reference uses its fixed-width key and message ABI; the variable-length verifiers also check short keys and messages, and the two protocol verifiers check their respective 5,746-byte and 6,876-byte frames.

## Standalone leanSPHINCS-160 in Fe

[LeanSphincs160Standalone](fe-sphincs-160/src/lib.fe) implements the [Geas ABI at `8cc0d76`](https://github.com/ethereum/lean-sphincs/blob/8cc0d76056d9a102bb08fd245d96bb08e77b3e0a/evm/README.md#abi-and-staticcall-usage). The ingot needs only [`fe.toml`](fe-sphincs-160/fe.toml), [`src/lib.fe`](fe-sphincs-160/src/lib.fe) and Fe’s built-in `core` and `std` libraries. The source includes the contract and its unit tests.

Encode `verify(bytes,bytes,bytes)` with `abi.encodeCall`. The 40-byte public key, 40-byte message and 6,772-byte signature occupy exactly 7,108 bytes of calldata including the selector. The offsets must be `(0x60, 0xc0, 0x120)` and all padding must be zero. Malformed calls and wrong argument lengths revert. A well-formed call returns `false` for an invalid signature.

`PublicKey::root_from_sig` consumes the signature in wire order. The randomizer, public key, frame and message determine the 17 FORS indices and the starting tree and leaf. The FORS public key is the first WOTS+C message. Each WOTS+C public key becomes a leaf whose authentication path yields the next root. The three paths have 5, 5 and 20 nodes from bottom to top.

The [benchmarked Fe revision](../BENCHMARKS.md#leansphincs-160-bit-profile) produced these `0x`-prefixed hex files. Deploy the creation code and compare the installed code with the corresponding runtime.

| Fe flags | Creation bytes | Runtime bytes |
| --- | ---: | ---: |
| `-O s` | [8,574](fe-sphincs-160/build/lean_sphincs_160.sonatina-os.creation.hex) | [8,554](fe-sphincs-160/build/lean_sphincs_160.sonatina-os.runtime.hex) |
| `-O 2` | [14,370](fe-sphincs-160/build/lean_sphincs_160.sonatina-o2.creation.hex) | [14,350](fe-sphincs-160/build/lean_sphincs_160.sonatina-o2.runtime.hex) |
| `-O 2 --optimize-runs max` | [17,637](fe-sphincs-160/build/lean_sphincs_160.sonatina-o2-max.creation.hex) | [17,617](fe-sphincs-160/build/lean_sphincs_160.sonatina-o2-max.runtime.hex) |

The [Lean bytecode proof](../formal/README.md) checks each constructor and proves that all three runtimes return the result of the Ethereum Lean specification on well-formed calls. It also covers malformed calldata, nonzero value and execution gas bounds.

Run from the repository root. To reproduce a different row, replace `-O s` in the build command with that row’s flags. Fe emits the same hex without the `0x` prefix.

```sh
ingot=verifiers/fe-sphincs-160
out=verifiers/core-solidity/out
fe test -O s "$ingot"
fe test -O 2 "$ingot"
fe build -O s --emit bytecode,runtime-bytecode --out-dir "$out/standalone" "$ingot"
```

To run the standalone Foundry suite, use `solc 0.8.39` and the build above. It checks the ABI, known answers and mutations, and forwards 79,000 gas for each accepted fixture.

```sh
mkdir -p "$out/bytecode/fe"
cp "$out/standalone/LeanSphincs160Standalone.bin" "$out/bytecode/fe/LeanSphincs160Standalone.hex"
forge test --root verifiers/core-solidity --use "$(command -v solc)" --evm-version osaka --match-contract '^FeSphincs160StandaloneTest$' -vv
```

## Multi-scheme Fe verifiers

The multi-scheme `LeanSphincs160BytesVerifier` keeps the [earlier Geas rule at `5e06f77`](https://github.com/ethereum/lean-sphincs/blob/5e06f7733a30297d91e93a66f4e3086dc6cde1e3/evm/README.md#abi-and-staticcall-usage). It returns `false` for decodable arguments of the wrong lengths. It reverts on malformed ABI data and requires the same canonical encoding as the standalone contract for correctly sized arguments. The fixed ABI, raw protocol and 144-bit verifiers keep their own input formats.

## Full verifier suite

Run from the repository root with `solc 0.8.39` (required by the unmodified `reference/sphincs-160/LeanSphincs.sol` pragma). For Core Solidity, set `SOLCORE_STD` to the compiler's standard-library directory.

```sh
forge test --root verifiers/solidity --use "$(command -v solc)" --evm-version osaka -vv
for ingot in verifiers/fe verifiers/fe-sphincs-160; do
    fe build -O 2 --emit bytecode --out-dir verifiers/core-solidity/out/fe "$ingot" || exit 1
done
mkdir -p verifiers/core-solidity/out/bytecode/fe
for f in verifiers/core-solidity/out/fe/*.bin; do cp "$f" "verifiers/core-solidity/out/bytecode/fe/$(basename "$f" .bin).hex"; done
verifiers/core-solidity/compile.sh solcore "$SOLCORE_STD" solc sonatina verifiers/core-solidity/out/bytecode
forge test --root verifiers/core-solidity --use "$(command -v solc)" --evm-version osaka -vv
```

Pass `--optimize-runs RUNS` immediately after the output directory to set the
expected execution count for all selected Sonatina builds. The compiler accepts
a count or `max`. This option takes precedence over `SPHINCS_OPTIMIZE_RUNS` and
leaves the Yul build at 1,000,000 runs.

To favor execution gas over deployment size, rebuild both Core Solidity protocol verifiers with a Sonatina compiler that supports `--optimize-runs`.

```sh
SPHINCS_OPTIMIZE_RUNS=max verifiers/core-solidity/compile.sh solcore "$SOLCORE_STD" solc sonatina verifiers/core-solidity/out/bytecode LeanSphincsEip8141 LeanSphincs160Eip8141
forge test --root verifiers/core-solidity --use "$(command -v solc)" --evm-version osaka --match-contract 'SonatinaSphincs(160)?Eip8141Test' -vv
```

The default is `-O 2`. Both protocol gas tests measure a warm call on the first valid fixture. The 144-bit test also reports the most expensive of its four valid fixtures. A frame transaction also pays for the rest of verification.

The Fe builds run in the same Foundry harness as the others, through `verify(bytes,bytes,bytes)`, the fixed-width ABIs, and the raw 5,746-byte `LeanSphincsEip8141` and 6,876-byte `LeanSphincs160Eip8141` fallbacks. The Fe and Core Solidity (Sonatina) builds share a backend.

Run the multi-scheme ingot’s native Fe tests in groups. Linking every fixture into one optimized test program can exceed the 16-bit jump table offset limit.

```sh
for group in xmss_ sphincs_v1 sphincs_v2 sphincs_eip8141 sphincs_160 hashsig_; do
    fe test -O 2 --filter "$group" verifiers/fe || exit 1
done
```

A differential fuzz suite feeds the same inputs to every build of each scheme (including both protocol verifiers) and requires identical results. After building the bytecode above:

```sh
forge test --root verifiers/core-solidity --use "$(command -v solc)" --evm-version osaka --match-contract DifferentialFuzzTest --fuzz-runs 20000 --fuzz-seed 0x20261209 -vv
```

See [public devnet admission](../BENCHMARKS.md#public-devnet-admission) for the separate frame transaction results. Foundry measures ordinary calls and does not submit transactions to the devnet.
