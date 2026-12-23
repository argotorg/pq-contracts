# Deprecated signature verifiers

This directory holds superseded 128-bit and 144-bit (`hegota-devnet-0` and earlier) verifier contracts, references, and vector harnesses moved out of the active `verifiers/core-solidity/` and `verifiers/solidity/` directories.

Active upstream targets use 160-bit parameters (20-byte nodes, 40-byte public keys, and 40-byte messages):

- `LeanSphincs160` and `LeanSphincs160Eip8141` (in `verifiers/core-solidity/` and `verifiers/solidity/`, matching `ethereum/lean-sphincs`).
- `LeanXmss160` (not yet implemented in Core Solidity or Solidity; upstream standalone Geas lives in `ethereum/lean-xmss` and `ethereum/sys-asm` #62).

Moved here:

- `core-solidity/src/`: `LeanSphincsV1.sol`, `LeanSphincsV2.sol`, `LeanSphincsEip8141.sol`, `LeanXmss.sol`, `LeanXmss144.sol`
- `solidity/reference/`: `LeanSphincs.sol` (144-bit reference)
- `solidity/src/`: `LeanXmss.sol` (128-bit and 144-bit), `LeanSphincsDeprecated.sol` (`LeanSphincsV1`, `LeanSphincsV2Base`, `LeanSphincsV2`, `LeanSphincsEip8141`)
- `solidity/test/`: `DeprecatedVerifierVectors.sol` (vector harnesses retained for `verifiers/core-solidity/test/Fe.t.sol` until `verifiers/fe/` is updated)
