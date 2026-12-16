# Frame transactions and post-quantum signatures

**First agree on what HASCLAIM reads.** The fixed form takes a verifier, a key and a message from the stack. The proposed variable form takes a verifier, a memory offset and a length. Both consume three words. A compiler and a VM can disagree without a stack error.

## EIP cheat sheet

| Proposal | What changes | What to check |
| --- | --- | --- |
| [EIP-8141](https://github.com/ethereum/EIPs/blob/2a8d5a46622e01fe04eb602965c33fdd1cc6d57f/EIPS/eip-8141.md) | Type 6 transactions carry a sequence of frames. PROOF establishes claims. VERIFY checks authorization and can approve payment. | Match the compiler target to the VM and the wallet. |
| [EIP-7851](https://github.com/ethereum/EIPs/blob/7620737a0a26514306408f51e55d6f00160a5d4a/EIPS/eip-7851.md) | SETSELFDELEGATE lets a delegated account change its delegation and disable residual ECDSA authority. | The instruction terminates execution on success. |
| [EIP-8151](https://github.com/ethereum/EIPs/blob/aa898f9d7fb96663cb153d90f97319749a0bffa0/EIPS/eip-8151.md) | Recovery checks the signer's code. A contract can vouch for a signature in transient storage. | Repeated calls can differ. The updated base cost is 2,800 gas. Frozen Hegotá uses 3,000. |
| [EIP-7906](https://github.com/ethereum/EIPs/blob/7188434ff8a816c192663fb8b150ae344ad52fa3/EIPS/eip-7906.md) | Trailing ASSERT frames inspect net changes and logs with TXTRACE and EVENTDATACOPY. | Mode 4 is ASSERT. Mode 3 is PROOF. Failed assertions undo the body but preserve payment approval. |
| [EIP-8298](https://github.com/ethereum/EIPs/blob/43032fdb1a08b3b2dadafeb96402a3ff0b879d39/EIPS/eip-8298.md) | SETCODEFROM adopts deployed code and returns a success flag. | It shares opcode `0xa7` with EIP-7851. Select one. |
| [EIP-8250](https://github.com/ethereum/EIPs/blob/8f98797088b5383c6ed99727c44322bf453a813d/EIPS/eip-8250.md) | Keyed nonces allow independent transaction sequences. | Include the keys in the signing commitment. |
| [EIP-8483](https://github.com/ethereum/EIPs/blob/b65a019600003b4dd7e8a4b39bc7961f7edecd95/EIPS/eip-8483.md) | Validators and builders register post-quantum material through the execution layer. | This is separate from wallet proof verification. |

## Five open changes to EIP-8141

These are pull request numbers. The examples use the December 16, 2026 revisions.

| Change | Effect |
| --- | --- |
| [#12907](https://github.com/ethereum/EIPs/pull/12907) | Only VERIFY frames may request approval. This can accompany either signing format. |
| [#12930](https://github.com/ethereum/EIPs/pull/12930) | Length-prefixed keys and messages support a 36-byte leanSPHINCS public key directly. The verifier pads the 32-byte message with four zero bytes. |
| [#12931](https://github.com/ethereum/EIPs/pull/12931) and [#12932](https://github.com/ethereum/EIPs/pull/12932) | Pair the 40-byte signing hash with the 40-byte verifier. Both require variable claims. |
| [#12845](https://github.com/ethereum/EIPs/pull/12845) | SSZ changes transaction and receipt encoding and uses a 32-byte SHA-256 signing root. The current draft uses fixed claims. Keep it separate from the variable and wide proposals. |

## Try one transaction

The [mixed-signature example](https://github.com/ethereum/EIPs/blob/ee55b43689c992616afdf5c4f83bf369ebd63d88/assets/eip-8141/mixed-signatures.json) needs both secp256k1 and leanSPHINCS. Select `bogota+12930+12931+12932` for this example. Use the [FEVM replay instructions](https://github.com/micahscopes/fevm/blob/3c491c41c40a5ce0ecef3854a7c61cc10278d9af/native/conformance/README.md#frame-transaction-vectors) to obtain the pinned inputs and run the compiled account. The account must approve with both claims. Disabling wide signing or changing a proof must prevent approval.

The [devnet account](../account/) follows the fixed convention. Its bytecode and the [devnet benchmarks](../BENCHMARKS.md) remain separate from this experiment.

## Implementation branches

Each project link follows its development branch. The commit beside it records the published revision on December 16. Use matching proposal settings across the compiler and execution layers.

- [Classic Solidity](https://github.com/micahscopes/solidity/tree/frames-pqai-latest) ([7ff586f2](https://github.com/micahscopes/solidity/commit/7ff586f21d67081723cb1aa35a705dd7e6e84ce6)) and [Core Solidity](https://github.com/micahscopes/solcore-rs/tree/frames-pqai-latest) ([1d8101de](https://github.com/micahscopes/solcore-rs/commit/1d8101de556f233122507b6f74d1d7cb681b1741)) compile the Solidity examples.
- [Fe](https://github.com/micahscopes/fe/tree/frames-pqai-latest) ([f660f098](https://github.com/micahscopes/fe/commit/f660f098118b10e7ff8395d6cc9c9ada0092208b)) and [Sonatina](https://github.com/micahscopes/sonatina/tree/frames-pqai-latest) ([ac812545](https://github.com/micahscopes/sonatina/commit/ac812545d6d184b646954c98419694cd437e5bb5)) provide the Fe frontend and the backend shared with Core Solidity.
- [FEVM](https://github.com/micahscopes/fevm/tree/frames-pqai-latest) ([3c491c41](https://github.com/micahscopes/fevm/commit/3c491c41c40a5ce0ecef3854a7c61cc10278d9af)) runs the native conformance replay.
- [evmone](https://github.com/micahscopes/evmone/tree/frames-pqai-latest) ([669372b6](https://github.com/micahscopes/evmone/commit/669372b62118087fd83789a70286267583b0dfe7)) and [hevm](https://github.com/micahscopes/hevm/tree/frames-pqai-latest) ([6184864f](https://github.com/micahscopes/hevm/commit/6184864f18de80ae08dfff8dd37815962d6c62d7)) provide independent execution checks.

## Questions for implementers

1. Which target and example account should wallets use for each claim format?
2. Can clients and compilers share the mixed transaction with one negative case per proof?
3. If SSZ and wide signing are to coexist, how should a 40-byte message be derived from the 32-byte root?
4. Should a Solidity constant initializer be allowed to call ecrecover when its result depends on transient storage?
