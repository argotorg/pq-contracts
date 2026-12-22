// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.24;

/// @title LeanXmss160
/// @notice Stateless verifier for upstream 160-bit single-tree leanXMSS signatures
///         (ethereum/lean-xmss: n=20, 22-byte FIPS 205 ADRSc, height 32, 80 base-4 WOTS+C chains, T=160).
///         Enforces canonical 2,596-byte `abi.encodeCall` encoding (`0xde8f50a1`).
contract LeanXmss160 {
    uint256 private constant N = 20;
    uint256 private constant ADRS_LEN = 22;
    uint256 private constant PREFIX_LEN = 42;
    uint256 private constant HEIGHT = 32;
    uint256 private constant CHAINS = 80;
    uint256 private constant TARGET_SUM = 160;

    uint256 private constant CD_PK = 0x84;
    uint256 private constant CD_ROOT = 0x98;
    uint256 private constant CD_MSG = 0xe4;
    uint256 private constant CD_SIG = 0x144;
    uint256 private constant CD_SIG_VALUES = 0x15c;
    uint256 private constant CD_SIG_SIBLINGS = 0x79c;
    uint256 private constant ABI_CANONICAL_LEN = 0xa24;

    uint256 private constant LEAF_BASE = 0xa0;
    uint256 private constant LEAF_ENDS = 0xca;
    uint256 private constant MSG_INPUT_LEN = 124;
    uint256 private constant CHAIN_INPUT_LEN = 62;
    uint256 private constant NODE_INPUT_LEN = 82;
    uint256 private constant WOTS_PK_LEN = 1642;

    uint256 private constant ADRS_WOTS_PK = 1 << 176;
    uint256 private constant ADRS_TREE = 2 << 176;
    uint256 private constant MASK_2 = 0x003333333333333333333333333333333333333333;
    uint256 private constant MASK_4 = 0x000f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f;
    uint256 private constant FRAME = 0x00126c65616e584d53533a3136302d7631000000000000000000000000000000;

    function verify(bytes calldata, bytes calldata, bytes calldata) external pure returns (bool) {
        assembly ("memory-safe") {
            let bad := or(
                or(
                    or(xor(shr(224, calldataload(0)), 0xde8f50a1), xor(calldatasize(), ABI_CANONICAL_LEN)),
                    or(
                        or(xor(calldataload(0x04), 0x60), xor(calldataload(0x24), 0xc0)),
                        xor(calldataload(0x44), 0x120)
                    )
                ),
                or(
                    or(
                        or(xor(calldataload(0x64), 40), xor(calldataload(0xc4), 40)),
                        xor(calldataload(0x124), 2264)
                    ),
                    or(
                        or(shr(64, calldataload(0xac)), shr(64, calldataload(0x10c))),
                        shr(192, calldataload(0xa1c))
                    )
                )
            )
            if bad {
                revert(0, 0)
            }

            let seed := calldataload(CD_PK)
            let root := calldataload(CD_ROOT)
            let eWord := calldataload(CD_SIG)
            let e := shr(224, eWord)

            // Phase 1: H_msg = keccak256(R(20) || P(20) || root(20) || FRAME(20) || M(40) || BE32(e))
            mstore(0x00, calldataload(add(CD_SIG, 4)))
            mstore(0x14, seed)
            mstore(0x28, root)
            mstore(0x3c, FRAME)
            mstore(0x50, calldataload(CD_MSG))
            mstore(0x70, calldataload(add(CD_MSG, 32)))
            mstore(0x78, shl(224, e))
            let digest := keccak256(0x00, MSG_INPUT_LEN)

            // Branchless SWAR sum of 80 2-bit digits in top 20 bytes (mod 255).
            let d := shr(96, digest)
            let p := add(and(d, MASK_2), and(shr(2, d), MASK_2))
            let b := and(add(p, shr(4, p)), MASK_4)
            if sub(mod(b, 0xff), TARGET_SUM) {
                mstore(0x00, 0)
                return(0x00, 32)
            }

            // Phase 2: WOTS+C chain completion and leaf hash.
            let otsBase := shl(144, e)
            mstore(0x00, seed)
            mstore(0x14, otsBase)
            mstore(LEAF_BASE, seed)
            mstore(add(LEAF_BASE, 20), or(otsBase, ADRS_WOTS_PK))

            let rem := digest
            let cdPtr := CD_SIG_VALUES
            let endPtr := LEAF_ENDS
            for { let chain := 0 } lt(chain, CHAINS) { chain := add(chain, 1) } {
                let digit := shr(254, rem)
                rem := shl(2, rem)
                let val := calldataload(cdPtr)
                cdPtr := add(cdPtr, N)
                if lt(digit, 3) {
                    mstore8(37, chain)
                    for { let step := digit } lt(step, 3) { step := add(step, 1) } {
                        mstore8(41, step)
                        mstore(PREFIX_LEN, val)
                        val := keccak256(0x00, CHAIN_INPUT_LEN)
                    }
                }
                mstore(endPtr, val)
                endPtr := add(endPtr, N)
            }

            let current := keccak256(LEAF_BASE, WOTS_PK_LEN)

            // Phase 3: Merkle path climb (height 32).
            let treeBase := or(shl(176, shr(96, seed)), shr(80, ADRS_TREE))
            let sibPtr := CD_SIG_SIBLINGS
            let idx := e
            for { let h := 1 } lt(h, 33) { h := add(h, 1) } {
                let parity := and(idx, 1)
                idx := shr(1, idx)
                mstore(10, or(treeBase, or(shl(32, h), idx)))
                let sib := calldataload(sibPtr)
                sibPtr := add(sibPtr, N)
                switch parity
                case 0 {
                    mstore(PREFIX_LEN, current)
                    mstore(62, sib)
                }
                default {
                    mstore(PREFIX_LEN, sib)
                    mstore(62, current)
                }
                current := keccak256(0x00, NODE_INPUT_LEN)
            }

            mstore(0x00, eq(shr(96, current), shr(96, root)))
            return(0x00, 32)
        }
    }
}
