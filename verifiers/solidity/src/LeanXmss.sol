// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.24;

import {Digest, Address, HashScratch, HashSigCore} from "./HashSig.sol";

type LeafIndex is uint32;

/// @title LeanXmss
/// @notice Stateless verifier for single-layer leanXMSS signatures (16-byte digests, height 32, 64 base-4 WOTS+C chains).
contract LeanXmss {
    uint256 internal constant WIDTH = 16;
    uint256 internal constant ADDRESS_LENGTH = 16;
    uint256 internal constant PREFIX_LENGTH = 32;
    uint256 internal constant HEIGHT = 32;
    uint256 internal constant CHAINS = 64;
    uint256 internal constant TARGET_SUM = 133;
    uint256 internal constant CHAINS_OFFSET = 20;
    uint256 internal constant PATH_OFFSET = 1044;
    uint256 internal constant SIGNATURE_LENGTH = 1556;

    // Single scratch buffer layout:
    //   [0..80)     short hash input: P (16) || A (16) || payload (32..48), with 16 bytes of slack to 96
    //   [96..1152)  leaf hash input:  P (16) || A_leaf (16) || ends[0..63] (1024)
    uint256 private constant LEAF_BASE = 96;
    uint256 private constant SCRATCH_CAPACITY = 1152;
    uint256 private constant SHORT_INPUT_LENGTH = 64;
    uint256 private constant MSG_INPUT_LENGTH = 80;

    uint8 internal constant TWEAK_CHAIN = 1;
    uint8 internal constant TWEAK_LEAF = 2;
    uint8 internal constant TWEAK_NODE = 3;
    uint8 internal constant TWEAK_MESSAGE = 12;

    function verify(bytes calldata key, bytes calldata message, bytes calldata signature) external pure returns (bool) {
        if (key.length != 32 || message.length != 32 || signature.length != SIGNATURE_LENGTH) {
            return false;
        }

        Digest root = Digest.wrap(bytes32(bytes16(key[0:16])));
        Digest seed = Digest.wrap(bytes32(bytes16(key[16:32])));
        bytes4 leafIndexLE = bytes4(signature[0:4]);
        // Raw little-endian leaf index left-aligned in bits 224..255 of the address word.
        uint256 leafAddrBase = uint256(bytes32(leafIndexLE));

        bytes memory scratch = HashScratch.alloc(SCRATCH_CAPACITY);
        HashScratch.write(scratch, 0, Digest.unwrap(seed));
        HashScratch.write(scratch, WIDTH, bytes32(leafAddrBase | (uint256(TWEAK_MESSAGE) << 192)));
        HashScratch.write(scratch, PREFIX_LENGTH, bytes32(message[0:32]));
        HashScratch.write(scratch, PREFIX_LENGTH + 32, bytes32(bytes16(signature[4:20])));
        bytes32 digestWord = HashScratch.keccak(scratch, 0, MSG_INPUT_LENGTH);

        HashScratch.write(scratch, LEAF_BASE, Digest.unwrap(seed));
        HashScratch.write(scratch, LEAF_BASE + WIDTH, bytes32(leafAddrBase | (uint256(TWEAK_LEAF) << 192)));

        (bool valid, Digest leaf) = HashSigCore.wotsLeaf(
            signature[CHAINS_OFFSET:PATH_OFFSET],
            digestWord,
            scratch,
            LEAF_BASE,
            PREFIX_LENGTH,
            leafAddrBase | (uint256(TWEAK_CHAIN) << 192),
            WIDTH,
            2,
            TARGET_SUM,
            true,
            chainStepScratch
        );
        if (!valid) return false;

        uint256 idx = reverse32(uint32(leafIndexLE));
        Digest computedRoot =
            HashSigCore.foldPath(signature[PATH_OFFSET:], WIDTH, scratch, 0, leaf, idx, HEIGHT, parentHashScratch);
        return computedRoot.eqPrefix(root, WIDTH);
    }

    // LE32(lo) || LE24(hi) || (tag | step << 5) || zeroes, left-aligned in 32 bytes.
    function encodeAddress(uint8 tag, uint8 step, uint24 hi, uint32 lo) internal pure returns (Address) {
        unchecked {
            uint256 word = (uint256(reverse32(lo)) << 224) | (uint256(reverse32(uint32(hi)) >> 8) << 200)
                | (uint256(tag | (step << 5)) << 192);
            return Address.wrap(bytes32(word));
        }
    }

    function chainStepScratch(bytes memory scratch, uint256 chainAddrBase, uint256 chain, uint256 step, Digest value)
        internal
        pure
        returns (Digest)
    {
        // Bound: step < 3, chain < 64.
        unchecked {
            HashScratch.write(scratch, WIDTH, bytes32(chainAddrBase | (step << 197)));
            HashScratch.write(scratch, PREFIX_LENGTH, Digest.unwrap(value));
            // LE128(chain), with chain < 64.
            HashScratch.write(scratch, PREFIX_LENGTH + WIDTH, bytes32(chain << 248));
            return Digest.wrap(HashScratch.keccak(scratch, 0, SHORT_INPUT_LENGTH));
        }
    }

    function parentHashScratch(bytes memory scratch, uint256, uint256 height, uint256 index, Digest left, Digest right)
        internal
        pure
        returns (Digest)
    {
        // Bound: height in 1..32, so LE24(height) has byte 0 == height and bytes 1..2 == 0; index < 2^32.
        unchecked {
            uint256 addr = (reverse32(index) << 224) | (height << 216) | (uint256(TWEAK_NODE) << 192);
            HashScratch.write(scratch, WIDTH, bytes32(addr));
            HashScratch.write(scratch, PREFIX_LENGTH, Digest.unwrap(left));
            HashScratch.write(scratch, PREFIX_LENGTH + WIDTH, Digest.unwrap(right));
            return Digest.wrap(HashScratch.keccak(scratch, 0, SHORT_INPUT_LENGTH));
        }
    }

    function chainStep(Digest seed, LeafIndex leafIndex, uint256 chain, uint256 step, Digest value)
        internal
        pure
        returns (Digest)
    {
        bytes memory scratch = HashScratch.alloc(SHORT_INPUT_LENGTH);
        HashScratch.write(scratch, 0, Digest.unwrap(seed));
        uint256 chainAddrBase = (reverse32(LeafIndex.unwrap(leafIndex)) << 224) | (uint256(TWEAK_CHAIN) << 192);
        return chainStepScratch(scratch, chainAddrBase, chain, step, value).truncate(WIDTH);
    }

    function parentHash(Digest seed, uint256 height, uint256 index, Digest left, Digest right)
        internal
        pure
        returns (Digest)
    {
        bytes memory scratch = HashScratch.alloc(SHORT_INPUT_LENGTH);
        HashScratch.write(scratch, 0, Digest.unwrap(seed));
        return parentHashScratch(scratch, 0, height, index, left, right).truncate(WIDTH);
    }

    function reverse32(uint256 value) internal pure returns (uint256) {
        unchecked {
            return ((value >> 24) & 0xff) | ((value >> 8) & 0xff00) | ((value & 0xff00) << 8) | ((value & 0xff) << 24);
        }
    }
}
