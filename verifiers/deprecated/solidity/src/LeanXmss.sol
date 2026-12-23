// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.24;

import {Digest, Address, HashScratch, HashSigVerifier} from "../../../solidity/src/HashSig.sol";

/// @notice Little-endian 32-bit leaf index as encoded in bytes 0..4 of a leanXMSS signature.
type LeafIndex is bytes4;

library LeafIndexLib {
    /// @notice Left-align the wire bytes in bits 224..255 of a leanXMSS address word (no byte swap needed).
    function toAddressBase(LeafIndex leaf) internal pure returns (uint256) {
        return uint256(bytes32(LeafIndex.unwrap(leaf)));
    }

    /// @notice Decode the little-endian wire bytes into an integer for Merkle path traversal.
    function toUint(LeafIndex leaf) internal pure returns (uint256) {
        uint256 value = uint32(LeafIndex.unwrap(leaf));
        unchecked {
            return ((value >> 24) & 0xff) | ((value >> 8) & 0xff00) | ((value & 0xff00) << 8) | ((value & 0xff) << 24);
        }
    }
}

using LeafIndexLib for LeafIndex global;

/// @title LeanXmss
/// @notice Stateless verifier for single-layer leanXMSS signatures (16-byte digests, height 32, 64 base-4 WOTS+C chains).
contract LeanXmss is HashSigVerifier {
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
        // Pin length as a compile-time constant so subsequent calldata slices fold `end == SIGNATURE_LENGTH`.
        bytes calldata sig = signature[0:SIGNATURE_LENGTH];

        Digest root = Digest.wrap(bytes32(bytes16(key[0:16])));
        Digest seed = Digest.wrap(bytes32(bytes16(key[16:32])));
        LeafIndex leafIndex = LeafIndex.wrap(bytes4(sig[0:4]));
        uint256 leafAddrBase = leafIndex.toAddressBase();

        bytes memory scratch = HashScratch.alloc(SCRATCH_CAPACITY);
        HashScratch.write(scratch, 0, Digest.unwrap(seed));
        HashScratch.write(scratch, WIDTH, bytes32(leafAddrBase | (uint256(TWEAK_MESSAGE) << 192)));
        HashScratch.write(scratch, PREFIX_LENGTH, bytes32(message[0:32]));
        HashScratch.write(scratch, PREFIX_LENGTH + 32, bytes32(bytes16(sig[4:20])));
        bytes32 digestWord = HashScratch.keccak(scratch, 0, MSG_INPUT_LENGTH);

        HashScratch.write(scratch, LEAF_BASE, Digest.unwrap(seed));
        HashScratch.write(scratch, LEAF_BASE + WIDTH, bytes32(leafAddrBase | (uint256(TWEAK_LEAF) << 192)));

        (bool valid, Digest leaf) = _wotsLeaf(
            sig,
            CHAINS_OFFSET,
            digestWord,
            scratch,
            LEAF_BASE,
            PREFIX_LENGTH,
            leafAddrBase | (uint256(TWEAK_CHAIN) << 192),
            WIDTH,
            2,
            CHAINS,
            TARGET_SUM,
            true
        );
        if (!valid) return false;

        Digest computedRoot = _foldPath(sig, PATH_OFFSET, WIDTH, scratch, 0, leaf, leafIndex.toUint(), HEIGHT);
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

    function _chainContext(uint256, uint256 chain) internal pure override returns (uint256) {
        // LE128(chain), with chain < 64.
        unchecked {
            return chain << 248;
        }
    }

    function _chainStep(bytes memory scratch, uint256 chainAddrBase, uint256 chainWord, uint256 step, Digest value)
        internal
        pure
        override
        returns (Digest)
    {
        // Bound: step < 3.
        unchecked {
            HashScratch.write(scratch, WIDTH, bytes32(chainAddrBase | (step << 197)));
            HashScratch.write(scratch, PREFIX_LENGTH, Digest.unwrap(value));
            HashScratch.write(scratch, PREFIX_LENGTH + WIDTH, bytes32(chainWord));
            return Digest.wrap(HashScratch.keccak(scratch, 0, SHORT_INPUT_LENGTH));
        }
    }

    function _parentHash(bytes memory scratch, uint256, uint256 height, uint256 index, Digest left, Digest right)
        internal
        pure
        override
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

    function reverse32(uint256 value) internal pure returns (uint256) {
        unchecked {
            return ((value >> 24) & 0xff) | ((value >> 8) & 0xff00) | ((value & 0xff00) << 8) | ((value & 0xff) << 24);
        }
    }
}

/// @title LeanXmss144
/// @notice Stateless verifier for EIP-8483 144-bit single-tree leanXMSS signatures
///         (18-byte digests, 22-byte FIPS 205 ADRSc, height 32, 72 base-4 WOTS+C chains, target sum 147).
contract LeanXmss144 is HashSigVerifier {
    uint256 internal constant WIDTH = 18;
    uint256 internal constant ADDRESS_LENGTH = 22;
    uint256 internal constant PREFIX_LENGTH = 40;
    uint256 internal constant HEIGHT = 32;
    uint256 internal constant CHAINS = 72;
    uint256 internal constant TARGET_SUM = 147;
    uint256 internal constant CHAINS_OFFSET = 22;
    uint256 internal constant PATH_OFFSET = 1318;
    uint256 internal constant SIGNATURE_LENGTH = 1894;

    // Single scratch buffer layout:
    //   [0..160)     message digest (122 B + 32 B MSTORE slack), then short tweakable hashes
    //                P (18) || ADRS (22) || payload (18 or 36 B)
    //   [160..1496)  leaf hash input: P (18) || ADRS_WOTS_PK (22) || ends[0..71] (1296)
    uint256 private constant LEAF_BASE = 160;
    uint256 private constant SCRATCH_CAPACITY = 1496;
    uint256 private constant MSG_INPUT_LENGTH = 122;
    uint256 private constant CHAIN_INPUT_LENGTH = 58;
    uint256 private constant NODE_INPUT_LENGTH = 76;

    uint256 internal constant ADRS_CHAIN = 0;
    uint256 internal constant ADRS_WOTS_PK = 1;
    uint256 internal constant ADRS_TREE = 2;

    // 0x00 || 0x1a || "leanXMSS:n18:h32:w4v72T147" (28 bytes, left-aligned in 32 bytes).
    bytes32 private constant FRAME = bytes32(uint256(0x001a6c65616e584d53533a6e31383a6833323a77347637325431343700000000));

    function verify(bytes calldata key, bytes calldata message, bytes calldata signature) external pure returns (bool) {
        if (key.length != 36 || message.length != 36 || signature.length != SIGNATURE_LENGTH) {
            return false;
        }
        // Pin length as a compile-time constant so subsequent calldata slices fold `end == SIGNATURE_LENGTH`.
        bytes calldata sig = signature[0:SIGNATURE_LENGTH];

        Digest root = Digest.wrap(bytes32(bytes18(key[0:18])));
        Digest seed = Digest.wrap(bytes32(bytes18(key[18:36])));
        uint256 leafIndex = LeafIndex.wrap(bytes4(sig[0:4])).toUint();

        bytes memory scratch = HashScratch.alloc(SCRATCH_CAPACITY);
        HashScratch.write(scratch, 0, bytes32(bytes18(sig[4:22])));
        HashScratch.write(scratch, 18, Digest.unwrap(seed));
        HashScratch.write(scratch, 36, Digest.unwrap(root));
        HashScratch.write(scratch, 54, FRAME);
        HashScratch.write(scratch, 82, bytes32(message[0:32]));
        HashScratch.write(scratch, 114, bytes32(bytes4(message[32:36])));
        HashScratch.write(scratch, 118, bytes32(leafIndex << 224));
        bytes32 digestWord = HashScratch.keccak(scratch, 0, MSG_INPUT_LENGTH);

        uint256 otsBase;
        unchecked {
            otsBase = leafIndex << 144;
        }
        HashScratch.write(scratch, 0, Digest.unwrap(seed));
        HashScratch.write(scratch, LEAF_BASE, Digest.unwrap(seed));
        HashScratch.write(scratch, LEAF_BASE + WIDTH, bytes32(otsBase | (ADRS_WOTS_PK << 176)));

        (bool valid, Digest leaf) = _wotsLeaf(
            sig,
            CHAINS_OFFSET,
            digestWord,
            scratch,
            LEAF_BASE,
            PREFIX_LENGTH,
            otsBase,
            WIDTH,
            2,
            CHAINS,
            TARGET_SUM,
            false
        );
        if (!valid) return false;

        Digest computedRoot =
            _foldPath(sig, PATH_OFFSET, WIDTH, scratch, ADRS_TREE << 176, leaf, leafIndex, HEIGHT);
        return computedRoot.eqPrefix(root, WIDTH);
    }

    function _chainContext(uint256 otsBase, uint256 chain) internal pure override returns (uint256) {
        // Bound: ADRS_CHAIN == 0, chain < 72. Hoisted outside the inner WOTS step loop.
        unchecked {
            return otsBase | (chain << 112);
        }
    }

    function _chainStep(bytes memory scratch, uint256, uint256 chainAddrBase, uint256 step, Digest value)
        internal
        pure
        override
        returns (Digest)
    {
        // Bound: step < 3.
        unchecked {
            HashScratch.write(scratch, WIDTH, bytes32(chainAddrBase | (step << 80)));
            HashScratch.write(scratch, PREFIX_LENGTH, Digest.unwrap(value));
            return Digest.wrap(HashScratch.keccak(scratch, 0, CHAIN_INPUT_LENGTH));
        }
    }

    function _parentHash(
        bytes memory scratch,
        uint256 treeBase,
        uint256 height,
        uint256 index,
        Digest left,
        Digest right
    ) internal pure override returns (Digest) {
        // Bound: height in 1..32, index < 2^31.
        unchecked {
            HashScratch.write(scratch, WIDTH, bytes32(treeBase | (height << 112) | (index << 80)));
            HashScratch.write(scratch, PREFIX_LENGTH, Digest.unwrap(left));
            HashScratch.write(scratch, PREFIX_LENGTH + WIDTH, Digest.unwrap(right));
            return Digest.wrap(HashScratch.keccak(scratch, 0, NODE_INPUT_LENGTH));
        }
    }
}
