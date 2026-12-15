// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.24;

import {Digest, Address, HashScratch, HashSig, HashSigVerifier} from "./HashSig.sol";

/// @title LeanSphincs
/// @notice Generic stateless verifier for leanSPHINCS, specialized at compile time through virtual
///         pure parameter getters and two scheme hooks (address base packing and message digest).
/// @dev Solidity 0.8.33 does not scalarize or constant-fold `memory` parameter structs across loops,
///      whereas `internal pure virtual` overrides are completely inlined and constant-folded under via-IR.
abstract contract LeanSphincs is HashSigVerifier {
    uint256 internal constant WOTS_HASH = 0;
    uint256 internal constant WOTS_PK = 1;
    uint256 internal constant TREE = 2;
    uint256 internal constant FORS_TREE = 3;
    uint256 internal constant FORS_ROOTS = 4;
    uint256 internal constant WOTS_ENC = 7;

    uint256 internal constant LAYERS = 3;
    uint256 internal constant FORS_HEIGHT = 10;
    uint256 internal constant COUNTER_LENGTH = 4;

    // Single scratch buffer layout:
    //   [0..160)   message digest (up to 132 B + 28 B MSTORE slack), then short tweakable hashes
    //              P (n) || ADRS (adrsLen) || payload (up to 2*n, max 76..82 B + slack <= 114 B)
    //   [160..)    shared compression input: FORS_ROOTS (prefix + k*n), then WOTS_PK (prefix + v*n)
    uint256 private constant COMPRESS_BASE = 160;

    function _width() internal pure virtual returns (uint256);
    function _messageLength() internal pure virtual returns (uint256);
    function _addressLength() internal pure virtual returns (uint256);
    function _forsTrees() internal pure virtual returns (uint256);
    function _digitBits() internal pure virtual returns (uint256);
    function _targetSum() internal pure virtual returns (uint256);
    function _layerHeight(uint256 layer) internal pure virtual returns (uint256);

    function _addressBase(uint256 layer, uint256 tree, uint256 keypair) internal pure virtual returns (uint256);

    function _messageDigest(bytes memory scratch, Digest randomizer, Digest seed, Digest root, bytes calldata message)
        internal
        pure
        virtual
        returns (uint256 first, uint256 second);

    function _verify(bytes calldata key, bytes calldata message, bytes calldata signature)
        internal
        pure
        returns (bool)
    {
        uint256 n = _width();
        uint256 adrsLen = _addressLength();
        uint256 prefixLen;
        uint256 chains;
        uint256 wotsLength;
        uint256 layersOffset;
        uint256 signatureLength;
        uint256 treeBits;
        uint256 h0 = _layerHeight(0);
        // Bound: all derived lengths are small compile-time constants (< 8192).
        unchecked {
            prefixLen = n + adrsLen;
            treeBits = _layerHeight(1) + _layerHeight(2);
            chains = (n << 3) / _digitBits();
            wotsLength = COUNTER_LENGTH + chains * n;
            layersOffset = n + _forsTrees() * (1 + FORS_HEIGHT) * n;
            signatureLength = layersOffset + LAYERS * wotsLength + (h0 + treeBits) * n;
        }
        if (key.length != 2 * n || message.length != _messageLength() || signature.length != signatureLength) {
            return false;
        }
        // Pin length as a compile-time constant so subsequent calldata slices fold `end == signatureLength`.
        bytes calldata sig = signature[0:signatureLength];

        Digest seed = Digest.wrap(bytes32(key[0:n]));
        Digest root = Digest.wrap(bytes32(key[n:2 * n]));
        Digest randomizer = Digest.wrap(bytes32(sig[0:n]));

        bytes memory scratch;
        unchecked {
            scratch = HashScratch.alloc(COMPRESS_BASE + prefixLen + chains * n);
        }
        (uint256 first, uint256 second) = _messageDigest(scratch, randomizer, seed, root, message);

        uint256 tree;
        uint256 leaf;
        uint256 index;
        // Bound: forsBits in {160, 176, 240}, treeBits in {18, 23, 25}, h0 in {5, 8}.
        unchecked {
            uint256 forsBits = _wholeBytes(_forsTrees() * FORS_HEIGHT);
            uint256 treeFieldBits = _wholeBytes(treeBits);
            tree = _bits(first, second, forsBits, treeFieldBits) & _mask(treeBits);
            leaf = _bits(first, second, forsBits + treeFieldBits, _wholeBytes(h0)) & _mask(h0);
            index = (tree << h0) | leaf;
        }

        // Seed is constant across every tweakable hash; write it once in each scratch region.
        HashScratch.write(scratch, 0, Digest.unwrap(seed));
        HashScratch.write(scratch, COMPRESS_BASE, Digest.unwrap(seed));

        Digest current = _recoverFors(scratch, tree, leaf, first, sig);

        uint256 offset = layersOffset;
        uint256 adrsShift;
        unchecked {
            adrsShift = (32 - adrsLen) << 3;
        }
        for (uint256 layer; layer < LAYERS;) {
            uint256 layerHeight = _layerHeight(layer);
            uint256 otsBase;
            unchecked {
                leaf = index & _mask(layerHeight);
                index >>= layerHeight;
                otsBase = _addressBase(layer, index, leaf);
            }

            HashScratch.write(scratch, n, Address.unwrap(_packAddress(otsBase, WOTS_ENC, 0, 0, adrsShift)));
            HashScratch.write(scratch, prefixLen, Digest.unwrap(current));
            // Bound: offset + COUNTER_LENGTH <= signatureLength; keccak stops at +4 so trailing bytes are ignored.
            bytes32 digestWord;
            unchecked {
                HashScratch.write(scratch, prefixLen + n, HashSig.readWord(sig, offset));
                digestWord = HashScratch.keccak(scratch, 0, prefixLen + n + COUNTER_LENGTH);
            }

            HashScratch.write(
                scratch, COMPRESS_BASE + n, Address.unwrap(_packAddress(otsBase, WOTS_PK, 0, 0, adrsShift))
            );
            bool valid;
            Digest node;
            unchecked {
                (valid, node) = _wotsLeaf(
                    sig,
                    offset + COUNTER_LENGTH,
                    digestWord,
                    scratch,
                    COMPRESS_BASE,
                    prefixLen,
                    otsBase,
                    n,
                    _digitBits(),
                    chains,
                    _targetSum(),
                    false
                );
            }
            if (!valid) return false;

            unchecked {
                offset += wotsLength;
                uint256 treeBase = _addressBase(layer, index, 0) | (TREE << (96 + adrsShift));
                current = _foldPath(sig, offset, n, scratch, treeBase, node, leaf, layerHeight);
                offset += layerHeight * n;
                ++layer;
            }
        }
        return current.eqPrefix(root, n);
    }

    function encodeAddress(uint256 layer, uint256 tree, uint256 tag, uint256 keypair, uint256 word2, uint256 word3)
        internal
        pure
        returns (Address)
    {
        unchecked {
            uint256 adrsShift = (32 - _addressLength()) << 3;
            return _packAddress(_addressBase(layer, tree, keypair), tag, word2, word3, adrsShift);
        }
    }

    function _recoverFors(bytes memory scratch, uint256 tree, uint256 leaf, uint256 first, bytes calldata signature)
        private
        pure
        returns (Digest)
    {
        uint256 n = _width();
        uint256 adrsLen = _addressLength();
        uint256 forsTrees = _forsTrees();
        // Bound: forsTrees * FORS_HEIGHT <= 240 <= 256, so every 10-bit leaf index lies in `first`.
        unchecked {
            uint256 prefixLen = n + adrsLen;
            uint256 adrsShift = (32 - adrsLen) << 3;
            uint256 base = _addressBase(0, tree, leaf);
            HashScratch.write(
                scratch, COMPRESS_BASE + n, Address.unwrap(_packAddress(base, FORS_ROOTS, 0, 0, adrsShift))
            );

            uint256 forsTreeBase = base | (FORS_TREE << (96 + adrsShift));
            uint256 openingStride = (1 + FORS_HEIGHT) * n;
            uint256 rootCursor = COMPRESS_BASE + prefixLen;
            uint256 sigOff = n;
            uint256 forsBits = first;

            for (uint256 opening; opening < forsTrees; ++opening) {
                uint256 leafIdx = forsBits >> (256 - FORS_HEIGHT);
                forsBits <<= FORS_HEIGHT;
                // High bits select the FORS tree and remain part of each parent index while climbing.
                uint256 index = (opening << FORS_HEIGHT) | leafIdx;

                HashScratch.write(scratch, n, bytes32(forsTreeBase | (index << adrsShift)));
                HashScratch.write(scratch, prefixLen, HashSig.readWord(signature, sigOff));
                Digest node = Digest.wrap(HashScratch.keccak(scratch, 0, prefixLen + n));

                Digest treeRoot = _foldPath(signature, sigOff + n, n, scratch, forsTreeBase, node, index, FORS_HEIGHT);
                HashScratch.write(scratch, rootCursor, Digest.unwrap(treeRoot));
                rootCursor += n;
                sigOff += openingStride;
            }
            return Digest.wrap(HashScratch.keccak(scratch, COMPRESS_BASE, rootCursor - COMPRESS_BASE));
        }
    }

    function _chainContext(uint256 otsBase, uint256 chain) internal pure override returns (uint256) {
        // Bound: WOTS_HASH == 0, chain < 64. Hoisted outside the inner WOTS step loop.
        unchecked {
            uint256 adrsShift = (32 - _addressLength()) << 3;
            return otsBase | (chain << (32 + adrsShift));
        }
    }

    function _chainStep(bytes memory scratch, uint256, uint256 chainAddrBase, uint256 step, Digest value)
        internal
        pure
        override
        returns (Digest)
    {
        uint256 n = _width();
        uint256 adrsLen = _addressLength();
        // Bound: step < 15.
        unchecked {
            uint256 prefixLen = n + adrsLen;
            uint256 adrsShift = (32 - adrsLen) << 3;
            HashScratch.write(scratch, n, bytes32(chainAddrBase | (step << adrsShift)));
            HashScratch.write(scratch, prefixLen, Digest.unwrap(value));
            return Digest.wrap(HashScratch.keccak(scratch, 0, prefixLen + n));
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
        uint256 n = _width();
        uint256 adrsLen = _addressLength();
        // Bound: tree tag is already packed in treeBase; height <= 20, index < 2^20.
        unchecked {
            uint256 prefixLen = n + adrsLen;
            uint256 adrsShift = (32 - adrsLen) << 3;
            HashScratch.write(scratch, n, bytes32(treeBase | (height << (32 + adrsShift)) | (index << adrsShift)));
            HashScratch.write(scratch, prefixLen, Digest.unwrap(left));
            HashScratch.write(scratch, prefixLen + n, Digest.unwrap(right));
            return Digest.wrap(HashScratch.keccak(scratch, 0, prefixLen + 2 * n));
        }
    }

    function _packAddress(uint256 base, uint256 tag, uint256 word2, uint256 word3, uint256 adrsShift)
        private
        pure
        returns (Address)
    {
        unchecked {
            return Address.wrap(
                bytes32(base | (tag << (96 + adrsShift)) | (word2 << (32 + adrsShift)) | (word3 << adrsShift))
            );
        }
    }

    function _wholeBytes(uint256 bitLength) private pure returns (uint256) {
        unchecked {
            return ((bitLength + 7) >> 3) << 3;
        }
    }

    function _mask(uint256 bitLength) private pure returns (uint256) {
        unchecked {
            return (1 << bitLength) - 1;
        }
    }

    // Read an MSB-first field from two consecutive 256-bit message digest blocks.
    function _bits(uint256 first, uint256 second, uint256 offset, uint256 length) private pure returns (uint256) {
        unchecked {
            uint256 end = offset + length;
            uint256 value;
            if (end <= 256) value = first >> (256 - end);
            else if (offset >= 256) value = second >> (512 - end);
            else value = (first << (end - 256)) | (second >> (512 - end));
            return value & _mask(length);
        }
    }
}

/// @title LeanSphincsV1
/// @notice Pre-2026-12-11 EIP-8141 leanSPHINCS verifier (n=16, 32-byte ADRS, layers [8,8,10], FORS 24x10, WOTS+C w=2 v=64 T=128).
contract LeanSphincsV1 is LeanSphincs {
    function verify(bytes calldata key, bytes calldata message, bytes calldata signature) external pure returns (bool) {
        return _verify(key, message, signature);
    }

    function _width() internal pure override returns (uint256) {
        return 16;
    }

    function _messageLength() internal pure override returns (uint256) {
        return 32;
    }

    function _addressLength() internal pure override returns (uint256) {
        return 32;
    }

    function _forsTrees() internal pure override returns (uint256) {
        return 24;
    }

    function _digitBits() internal pure override returns (uint256) {
        return 2;
    }

    function _targetSum() internal pure override returns (uint256) {
        return 128;
    }

    function _layerHeight(uint256 layer) internal pure override returns (uint256) {
        return layer == 2 ? 10 : 8;
    }

    function _addressBase(uint256 layer, uint256 tree, uint256 keypair) internal pure override returns (uint256) {
        unchecked {
            return (layer << 224) | (tree << 128) | (keypair << 64);
        }
    }

    // Unframed 2-call MGF1 message digest: Keccak256(R(16) || seed(16) || root(16) || message(32) || BE32(i)).
    function _messageDigest(bytes memory scratch, Digest randomizer, Digest seed, Digest root, bytes calldata message)
        internal
        pure
        override
        returns (uint256 first, uint256 second)
    {
        HashScratch.write(scratch, 0, Digest.unwrap(randomizer));
        HashScratch.write(scratch, 16, Digest.unwrap(seed));
        HashScratch.write(scratch, 32, Digest.unwrap(root));
        HashScratch.write(scratch, 48, bytes32(message[0:32]));
        HashScratch.write(scratch, 80, bytes32(0));
        first = uint256(HashScratch.keccak(scratch, 0, 84));
        HashScratch.write(scratch, 80, bytes32(uint256(1) << 224));
        second = uint256(HashScratch.keccak(scratch, 0, 84));
    }
}

/// @title LeanSphincsV2Base
/// @notice EIP-8141 143-bit leanSPHINCS core (n=18, 22-byte ADRSc, layers [5,5,18], FORS 16x10, WOTS+C w=4 v=36 T=340).
abstract contract LeanSphincsV2Base is LeanSphincs {
    function _width() internal pure override returns (uint256) {
        return 18;
    }

    function _messageLength() internal pure virtual override returns (uint256) {
        return 36;
    }

    function _addressLength() internal pure override returns (uint256) {
        return 22;
    }

    function _forsTrees() internal pure override returns (uint256) {
        return 16;
    }

    function _digitBits() internal pure override returns (uint256) {
        return 4;
    }

    function _targetSum() internal pure override returns (uint256) {
        return 340;
    }

    function _layerHeight(uint256 layer) internal pure override returns (uint256) {
        return layer == 2 ? 18 : 5;
    }

    function _addressBase(uint256 layer, uint256 tree, uint256 keypair) internal pure override returns (uint256) {
        unchecked {
            return (layer << 248) | (tree << 184) | (keypair << 144);
        }
    }

    // Framed 1-call message digest: Keccak256(R(18) || P(18) || root(18) || FRAME(42) || message(36)).
    function _messageDigest(bytes memory scratch, Digest randomizer, Digest seed, Digest root, bytes calldata message)
        internal
        pure
        virtual
        override
        returns (uint256 first, uint256 second)
    {
        HashScratch.write(scratch, 0, Digest.unwrap(randomizer));
        HashScratch.write(scratch, 18, Digest.unwrap(seed));
        HashScratch.write(scratch, 36, Digest.unwrap(root));
        // 0x00 || 0x28 || "leanSPHINCS:n18:h5.5.18:k16a10w16v36T340" (42 bytes).
        HashScratch.write(
            scratch, 54, bytes32(uint256(0x00286c65616e535048494e43533a6e31383a68352e352e31383a6b3136613130))
        );
        HashScratch.write(scratch, 86, bytes32(uint256(0x77313676333654333430) << 176));
        HashScratch.write(scratch, 96, bytes32(message[0:32]));
        HashScratch.write(scratch, 128, bytes32(bytes4(message[32:36])));
        first = uint256(HashScratch.keccak(scratch, 0, 132));
        second = 0;
    }
}

/// @title LeanSphincsV2
/// @notice EIP-8141 143-bit leanSPHINCS verifier with variable-length ABI (36-byte key and message).
contract LeanSphincsV2 is LeanSphincsV2Base {
    function verify(bytes calldata key, bytes calldata message, bytes calldata signature) external pure returns (bool) {
        return _verify(key, message, signature);
    }
}

/// @title LeanSphincsEip8141
/// @notice EIP-8141 leanSPHINCS protocol verifier contract interface:
///         raw calldata = key (32 B) || msg (32 B) || pk (36 B) || signature (5,646 B).
///         Succeeds with empty return data when key == keccak256(pk) and signature verifies
///         msg || 0x00000000 under pk; reverts on every invalid input or other length.
contract LeanSphincsEip8141 is LeanSphincsV2Base {
    uint256 private constant PROTOCOL_INPUT_LENGTH = 5746;

    function _messageLength() internal pure override returns (uint256) {
        return 32;
    }

    // Framed 1-call message digest for 32-byte msg padded with four trailing zero bytes.
    function _messageDigest(bytes memory scratch, Digest randomizer, Digest seed, Digest root, bytes calldata message)
        internal
        pure
        override
        returns (uint256 first, uint256 second)
    {
        HashScratch.write(scratch, 0, Digest.unwrap(randomizer));
        HashScratch.write(scratch, 18, Digest.unwrap(seed));
        HashScratch.write(scratch, 36, Digest.unwrap(root));
        // 0x00 || 0x28 || "leanSPHINCS:n18:h5.5.18:k16a10w16v36T340" (42 bytes).
        HashScratch.write(
            scratch, 54, bytes32(uint256(0x00286c65616e535048494e43533a6e31383a68352e352e31383a6b3136613130))
        );
        HashScratch.write(scratch, 86, bytes32(uint256(0x77313676333654333430) << 176));
        HashScratch.write(scratch, 96, bytes32(message[0:32]));
        HashScratch.write(scratch, 128, bytes32(0));
        first = uint256(HashScratch.keccak(scratch, 0, 132));
        second = 0;
    }

    fallback() external {
        bytes calldata input = msg.data;
        if (input.length != PROTOCOL_INPUT_LENGTH) revert();
        bytes calldata pk = input[64:100];
        if (bytes32(input[0:32]) != keccak256(pk)) revert();
        if (!_verify(pk, input[32:64], input[100:5746])) revert();
    }
}

/// @title LeanSphincs160Base
/// @notice Upstream sphincs-160 leanSPHINCS core (ethereum/lean-sphincs@b8baf1b, PR #90:
///         n=20, 22-byte ADRSc, layers [5,5,20], FORS 17x10, WOTS+C w=4 v=40 T=375).
abstract contract LeanSphincs160Base is LeanSphincs {
    function _width() internal pure override returns (uint256) {
        return 20;
    }

    function _messageLength() internal pure virtual override returns (uint256) {
        return 40;
    }

    function _addressLength() internal pure override returns (uint256) {
        return 22;
    }

    function _forsTrees() internal pure override returns (uint256) {
        return 17;
    }

    function _digitBits() internal pure override returns (uint256) {
        return 4;
    }

    function _targetSum() internal pure override returns (uint256) {
        return 375;
    }

    function _layerHeight(uint256 layer) internal pure override returns (uint256) {
        return layer == 2 ? 20 : 5;
    }

    function _addressBase(uint256 layer, uint256 tree, uint256 keypair) internal pure override returns (uint256) {
        unchecked {
            return (layer << 248) | (tree << 184) | (keypair << 144);
        }
    }

    // Framed 1-call message digest: Keccak256(R(20) || P(20) || root(20) || FRAME(20) || message(40)).
    function _messageDigest(bytes memory scratch, Digest randomizer, Digest seed, Digest root, bytes calldata message)
        internal
        pure
        virtual
        override
        returns (uint256 first, uint256 second)
    {
        HashScratch.write(scratch, 0, Digest.unwrap(randomizer));
        HashScratch.write(scratch, 20, Digest.unwrap(seed));
        HashScratch.write(scratch, 40, Digest.unwrap(root));
        // 0x00 || 0x12 || "leanSPHINCS:160-v1" (20 bytes).
        HashScratch.write(scratch, 60, bytes32(uint256(0x0000126c65616e535048494e43533a3136302d7631) << 96));
        HashScratch.write(scratch, 80, bytes32(message[0:32]));
        HashScratch.write(scratch, 112, bytes32(bytes8(message[32:40])));
        first = uint256(HashScratch.keccak(scratch, 0, 120));
        second = 0;
    }
}

/// @title LeanSphincs160
/// @notice sphincs-160 leanSPHINCS verifier with variable-length ABI (40-byte key and message).
contract LeanSphincs160 is LeanSphincs160Base {
    function verify(bytes calldata key, bytes calldata message, bytes calldata signature) external pure returns (bool) {
        return _verify(key, message, signature);
    }
}

/// @title LeanSphincs160Eip8141
/// @notice Proposed sphincs-160 adaptation of the EIP-8141 protocol verifier interface:
///         raw calldata = key (32 B) || msg (32 B) || pk (40 B) || signature (6,772 B).
///         Succeeds with empty return data when key == keccak256(pk) and signature verifies
///         msg || 0x0000000000000000 under pk; reverts on every invalid input or other length.
contract LeanSphincs160Eip8141 is LeanSphincs160Base {
    uint256 private constant PROTOCOL_INPUT_LENGTH = 6876;

    function _messageLength() internal pure override returns (uint256) {
        return 32;
    }

    // Framed 1-call message digest for 32-byte msg padded with eight trailing zero bytes.
    function _messageDigest(bytes memory scratch, Digest randomizer, Digest seed, Digest root, bytes calldata message)
        internal
        pure
        override
        returns (uint256 first, uint256 second)
    {
        HashScratch.write(scratch, 0, Digest.unwrap(randomizer));
        HashScratch.write(scratch, 20, Digest.unwrap(seed));
        HashScratch.write(scratch, 40, Digest.unwrap(root));
        // 0x00 || 0x12 || "leanSPHINCS:160-v1" (20 bytes).
        HashScratch.write(scratch, 60, bytes32(uint256(0x0000126c65616e535048494e43533a3136302d7631) << 96));
        HashScratch.write(scratch, 80, bytes32(message[0:32]));
        HashScratch.write(scratch, 112, bytes32(0));
        first = uint256(HashScratch.keccak(scratch, 0, 120));
        second = 0;
    }

    fallback() external {
        bytes calldata input = msg.data;
        if (input.length != PROTOCOL_INPUT_LENGTH) revert();
        bytes calldata pk = input[64:104];
        if (bytes32(input[0:32]) != keccak256(pk)) revert();
        if (!_verify(pk, input[32:64], input[104:6876])) revert();
    }
}
