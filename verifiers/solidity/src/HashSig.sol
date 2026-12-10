// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.24;

/// @notice Left-aligned hash digest word. The top `width` bytes hold the digest; trailing bytes
///         are overwritten by subsequent scratch writes and ignored before final equality checks.
type Digest is bytes32;

/// @notice Left-aligned tweak/address word. The top `addressLength` bytes hold the address.
type Address is bytes32;

/// @notice Single reused scratch buffer for hash preimages.
/// @dev Allocated once via `new bytes(capacity + 32)` so Solidity's free-memory pointer stays intact
///      and 32-byte word writes at the tail never overrun the allocation. Inline assembly is limited
///      to word writes and subrange hashing because Solidity 0.8.33 cannot slice `bytes memory` or
///      write multi-byte words into it.
library HashScratch {
    /// @dev Reserve 32 trailing slack bytes so a 32-byte MSTORE at the last field stays in bounds.
    function alloc(uint256 capacity) internal pure returns (bytes memory) {
        unchecked {
            return new bytes(capacity + 32);
        }
    }

    function write(bytes memory buf, uint256 offset, bytes32 word) internal pure {
        assembly ("memory-safe") {
            mstore(add(add(buf, 32), offset), word)
        }
    }

    function keccak(bytes memory buf, uint256 offset, uint256 length) internal pure returns (bytes32 digest) {
        assembly ("memory-safe") {
            digest := keccak256(add(add(buf, 32), offset), length)
        }
    }
}

library DigestLib {
    /// @notice Compare the top `width` bytes of two left-aligned digests (`1 <= width <= 32`).
    function eqPrefix(Digest a, Digest b, uint256 width) internal pure returns (bool) {
        // Bound: 1 <= width <= 32, so 8 * (32 - width) <= 248.
        unchecked {
            uint256 shift = (32 - width) << 3;
            return (uint256(Digest.unwrap(a)) >> shift) == (uint256(Digest.unwrap(b)) >> shift);
        }
    }

    /// @notice Clear all bytes after the top `width` bytes (`1 <= width <= 32`).
    function truncate(Digest a, uint256 width) internal pure returns (Digest) {
        // Bound: 1 <= width <= 32, so 8 * (32 - width) <= 248.
        unchecked {
            uint256 shift = (32 - width) << 3;
            return Digest.wrap(bytes32((uint256(Digest.unwrap(a)) >> shift) << shift));
        }
    }
}

using DigestLib for Digest global;

/// @notice Shared WOTS+C and Merkle path verification primitives over a reused scratch buffer.
library HashSigCore {
    /// @notice Sum all 64 2-bit digits of the top 16 bytes of `digestWord` via SWAR.
    /// @dev Order-independent across bytes and 2-bit lanes, so it serves both LSB-first (leanXMSS)
    ///      and MSB-first (EIP-8141 leanSPHINCS) codewords.
    function digitSum2(bytes32 digestWord) internal pure returns (uint256) {
        // Bound: 4-bit sums <= 6, 8-bit byte sums <= 12, total <= 192 < 256, product < 2^245.
        unchecked {
            uint256 d = uint256(digestWord) >> 128;
            uint256 s = (d & 0x33333333333333333333333333333333) + ((d >> 2) & 0x33333333333333333333333333333333);
            s = (s + (s >> 4)) & 0x0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f;
            return ((s * 0x01010101010101010101010101010101) >> 120) & 0xff;
        }
    }

    /// @notice Sum all 36 4-bit digits of the top 18 bytes of `digestWord` via SWAR.
    function digitSum4(bytes32 digestWord) internal pure returns (uint256) {
        // Bound: 8-bit sums <= 30, 16-bit lane sums <= 60, total across 9 lanes <= 540 < 65536.
        // Product wraps modulo 2^256; bits 128..143 hold the exact carry-free sum of all 9 lanes.
        unchecked {
            uint256 d = uint256(digestWord) >> 112;
            uint256 s =
                (d & 0x0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f) + ((d >> 4) & 0x0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f);
            s = (s + (s >> 8)) & 0x00ff00ff00ff00ff00ff00ff00ff00ff00ff;
            return ((s * 0x000100010001000100010001000100010001) >> 128) & 0xffff;
        }
    }

    /// @notice Check the WOTS+C target sum, complete every chain into `scratch` at `leafOffset + prefixLength`,
    ///         and compress the endpoints into the one-time public key digest.
    /// @dev Caller must have already written `seed || leafAddress` into `scratch[leafOffset .. leafOffset + prefixLength)`.
    function wotsLeaf(
        bytes calldata chainValues,
        bytes32 digestWord,
        bytes memory scratch,
        uint256 leafOffset,
        uint256 prefixLength,
        uint256 addrBase,
        uint256 width,
        uint256 digitBits,
        uint256 targetSum,
        bool leastFirst,
        function(bytes memory, uint256, uint256, uint256, Digest) internal pure returns (Digest) stepHash
    ) internal pure returns (bool, Digest) {
        uint256 sum = digitBits == 2 ? digitSum2(digestWord) : digitSum4(digestWord);
        if (sum != targetSum) return (false, Digest.wrap(bytes32(0)));

        // Bound: width in {16, 18}, digitBits in {2, 4}, chainCount in {36, 64}, lastStep in {3, 15}.
        // Caller verified chainValues.length == chainCount * width and scratch capacity >= leafOffset + prefixLength + chainCount * width.
        unchecked {
            uint256 leafCursor = leafOffset + prefixLength;
            uint256 lastStep = (1 << digitBits) - 1;
            uint256 off;
            if (leastFirst) {
                // LSB-first 2-bit digits across `width` bytes (4 chains per byte).
                uint256 digestShift = uint256(digestWord);
                uint256 chain;
                for (uint256 byteIdx; byteIdx < width; ++byteIdx) {
                    uint256 b = digestShift >> 248;
                    digestShift <<= 8;
                    for (uint256 lane; lane < 4; ++lane) {
                        Digest value = Digest.wrap(bytes32(chainValues[off:]));
                        uint256 d = b & 3;
                        b >>= 2;
                        for (uint256 step = d; step < lastStep; ++step) {
                            value = stepHash(scratch, addrBase, chain, step, value);
                        }
                        HashScratch.write(scratch, leafCursor, Digest.unwrap(value));
                        leafCursor += width;
                        off += width;
                        ++chain;
                    }
                }
            } else {
                // MSB-first `digitBits`-bit digits from top `8 * width` bits of `digestWord`.
                uint256 chainCount = (width << 3) / digitBits;
                uint256 topShift = 256 - digitBits;
                uint256 digestShift = uint256(digestWord);
                for (uint256 chain; chain < chainCount; ++chain) {
                    Digest value = Digest.wrap(bytes32(chainValues[off:]));
                    uint256 d = digestShift >> topShift;
                    digestShift <<= digitBits;
                    for (uint256 step = d; step < lastStep; ++step) {
                        value = stepHash(scratch, addrBase, chain, step, value);
                    }
                    HashScratch.write(scratch, leafCursor, Digest.unwrap(value));
                    leafCursor += width;
                    off += width;
                }
            }
            return (true, Digest.wrap(HashScratch.keccak(scratch, leafOffset, leafCursor - leafOffset)));
        }
    }

    /// @notice Fold a bottom-up Merkle authentication path of `height` siblings.
    /// @dev Caller verified `siblings.length >= height * width`.
    function foldPath(
        bytes calldata siblings,
        uint256 width,
        bytes memory scratch,
        uint256 addrBase,
        Digest node,
        uint256 index,
        uint256 height,
        function(bytes memory, uint256, uint256, uint256, Digest, Digest) internal pure returns (Digest) nodeHash
    ) internal pure returns (Digest) {
        // Bound: level < height <= 32, off reaches (height - 1) * width < siblings.length.
        unchecked {
            uint256 off;
            for (uint256 level; level < height; ++level) {
                Digest sibling = Digest.wrap(bytes32(siblings[off:]));
                bool rightChild = (index & 1) != 0;
                index >>= 1;
                (Digest left, Digest right) = rightChild ? (sibling, node) : (node, sibling);
                node = nodeHash(scratch, addrBase, level + 1, index, left, right);
                off += width;
            }
            return node;
        }
    }
}

library HashSig {
    struct WotsCode {
        uint256 width;
        uint256 bits;
        uint256 chains;
        uint256 targetSum;
        bool leastFirst;
    }

    struct Domain {
        uint256 seed;
        uint256 addressBase;
        uint256 width;
        uint256 addressLength;
    }

    // Wire values are left-aligned. Clear bytes beyond the selected prefix,
    // even if the underlying calldata load reached into the next field.
    function prefix(uint256 value, uint256 width) internal pure returns (uint256) {
        uint256 shift = 8 * (32 - width);
        return (value >> shift) << shift;
    }

    function read(bytes calldata input, uint256 offset, uint256 width) internal pure returns (uint256 word) {
        assembly ("memory-safe") {
            word := calldataload(add(input.offset, offset))
        }
        return prefix(word, width);
    }

    // Each caller reserves one extra word so short appends can use MSTORE.
    function put(bytes memory buffer, uint256 offset, uint256 value) internal pure {
        assembly ("memory-safe") {
            mstore(add(add(buffer, 32), offset), value)
        }
    }

    function copy(bytes memory buffer, uint256 offset, bytes calldata input) internal pure {
        assembly ("memory-safe") {
            calldatacopy(add(add(buffer, 32), offset), input.offset, input.length)
        }
    }

    function hash(bytes memory buffer, uint256 length) internal pure returns (uint256 result) {
        assembly ("memory-safe") {
            result := keccak256(add(buffer, 32), length)
        }
    }

    function begin(bytes memory buffer, Domain memory domain, uint256 addressWord) internal pure returns (uint256) {
        put(buffer, 0, domain.seed);
        put(buffer, domain.width, addressWord);
        return domain.width + domain.addressLength;
    }

    function digit(WotsCode memory code, uint256 digest, uint256 chain) internal pure returns (uint256) {
        uint256 bit = chain * code.bits;
        uint256 shift = code.leastFirst ? 248 - (bit / 8) * 8 + bit % 8 : 256 - bit - code.bits;
        return (digest >> shift) & ((1 << code.bits) - 1);
    }

    function wotsLeaf(
        WotsCode memory code,
        uint256 digest,
        bytes calldata chains,
        Domain memory domain,
        bytes memory work,
        bytes memory compression,
        uint256 end,
        function(bytes memory, Domain memory, uint256, uint256, uint256) internal pure returns (uint256) stepHash
    ) internal pure returns (bool, uint256) {
        uint256 sum;
        for (uint256 chain; chain < code.chains; ++chain) {
            sum += digit(code, digest, chain);
        }
        if (sum != code.targetSum) return (false, 0);

        uint256 last = (1 << code.bits) - 1;
        for (uint256 chain; chain < code.chains; ++chain) {
            uint256 value = read(chains, chain * code.width, code.width);
            for (uint256 step = digit(code, digest, chain); step < last; ++step) {
                value = stepHash(work, domain, chain, step, value);
            }
            put(compression, end, value);
            end += code.width;
        }
        return (true, prefix(hash(compression, end), code.width));
    }

    function foldPath(
        bytes calldata siblings,
        Domain memory domain,
        bytes memory work,
        uint256 node,
        uint256 index,
        uint256 height,
        function(bytes memory, Domain memory, uint256, uint256, uint256, uint256)
            internal
            pure returns (uint256) nodeHash
    ) internal pure returns (uint256) {
        for (uint256 level; level < height; ++level) {
            uint256 sibling = read(siblings, level * domain.width, domain.width);
            bool rightChild = (index & 1) != 0;
            index >>= 1;
            node = rightChild
                ? nodeHash(work, domain, level + 1, index, sibling, node)
                : nodeHash(work, domain, level + 1, index, node, sibling);
        }
        return node;
    }
}
