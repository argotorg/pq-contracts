// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.24;

/// @notice Left-aligned hash digest word. The top `width` bytes hold the digest; trailing bytes
///         are overwritten by subsequent scratch writes and ignored before final equality checks.
type Digest is bytes32;

/// @notice Left-aligned tweak or address word. The top `addressLength` bytes hold the address.
type Address is bytes32;

/// @notice Single reused scratch buffer for hash preimages.
/// @dev Allocated once via `new bytes(capacity + 32)` so Solidity's free-memory pointer stays intact
///      and 32-byte word writes at the tail never overrun the allocation. Inline assembly is isolated
///      here because Solidity 0.8.33 cannot slice `bytes memory` or write multi-byte words into it.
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

/// @notice Pure digit extraction and SWAR target-sum helpers shared across all signature schemes.
library HashSig {
    /// @notice Read a left-aligned 32-byte window at `offset` using a pure calldata slice.
    function readWord(bytes calldata source, uint256 offset) internal pure returns (bytes32) {
        return bytes32(source[offset:]);
    }

    /// @notice Extract one Winternitz digit from a left-aligned digest word.
    function digit(bytes32 digestWord, uint256 digitBits, bool leastFirst, uint256 chain)
        internal
        pure
        returns (uint256)
    {
        // Bound: digitBits in {2, 4}, chain * digitBits < 256.
        unchecked {
            uint256 bit = chain * digitBits;
            uint256 shift = leastFirst ? 248 - ((bit >> 3) << 3) + (bit & 7) : 256 - bit - digitBits;
            return (uint256(digestWord) >> shift) & ((1 << digitBits) - 1);
        }
    }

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

    /// @notice Sum all 72 2-bit digits of the top 18 bytes of `digestWord` via SWAR.
    function digitSum2_18(bytes32 digestWord) internal pure returns (uint256) {
        // Bound: 4-bit sums <= 6, 8-bit byte sums <= 12, total <= 216 < 256.
        // Bits 136..143 of the modulo-2^256 product hold the exact carry-free sum of all 18 bytes.
        unchecked {
            uint256 d = uint256(digestWord) >> 112;
            uint256 s =
                (d & 0x333333333333333333333333333333333333) + ((d >> 2) & 0x333333333333333333333333333333333333);
            s = (s + (s >> 4)) & 0x0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f;
            return ((s * 0x010101010101010101010101010101010101) >> 136) & 0xff;
        }
    }

    /// @notice Sum all 40 4-bit digits of the top 20 bytes of `digestWord` via SWAR.
    function digitSum4_20(bytes32 digestWord) internal pure returns (uint256) {
        // Bound: 8-bit sums <= 30, 16-bit lane sums <= 60, total across 10 lanes <= 600 < 65536.
        // Product wraps modulo 2^256; bits 144..159 hold the exact carry-free sum of all 10 lanes.
        unchecked {
            uint256 d = uint256(digestWord) >> 96;
            uint256 s = (d & 0x000f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f)
                + ((d >> 4) & 0x000f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f);
            s = (s + (s >> 8)) & 0x0000ff00ff00ff00ff00ff00ff00ff00ff00ff00ff;
            return ((s * 0x000001000100010001000100010001000100010001) >> 144) & 0xffff;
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
}

/// @notice Shared WOTS+C and Merkle path verification base specialized statically via virtual hooks.
/// @dev Using `internal pure virtual` overrides instead of internal function pointers resolves every
///      hash callback statically at compile time and avoids a solc 0.8.33 Yul optimizer quirk where
///      CSE can freeze a single-target internal dispatch switch inside hot loops.
abstract contract HashSigVerifier {
    /// @notice Compute the per-chain invariant context (hoisted outside the inner step loop).
    function _chainContext(uint256 addrBase, uint256 chain) internal pure virtual returns (uint256);

    /// @notice Advance one WOTS+C chain by a single tweakable hash step.
    function _chainStep(bytes memory scratch, uint256 addrBase, uint256 chainCtx, uint256 step, Digest value)
        internal
        pure
        virtual
        returns (Digest);

    /// @notice Hash two child digests at `(height, index)` into their parent digest.
    function _parentHash(
        bytes memory scratch,
        uint256 addrBase,
        uint256 height,
        uint256 index,
        Digest left,
        Digest right
    ) internal pure virtual returns (Digest);

    /// @notice Check the WOTS+C target sum, complete every chain from `source[startOffset..]` into
    ///         `scratch[leafOffset + prefixLength..]`, and compress the endpoints into the one-time public key digest.
    /// @dev Caller must have written `seed || leafAddress` into `scratch[leafOffset .. leafOffset + prefixLength)`
    ///      and verified `startOffset + chains * width <= source.length`.
    function _wotsLeaf(
        bytes calldata source,
        uint256 startOffset,
        bytes32 digestWord,
        bytes memory scratch,
        uint256 leafOffset,
        uint256 prefixLength,
        uint256 addrBase,
        uint256 width,
        uint256 digitBits,
        uint256 chains,
        uint256 targetSum,
        bool leastFirst
    ) internal pure returns (bool, Digest) {
        uint256 sum;
        if (digitBits == 2 && chains == 64) {
            sum = HashSig.digitSum2(digestWord);
        } else if (digitBits == 2 && chains == 72) {
            sum = HashSig.digitSum2_18(digestWord);
        } else if (digitBits == 4 && chains == 40) {
            sum = HashSig.digitSum4_20(digestWord);
        } else if (digitBits == 4 && chains == 36) {
            sum = HashSig.digitSum4(digestWord);
        } else {
            // Bound: chains <= 72, digit < 16, so sum <= 1080.
            unchecked {
                for (uint256 i; i < chains; ++i) {
                    sum += HashSig.digit(digestWord, digitBits, leastFirst, i);
                }
            }
        }
        if (sum != targetSum) return (false, Digest.wrap(bytes32(0)));

        // Bound: width in {16, 18, 20}, digitBits in {2, 4}, chains <= 72, lastStep in {3, 15}.
        // Caller verified startOffset + chains * width <= source.length and scratch capacity >= leafOffset + prefixLength + chains * width.
        unchecked {
            uint256 leafCursor = leafOffset + prefixLength;
            uint256 lastStep = (1 << digitBits) - 1;
            uint256 off = startOffset;
            if (leastFirst) {
                // LSB-first 2-bit digits across `chains / 4` bytes (4 chains per byte; used by leanXMSS).
                uint256 digestShift = uint256(digestWord);
                uint256 chain;
                uint256 byteCount = chains >> 2;
                for (uint256 byteIdx; byteIdx < byteCount; ++byteIdx) {
                    uint256 b = digestShift >> 248;
                    digestShift <<= 8;
                    for (uint256 lane; lane < 4; ++lane) {
                        Digest value = Digest.wrap(HashSig.readWord(source, off));
                        uint256 d = b & 3;
                        b >>= 2;
                        uint256 chainCtx = _chainContext(addrBase, chain);
                        for (uint256 step = d; step < lastStep; ++step) {
                            value = _chainStep(scratch, addrBase, chainCtx, step, value);
                        }
                        HashScratch.write(scratch, leafCursor, Digest.unwrap(value));
                        leafCursor += width;
                        off += width;
                        ++chain;
                    }
                }
            } else {
                // MSB-first `digitBits`-bit digits from the top `chains * digitBits` bits of `digestWord`.
                uint256 topShift = 256 - digitBits;
                uint256 digestShift = uint256(digestWord);
                for (uint256 chain; chain < chains; ++chain) {
                    Digest value = Digest.wrap(HashSig.readWord(source, off));
                    uint256 d = digestShift >> topShift;
                    digestShift <<= digitBits;
                    uint256 chainCtx = _chainContext(addrBase, chain);
                    for (uint256 step = d; step < lastStep; ++step) {
                        value = _chainStep(scratch, addrBase, chainCtx, step, value);
                    }
                    HashScratch.write(scratch, leafCursor, Digest.unwrap(value));
                    leafCursor += width;
                    off += width;
                }
            }
            return (true, Digest.wrap(HashScratch.keccak(scratch, leafOffset, leafCursor - leafOffset)));
        }
    }

    /// @notice Fold a bottom-up Merkle authentication path of `height` siblings from `source[startOffset..]`.
    /// @dev Caller verified `startOffset + height * width <= source.length`.
    function _foldPath(
        bytes calldata source,
        uint256 startOffset,
        uint256 width,
        bytes memory scratch,
        uint256 addrBase,
        Digest node,
        uint256 index,
        uint256 height
    ) internal pure returns (Digest) {
        // Bound: level < height <= 32, off reaches startOffset + (height - 1) * width < source.length.
        unchecked {
            uint256 off = startOffset;
            for (uint256 level; level < height; ++level) {
                Digest sibling = Digest.wrap(HashSig.readWord(source, off));
                bool rightChild = (index & 1) != 0;
                index >>= 1;
                (Digest left, Digest right) = rightChild ? (sibling, node) : (node, sibling);
                node = _parentHash(scratch, addrBase, level + 1, index, left, right);
                off += width;
            }
            return node;
        }
    }
}
