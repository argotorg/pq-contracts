// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.24;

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
