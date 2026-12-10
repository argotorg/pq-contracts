// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.24;

import {HashSig} from "./HashSig.sol";

contract LeanXmss {
    uint256 constant WIDTH = 16;
    uint256 constant ADDRESS_LENGTH = 16;
    uint256 constant HEIGHT = 32;
    uint256 constant CHAINS = 64;
    uint256 constant CHAINS_OFFSET = 4 + WIDTH;
    uint256 constant PATH_OFFSET = CHAINS_OFFSET + CHAINS * WIDTH;

    uint256 constant CHAIN = 1;
    uint256 constant LEAF = 2;
    uint256 constant NODE = 3;
    uint256 constant MESSAGE = 12;

    function verify(bytes calldata key, bytes calldata message, bytes calldata signature) external pure returns (bool) {
        if (key.length != 2 * WIDTH || message.length != 32 || signature.length != PATH_OFFSET + HEIGHT * WIDTH) {
            return false;
        }
        uint256 root = HashSig.read(key, 0, WIDTH);
        uint256 leafIndex = reverse32(HashSig.read(signature, 0, 4) >> 224);
        HashSig.Domain memory domain = HashSig.Domain(HashSig.read(key, WIDTH, WIDTH), leafIndex, WIDTH, ADDRESS_LENGTH);

        bytes memory work = new bytes(WIDTH + ADDRESS_LENGTH + 32 + WIDTH + 32);
        uint256 end = HashSig.begin(work, domain, encodeAddress(MESSAGE, 0, 0, leafIndex));
        HashSig.copy(work, end, message);
        HashSig.put(work, end + 32, HashSig.read(signature, 4, WIDTH));
        uint256 digest = HashSig.hash(work, end + 32 + WIDTH);

        bytes memory compression = new bytes(WIDTH + ADDRESS_LENGTH + CHAINS * WIDTH + 32);
        end = HashSig.begin(compression, domain, encodeAddress(LEAF, 0, 0, leafIndex));
        HashSig.WotsCode memory code = HashSig.WotsCode(WIDTH, 2, CHAINS, 133, true);
        (bool valid, uint256 leaf) = HashSig.wotsLeaf(
            code, digest, signature[CHAINS_OFFSET:PATH_OFFSET], domain, work, compression, end, chainStep
        );
        if (!valid) return false;

        return HashSig.foldPath(signature[PATH_OFFSET:], domain, work, leaf, leafIndex, HEIGHT, parentHash) == root;
    }

    // LE32(lo) || LE24(hi) || (tag | step << 5) || zeroes.
    function encodeAddress(uint256 tag, uint256 step, uint256 hi, uint256 lo) internal pure returns (uint256) {
        return (reverse32(lo) << 224) | ((reverse32(hi) >> 8) << 200) | ((tag | (step << 5)) << 192);
    }

    function reverse32(uint256 value) private pure returns (uint256) {
        return (value >> 24) | ((value >> 8) & 0xff00) | ((value & 0xff00) << 8) | ((value & 0xff) << 24);
    }

    function chainStep(bytes memory work, HashSig.Domain memory domain, uint256 chain, uint256 step, uint256 value)
        internal
        pure
        returns (uint256)
    {
        uint256 end = HashSig.begin(work, domain, encodeAddress(CHAIN, step, 0, domain.addressBase));
        HashSig.put(work, end, value);
        // LE128(chain), with the chain index below 64.
        HashSig.put(work, end + WIDTH, chain << 248);
        return HashSig.prefix(HashSig.hash(work, end + 2 * WIDTH), WIDTH);
    }

    function parentHash(
        bytes memory work,
        HashSig.Domain memory domain,
        uint256 height,
        uint256 index,
        uint256 left,
        uint256 right
    ) internal pure returns (uint256) {
        uint256 end = HashSig.begin(work, domain, encodeAddress(NODE, 0, height, index));
        HashSig.put(work, end, left);
        HashSig.put(work, end + WIDTH, right);
        return HashSig.prefix(HashSig.hash(work, end + 2 * WIDTH), WIDTH);
    }
}
