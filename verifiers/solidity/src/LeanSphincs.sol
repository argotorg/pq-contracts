// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.24;

import {HashSig} from "./HashSig.sol";

library LeanSphincs {
    uint256 constant WOTS_HASH = 0;
    uint256 constant WOTS_PK = 1;
    uint256 constant TREE = 2;
    uint256 constant FORS_TREE = 3;
    uint256 constant FORS_ROOTS = 4;
    uint256 constant WOTS_ENC = 7;

    uint256 constant FORS_HEIGHT = 10;
    uint256 constant COUNTER_LENGTH = 4;

    struct Parameters {
        uint256 width;
        uint256 messageLength;
        uint256 addressLength;
        uint256 forsTrees;
        uint256 digitBits;
        uint256 targetSum;
        uint256[3] heights;
        bool framedMessage;
    }

    function verify(Parameters memory params, bytes calldata key, bytes calldata message, bytes calldata signature)
        internal
        pure
        returns (bool)
    {
        uint256 n = params.width;
        uint256 treeBits = params.heights[1] + params.heights[2];
        uint256 height = params.heights[0] + treeBits;
        uint256 chains = 8 * n / params.digitBits;
        uint256 wotsLength = COUNTER_LENGTH + chains * n;
        uint256 layersOffset = n + params.forsTrees * (1 + FORS_HEIGHT) * n;
        if (
            key.length != 2 * n || message.length != params.messageLength
                || signature.length != layersOffset + 3 * wotsLength + height * n
        ) return false;

        uint256 seed = HashSig.read(key, 0, n);
        uint256 root = HashSig.read(key, n, n);
        bytes memory work = new bytes(132 + 32);
        // WOTS endpoint compression is the larger of the two compression inputs.
        bytes memory compression = new bytes(n + params.addressLength + chains * n + 32);
        (uint256 first, uint256 second) =
            messageDigest(params, work, HashSig.read(signature, 0, n), seed, root, message);

        uint256 forsBits = wholeBytes(params.forsTrees * FORS_HEIGHT);
        uint256 tree = bits(first, second, forsBits, wholeBytes(treeBits)) & mask(treeBits);
        uint256 leaf = bits(first, second, forsBits + wholeBytes(treeBits), wholeBytes(params.heights[0]))
            & mask(params.heights[0]);
        uint256 index = (tree << params.heights[0]) | leaf;

        HashSig.Domain memory domain =
            HashSig.Domain(seed, addressBase(params.addressLength, 0, tree, leaf), n, params.addressLength);
        uint256 current = recoverFors(params, domain, work, compression, first, second, signature[n:layersOffset]);

        HashSig.WotsCode memory code = HashSig.WotsCode(n, params.digitBits, chains, params.targetSum, false);
        uint256 offset = layersOffset;
        for (uint256 layer; layer < params.heights.length; ++layer) {
            uint256 layerHeight = params.heights[layer];
            leaf = index & mask(layerHeight);
            index >>= layerHeight;
            domain.addressBase = addressBase(params.addressLength, layer, index, leaf);
            uint256 end = HashSig.begin(work, domain, encodeAddress(domain, WOTS_ENC, 0, 0));
            HashSig.put(work, end, current);
            HashSig.put(work, end + n, HashSig.read(signature, offset, COUNTER_LENGTH));
            uint256 digest = HashSig.hash(work, end + n + COUNTER_LENGTH);

            end = HashSig.begin(compression, domain, encodeAddress(domain, WOTS_PK, 0, 0));
            (bool valid, uint256 node) = HashSig.wotsLeaf(
                code,
                digest,
                signature[offset + COUNTER_LENGTH:offset + wotsLength],
                domain,
                work,
                compression,
                end,
                chainStep
            );
            if (!valid) return false;

            offset += wotsLength;
            domain.addressBase = addressBase(params.addressLength, layer, index, 0);
            domain.addressBase = encodeAddress(domain, TREE, 0, 0);
            current = HashSig.foldPath(signature[offset:], domain, work, node, leaf, layerHeight, parentHash);
            offset += layerHeight * n;
        }
        return current == root;
    }

    function recoverFors(
        Parameters memory params,
        HashSig.Domain memory domain,
        bytes memory work,
        bytes memory compression,
        uint256 first,
        uint256 second,
        bytes calldata signature
    ) private pure returns (uint256) {
        uint256 n = params.width;
        uint256 end = HashSig.begin(compression, domain, encodeAddress(domain, FORS_ROOTS, 0, 0));
        domain.addressBase = encodeAddress(domain, FORS_TREE, 0, 0);
        for (uint256 opening; opening < params.forsTrees; ++opening) {
            // The high bits select the tree, and remain part of each parent index.
            uint256 index = (opening << FORS_HEIGHT) | bits(first, second, opening * FORS_HEIGHT, FORS_HEIGHT);
            uint256 offset = opening * (1 + FORS_HEIGHT) * n;
            uint256 payload = HashSig.begin(work, domain, encodeAddress(domain, 0, 0, index));
            HashSig.put(work, payload, HashSig.read(signature, offset, n));
            uint256 node = HashSig.prefix(HashSig.hash(work, payload + n), n);
            uint256 root = HashSig.foldPath(signature[offset + n:], domain, work, node, index, FORS_HEIGHT, parentHash);
            HashSig.put(compression, end, root);
            end += n;
        }
        return HashSig.prefix(HashSig.hash(compression, end), n);
    }

    function messageDigest(
        Parameters memory params,
        bytes memory work,
        uint256 randomizer,
        uint256 seed,
        uint256 root,
        bytes calldata message
    ) private pure returns (uint256, uint256) {
        uint256 n = params.width;
        HashSig.put(work, 0, randomizer);
        HashSig.put(work, n, seed);
        HashSig.put(work, 2 * n, root);
        uint256 end = 3 * n;
        if (params.framedMessage) {
            // BE16(40) || "leanSPHINCS:n18:h5.5.18:k16a10w16v36T340".
            HashSig.put(work, end, 0x00286c65616e535048494e43533a6e31383a68352e352e31383a6b3136613130);
            HashSig.put(work, end + 32, uint256(0x77313676333654333430) << 176);
            HashSig.copy(work, end + 42, message);
            return (HashSig.hash(work, end + 42 + message.length), 0);
        }
        HashSig.copy(work, end, message);
        end += message.length;
        HashSig.put(work, end, 0);
        uint256 first = HashSig.hash(work, end + COUNTER_LENGTH);
        HashSig.put(work, end, uint256(1) << 224);
        return (first, HashSig.hash(work, end + COUNTER_LENGTH));
    }

    function addressBase(uint256 addressLength, uint256 layer, uint256 tree, uint256 keypair)
        internal
        pure
        returns (uint256)
    {
        if (addressLength == 22) return (layer << 248) | (tree << 184) | (keypair << 144);
        return (layer << 224) | (tree << 128) | (keypair << 64);
    }

    function encodeAddress(HashSig.Domain memory domain, uint256 tag, uint256 word2, uint256 word3)
        internal
        pure
        returns (uint256)
    {
        uint256 suffix = (tag << 96) | (word2 << 32) | word3;
        return domain.addressBase | (suffix << (8 * (32 - domain.addressLength)));
    }

    function chainStep(bytes memory work, HashSig.Domain memory domain, uint256 chain, uint256 step, uint256 value)
        private
        pure
        returns (uint256)
    {
        uint256 end = HashSig.begin(work, domain, encodeAddress(domain, WOTS_HASH, chain, step));
        HashSig.put(work, end, value);
        return HashSig.prefix(HashSig.hash(work, end + domain.width), domain.width);
    }

    function parentHash(
        bytes memory work,
        HashSig.Domain memory domain,
        uint256 height,
        uint256 index,
        uint256 left,
        uint256 right
    ) private pure returns (uint256) {
        // The tree tag is already in the address base.
        uint256 end = HashSig.begin(work, domain, encodeAddress(domain, 0, height, index));
        HashSig.put(work, end, left);
        HashSig.put(work, end + domain.width, right);
        return HashSig.prefix(HashSig.hash(work, end + 2 * domain.width), domain.width);
    }

    function wholeBytes(uint256 length) private pure returns (uint256) {
        return ((length + 7) / 8) * 8;
    }

    function mask(uint256 length) private pure returns (uint256) {
        return (1 << length) - 1;
    }

    // Read an MSB-first field from the consecutive message digest blocks.
    function bits(uint256 first, uint256 second, uint256 offset, uint256 length) private pure returns (uint256) {
        uint256 end = offset + length;
        uint256 value;
        if (end <= 256) value = first >> (256 - end);
        else if (offset >= 256) value = second >> (512 - end);
        else value = (first << (end - 256)) | (second >> (512 - end));
        return value & mask(length);
    }
}

contract LeanSphincsV1 {
    function verify(bytes calldata key, bytes calldata message, bytes calldata signature) external pure returns (bool) {
        LeanSphincs.Parameters memory params =
            LeanSphincs.Parameters(16, 32, 32, 24, 2, 128, [uint256(8), 8, 10], false);
        return LeanSphincs.verify(params, key, message, signature);
    }
}

contract LeanSphincsV2 {
    function verify(bytes calldata key, bytes calldata message, bytes calldata signature) external pure returns (bool) {
        LeanSphincs.Parameters memory params = LeanSphincs.Parameters(18, 36, 22, 16, 4, 340, [uint256(5), 5, 18], true);
        return LeanSphincs.verify(params, key, message, signature);
    }
}
