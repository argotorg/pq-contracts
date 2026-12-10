// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solcore;

import * from std;
import { keccak256, mload, mstore, mstore8, shl, shr } from std.opcodes;
import * from HashSig;

export { Xmss, xmssAddress, xmssNodeAddress };

enum Xmss {}

// LE32(lo) || LE24(hi) || (tag | step << 5) || zeroes.
function xmssAddress(tag: word, step: word, hi: word, lo: word) returns (word) {
    return reverse32Top(lo) | shl(200, shr(8, reverse32(hi))) | shl(192, tag | shl(5, step));
}

// Fast Merkle node address: height fits in byte 4 (1..32) and tag 3 in byte 7.
function xmssNodeAddress(height: word, index: word) returns (word) {
    return reverse32Top(index) | shl(216, height) | shl(192, 3);
}

impl SchemeParams<Xmss> {
    function authKind(p: Proxy<Xmss>) returns (AuthKind) {
        return .SingleTree;
    }
    function digestWidth(p: Proxy<Xmss>) returns (word) {
        return 16;
    }
    function addressLength(p: Proxy<Xmss>) returns (word) {
        return 16;
    }
    function messageLength(p: Proxy<Xmss>) returns (word) {
        return 32;
    }
    function digitBits(p: Proxy<Xmss>) returns (word) {
        return 2;
    }
    function digitOrder(p: Proxy<Xmss>) returns (DigitOrder) {
        return .LittleEndian;
    }
    function chainCount(p: Proxy<Xmss>) returns (word) {
        return 64;
    }
    function targetSum(p: Proxy<Xmss>) returns (word) {
        return 133;
    }
    function forsTrees(p: Proxy<Xmss>) returns (word) {
        return 0;
    }
    function forsHeight(p: Proxy<Xmss>) returns (word) {
        return 0;
    }
    function bottomHeight(p: Proxy<Xmss>) returns (word) {
        return 32;
    }
    function middleHeight(p: Proxy<Xmss>) returns (word) {
        return 0;
    }
    function topHeight(p: Proxy<Xmss>) returns (word) {
        return 0;
    }
}

impl TweakHash<Xmss> {
    function parsePublicKey(p: Proxy<Xmss>, keyPtr: word) returns (PublicKey) {
        // leanXMSS encodes root || seed (opposite of leanSPHINCS).
        return PublicKey(mload(keyPtr + 16), mload(keyPtr));
    }

    function hashDirectMessage(p: Proxy<Xmss>, shortBuf: word, leafLeTop: word, message: word, randomizer: word)
    returns (word)
    {
        mstore(shortBuf + 16, leafLeTop | shl(192, 12));
        mstore(shortBuf + 32, mload(message));
        mstore(shortBuf + 64, randomizer);
        return keccak256(shortBuf, 80);
    }

    function hashHypertreeMessage(
        p: Proxy<Xmss>,
        shortBuf: word,
        randomizer: word,
        key: PublicKey,
        message: word
    ) returns (MessageDigest) {
        return MessageDigest(0, 0);
    }

    function hashWotsEncoding(p: Proxy<Xmss>, shortBuf: word, otsBase: word, current: word, counterWord: word)
    returns (word)
    {
        return 0;
    }

    function hashForsLeaf(p: Proxy<Xmss>, shortBuf: word, treeState: word, index: word, secret: word) returns (word) {
        return 0;
    }

    function prepareForsRoots(p: Proxy<Xmss>, scratch: Scratch, layer: word, tree: word, leaf: word) returns (word) {
        return 0;
    }

    function prepareWots(p: Proxy<Xmss>, scratch: Scratch, otsBase: word) returns (word) {
        // Seed TWEAK_LEAF in leafBuf and invariant TWEAK_CHAIN prefix in shortBuf once.
        mstore(scratch.leafBuf + 16, otsBase | shl(192, 2));
        mstore(scratch.shortBuf + 16, otsBase | shl(192, 1));
        return scratch.leafBuf + 32;
    }

    function prepareChain(p: Proxy<Xmss>, shortBuf: word, chain: word) returns (word) {
        // LE128(chain), with the chain index below 64.
        return shl(248, chain);
    }

    function stepChain(p: Proxy<Xmss>, shortBuf: word, chainState: word, step: word, value: word) returns (word) {
        // Byte 23 is address byte 7: tag (1) | (step << 5). Bytes 16..22 and 24..31 stay intact.
        mstore8(shortBuf + 23, 1 | shl(5, step));
        mstore(shortBuf + 32, value);
        mstore(shortBuf + 48, chainState);
        return keccak256(shortBuf, 64);
    }

    function prepareTree(p: Proxy<Xmss>, shortBuf: word, treeBase: word) returns (word) {
        return 0;
    }

    function parentHash(
        p: Proxy<Xmss>,
        shortBuf: word,
        treeState: word,
        height: word,
        index: word,
        left: word,
        right: word
    ) returns (word) {
        mstore(shortBuf + 16, xmssNodeAddress(height, index));
        mstore(shortBuf + 32, left);
        mstore(shortBuf + 48, right);
        return keccak256(shortBuf, 64);
    }

    function addressBase(p: Proxy<Xmss>, layer: word, tree: word, keypair: word, tag: word) returns (word) {
        return 0;
    }
}
