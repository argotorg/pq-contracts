// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solcore;

import * from std;
import { keccak256, mload, mstore, mstore8, shl, shr } from std.opcodes;
import * from HashSig;

export { Xmss, Xmss144, xmssAddress, xmssNodeAddress };

enum Xmss {}
enum Xmss144 {}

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

    function hashDirectMessage(
        p: Proxy<Xmss>,
        shortBuf: word,
        leafLeTop: word,
        key: PublicKey,
        message: word,
        randomizer: word
    ) returns (word) {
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

impl SchemeParams<Xmss144> {
    function authKind(p: Proxy<Xmss144>) returns (AuthKind) {
        return .SingleTree;
    }
    function digestWidth(p: Proxy<Xmss144>) returns (word) {
        return 18;
    }
    function addressLength(p: Proxy<Xmss144>) returns (word) {
        return 22;
    }
    function messageLength(p: Proxy<Xmss144>) returns (word) {
        return 36;
    }
    function digitBits(p: Proxy<Xmss144>) returns (word) {
        return 2;
    }
    function digitOrder(p: Proxy<Xmss144>) returns (DigitOrder) {
        return .BigEndian;
    }
    function chainCount(p: Proxy<Xmss144>) returns (word) {
        return 72;
    }
    function targetSum(p: Proxy<Xmss144>) returns (word) {
        return 147;
    }
    function forsTrees(p: Proxy<Xmss144>) returns (word) {
        return 0;
    }
    function forsHeight(p: Proxy<Xmss144>) returns (word) {
        return 0;
    }
    function bottomHeight(p: Proxy<Xmss144>) returns (word) {
        return 32;
    }
    function middleHeight(p: Proxy<Xmss144>) returns (word) {
        return 0;
    }
    function topHeight(p: Proxy<Xmss144>) returns (word) {
        return 0;
    }
}

impl TweakHash<Xmss144> {
    function parsePublicKey(p: Proxy<Xmss144>, keyPtr: word) returns (PublicKey) {
        // leanXMSS encodes root (18 B) || P (18 B).
        return PublicKey(mload(keyPtr + 18), mload(keyPtr));
    }

    function hashDirectMessage(
        p: Proxy<Xmss144>,
        shortBuf: word,
        leafLeTop: word,
        key: PublicKey,
        message: word,
        randomizer: word
    ) returns (word) {
        let leafIndex: word = reverse32(shr(224, leafLeTop));
        mstore(shortBuf, randomizer);
        mstore(shortBuf + 18, key.seed);
        mstore(shortBuf + 36, key.root);
        // 0x00 || 0x1a || "leanXMSS:n18:h32:w4v72T147" (28 bytes, left-aligned).
        mstore(shortBuf + 54, 0x001a6c65616e584d53533a6e31383a6833323a77347637325431343700000000);
        mstore(shortBuf + 82, mload(message));
        mstore(shortBuf + 114, mload(message + 32));
        mstore(shortBuf + 118, shl(224, leafIndex));
        let digest: word = keccak256(shortBuf, 122);
        // Restore P at shortBuf[0..18] for all subsequent tweakable hashes.
        mstore(shortBuf, key.seed);
        return digest;
    }

    function hashHypertreeMessage(
        p: Proxy<Xmss144>,
        shortBuf: word,
        randomizer: word,
        key: PublicKey,
        message: word
    ) returns (MessageDigest) {
        return MessageDigest(0, 0);
    }

    function hashWotsEncoding(p: Proxy<Xmss144>, shortBuf: word, otsBase: word, current: word, counterWord: word)
    returns (word)
    {
        return 0;
    }

    function hashForsLeaf(p: Proxy<Xmss144>, shortBuf: word, treeState: word, index: word, secret: word)
    returns (word)
    {
        return 0;
    }

    function prepareForsRoots(p: Proxy<Xmss144>, scratch: Scratch, layer: word, tree: word, leaf: word)
    returns (word)
    {
        return 0;
    }

    function prepareWots(p: Proxy<Xmss144>, scratch: Scratch, otsBase: word) returns (word) {
        let keypair: word = reverse32(shr(224, otsBase));
        let base: word = shl(144, keypair);
        // Seed WOTS_PK (typ = 1) in leafBuf and invariant WOTS_HASH (typ = 0) prefix in shortBuf once.
        mstore(scratch.leafBuf + 18, base | shl(176, 1));
        mstore(scratch.shortBuf + 18, base);
        return scratch.leafBuf + 40;
    }

    function prepareChain(p: Proxy<Xmss144>, shortBuf: word, chain: word) returns (word) {
        // Byte 35 is the low byte of word2 (chain < 72); bytes 18..34 and 36..38 stay intact.
        mstore8(shortBuf + 35, chain);
        return shortBuf + 39;
    }

    function stepChain(p: Proxy<Xmss144>, shortBuf: word, chainState: word, step: word, value: word) returns (word) {
        // chainState points to byte 39 (low byte of word3, step < 3); bytes 36..38 remain zero.
        mstore8(chainState, step);
        mstore(shortBuf + 40, value);
        return keccak256(shortBuf, 58);
    }

    function prepareTree(p: Proxy<Xmss144>, shortBuf: word, treeBase: word) returns (word) {
        // Seed ADRSc[0..14] once at shortBuf[18..32]; return pointer to height || index at +32.
        mstore(shortBuf + 18, treeBase);
        return shortBuf + 32;
    }

    function parentHash(
        p: Proxy<Xmss144>,
        shortBuf: word,
        treeState: word,
        height: word,
        index: word,
        left: word,
        right: word
    ) returns (word) {
        // treeState points to shortBuf + 32 (word2 || word3); bytes 18..31 stay intact.
        mstore(treeState, shl(224, height) | shl(192, index));
        mstore(shortBuf + 40, left);
        mstore(shortBuf + 58, right);
        return keccak256(shortBuf, 76);
    }

    function addressBase(p: Proxy<Xmss144>, layer: word, tree: word, keypair: word, tag: word) returns (word) {
        return shl(248, layer) | shl(184, tree) | shl(176, tag) | shl(144, keypair);
    }
}
