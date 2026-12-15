// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solcore;

import * from std;
import { keccak256, mload, mstore, mstore8, shl } from std.opcodes;
import * from HashSig;

export { Eip8141, NewDesign, Sphincs160, sphincsV1Address, sphincsV2Address };

// Pre-2026-12-11 leanSPHINCS (n=16, 32-byte ADRS, k=24, a=10, w=2, T=128, heights=[8,8,10]).
enum Eip8141 {}

// EIP-8141 leanSPHINCS at e03316d (n=18, 22-byte ADRSc, k=16, a=10, w=4, T=340, heights=[5,5,18]).
enum NewDesign {}

// Upstream sphincs-160 leanSPHINCS at b8baf1b (n=20, 22-byte ADRSc, k=17, a=10, w=4, T=375, heights=[5,5,20]).
enum Sphincs160 {}

function sphincsV1Address(layer: word, tree: word, keypair: word, tag: word) returns (word) {
    return shl(224, layer) | shl(128, tree) | shl(96, tag) | shl(64, keypair);
}

function sphincsV2Address(layer: word, tree: word, keypair: word, tag: word) returns (word) {
    return shl(248, layer) | shl(184, tree) | shl(176, tag) | shl(144, keypair);
}

impl SchemeParams<Eip8141> {
    function authKind(p: Proxy<Eip8141>) returns (AuthKind) {
        return .Hypertree;
    }
    function digestWidth(p: Proxy<Eip8141>) returns (word) {
        return 16;
    }
    function addressLength(p: Proxy<Eip8141>) returns (word) {
        return 32;
    }
    function messageLength(p: Proxy<Eip8141>) returns (word) {
        return 32;
    }
    function digitBits(p: Proxy<Eip8141>) returns (word) {
        return 2;
    }
    function digitOrder(p: Proxy<Eip8141>) returns (DigitOrder) {
        return .BigEndian;
    }
    function chainCount(p: Proxy<Eip8141>) returns (word) {
        return 64;
    }
    function targetSum(p: Proxy<Eip8141>) returns (word) {
        return 128;
    }
    function forsTrees(p: Proxy<Eip8141>) returns (word) {
        return 24;
    }
    function forsHeight(p: Proxy<Eip8141>) returns (word) {
        return 10;
    }
    function bottomHeight(p: Proxy<Eip8141>) returns (word) {
        return 8;
    }
    function middleHeight(p: Proxy<Eip8141>) returns (word) {
        return 8;
    }
    function topHeight(p: Proxy<Eip8141>) returns (word) {
        return 10;
    }
}

impl TweakHash<Eip8141> {
    function parsePublicKey(p: Proxy<Eip8141>, keyPtr: word) returns (PublicKey) {
        return PublicKey(mload(keyPtr), mload(keyPtr + 16));
    }

    function hashDirectMessage(
        p: Proxy<Eip8141>,
        shortBuf: word,
        leafLeTop: word,
        key: PublicKey,
        message: word,
        randomizer: word
    ) returns (word) {
        return 0;
    }

    function hashHypertreeMessage(
        p: Proxy<Eip8141>,
        shortBuf: word,
        randomizer: word,
        key: PublicKey,
        message: word
    ) returns (MessageDigest) {
        mstore(shortBuf, randomizer);
        mstore(shortBuf + 16, key.seed);
        mstore(shortBuf + 32, key.root);
        mstore(shortBuf + 48, mload(message));
        mstore(shortBuf + 80, 0);
        let first: word = keccak256(shortBuf, 84);
        mstore(shortBuf + 80, shl(224, 1));
        let second: word = keccak256(shortBuf, 84);
        // Restore seed at shortBuf[0..16] for all subsequent tweakable hashes.
        mstore(shortBuf, key.seed);
        return MessageDigest(first, second);
    }

    function hashWotsEncoding(p: Proxy<Eip8141>, shortBuf: word, otsBase: word, current: word, counterWord: word)
    returns (word)
    {
        mstore(shortBuf + 16, otsBase | shl(96, 7));
        mstore(shortBuf + 48, current);
        mstore(shortBuf + 64, counterWord);
        return keccak256(shortBuf, 68);
    }

    function hashForsLeaf(p: Proxy<Eip8141>, shortBuf: word, treeState: word, index: word, secret: word)
    returns (word)
    {
        // treeState points to shortBuf + 40 (word2 || word3); write height = 0 and BE32(index).
        mstore(treeState, shl(192, index));
        mstore(shortBuf + 48, secret);
        return keccak256(shortBuf, 64);
    }

    function prepareForsRoots(p: Proxy<Eip8141>, scratch: Scratch, layer: word, tree: word, leaf: word)
    returns (word)
    {
        mstore(scratch.leafBuf + 16, sphincsV1Address(layer, tree, leaf, 4));
        return scratch.leafBuf + 48;
    }

    function prepareWots(p: Proxy<Eip8141>, scratch: Scratch, otsBase: word) returns (word) {
        // Seed WOTS_PK in leafBuf and invariant WOTS_HASH prefix in shortBuf once.
        mstore(scratch.leafBuf + 16, otsBase | shl(96, 1));
        mstore(scratch.shortBuf + 16, otsBase);
        return scratch.leafBuf + 48;
    }

    function prepareChain(p: Proxy<Eip8141>, shortBuf: word, chain: word) returns (word) {
        // Byte 43 is the low byte of word2 (chain < 64); bytes 16..42 and 44..46 stay intact.
        mstore8(shortBuf + 43, chain);
        return shortBuf + 47;
    }

    function stepChain(p: Proxy<Eip8141>, shortBuf: word, chainState: word, step: word, value: word) returns (word) {
        // chainState points to byte 47 (low byte of word3, step < 4); bytes 44..46 remain zero.
        mstore8(chainState, step);
        mstore(shortBuf + 48, value);
        return keccak256(shortBuf, 64);
    }

    function prepareTree(p: Proxy<Eip8141>, shortBuf: word, treeBase: word) returns (word) {
        // Seed ADRS[0..24] once at shortBuf[16..40]; return pointer to height || index at +40.
        mstore(shortBuf + 16, treeBase);
        return shortBuf + 40;
    }

    function parentHash(
        p: Proxy<Eip8141>,
        shortBuf: word,
        treeState: word,
        height: word,
        index: word,
        left: word,
        right: word
    ) returns (word) {
        // treeState points to shortBuf + 40 (word2 || word3); bytes 16..39 stay intact.
        mstore(treeState, shl(224, height) | shl(192, index));
        mstore(shortBuf + 48, left);
        mstore(shortBuf + 64, right);
        return keccak256(shortBuf, 80);
    }

    function addressBase(p: Proxy<Eip8141>, layer: word, tree: word, keypair: word, tag: word) returns (word) {
        return sphincsV1Address(layer, tree, keypair, tag);
    }
}

impl SchemeParams<NewDesign> {
    function authKind(p: Proxy<NewDesign>) returns (AuthKind) {
        return .Hypertree;
    }
    function digestWidth(p: Proxy<NewDesign>) returns (word) {
        return 18;
    }
    function addressLength(p: Proxy<NewDesign>) returns (word) {
        return 22;
    }
    function messageLength(p: Proxy<NewDesign>) returns (word) {
        return 36;
    }
    function digitBits(p: Proxy<NewDesign>) returns (word) {
        return 4;
    }
    function digitOrder(p: Proxy<NewDesign>) returns (DigitOrder) {
        return .BigEndian;
    }
    function chainCount(p: Proxy<NewDesign>) returns (word) {
        return 36;
    }
    function targetSum(p: Proxy<NewDesign>) returns (word) {
        return 340;
    }
    function forsTrees(p: Proxy<NewDesign>) returns (word) {
        return 16;
    }
    function forsHeight(p: Proxy<NewDesign>) returns (word) {
        return 10;
    }
    function bottomHeight(p: Proxy<NewDesign>) returns (word) {
        return 5;
    }
    function middleHeight(p: Proxy<NewDesign>) returns (word) {
        return 5;
    }
    function topHeight(p: Proxy<NewDesign>) returns (word) {
        return 18;
    }
}

impl TweakHash<NewDesign> {
    function parsePublicKey(p: Proxy<NewDesign>, keyPtr: word) returns (PublicKey) {
        return PublicKey(mload(keyPtr), mload(keyPtr + 18));
    }

    function hashDirectMessage(
        p: Proxy<NewDesign>,
        shortBuf: word,
        leafLeTop: word,
        key: PublicKey,
        message: word,
        randomizer: word
    ) returns (word) {
        return 0;
    }

    function hashHypertreeMessage(
        p: Proxy<NewDesign>,
        shortBuf: word,
        randomizer: word,
        key: PublicKey,
        message: word
    ) returns (MessageDigest) {
        mstore(shortBuf, randomizer);
        mstore(shortBuf + 18, key.seed);
        mstore(shortBuf + 36, key.root);
        // 0x00 || 40 || "leanSPHINCS:n18:h5.5.18:k16a10w16v36T340" (two overlapping 32-byte words).
        mstore(shortBuf + 54, 0x00286c65616e535048494e43533a6e31383a68352e352e31383a6b3136613130);
        mstore(shortBuf + 64, 0x4e43533a6e31383a68352e352e31383a6b313661313077313676333654333430);
        mstore(shortBuf + 96, mload(message));
        mstore(shortBuf + 128, mload(message + 32));
        let first: word = keccak256(shortBuf, 132);
        // Restore seed at shortBuf[0..18] for all subsequent tweakable hashes.
        mstore(shortBuf, key.seed);
        return MessageDigest(first, 0);
    }

    function hashWotsEncoding(p: Proxy<NewDesign>, shortBuf: word, otsBase: word, current: word, counterWord: word)
    returns (word)
    {
        mstore(shortBuf + 18, otsBase | shl(176, 7));
        mstore(shortBuf + 40, current);
        mstore(shortBuf + 58, counterWord);
        return keccak256(shortBuf, 62);
    }

    function hashForsLeaf(p: Proxy<NewDesign>, shortBuf: word, treeState: word, index: word, secret: word)
    returns (word)
    {
        // treeState points to shortBuf + 32 (word2 || word3); write height = 0 and BE32(index).
        mstore(treeState, shl(192, index));
        mstore(shortBuf + 40, secret);
        return keccak256(shortBuf, 58);
    }

    function prepareForsRoots(p: Proxy<NewDesign>, scratch: Scratch, layer: word, tree: word, leaf: word)
    returns (word)
    {
        mstore(scratch.leafBuf + 18, sphincsV2Address(layer, tree, leaf, 4));
        return scratch.leafBuf + 40;
    }

    function prepareWots(p: Proxy<NewDesign>, scratch: Scratch, otsBase: word) returns (word) {
        // Seed WOTS_PK in leafBuf and invariant WOTS_HASH prefix in shortBuf once.
        mstore(scratch.leafBuf + 18, otsBase | shl(176, 1));
        mstore(scratch.shortBuf + 18, otsBase);
        return scratch.leafBuf + 40;
    }

    function prepareChain(p: Proxy<NewDesign>, shortBuf: word, chain: word) returns (word) {
        // Byte 35 is the low byte of word2 (chain < 36); bytes 18..34 and 36..38 stay intact.
        mstore8(shortBuf + 35, chain);
        return shortBuf + 39;
    }

    function stepChain(p: Proxy<NewDesign>, shortBuf: word, chainState: word, step: word, value: word) returns (word) {
        // chainState points to byte 39 (low byte of word3, step < 15); bytes 36..38 remain zero.
        mstore8(chainState, step);
        mstore(shortBuf + 40, value);
        return keccak256(shortBuf, 58);
    }

    function prepareTree(p: Proxy<NewDesign>, shortBuf: word, treeBase: word) returns (word) {
        // Seed ADRSc[0..14] once at shortBuf[18..32]; return pointer to height || index at +32.
        mstore(shortBuf + 18, treeBase);
        return shortBuf + 32;
    }

    function parentHash(
        p: Proxy<NewDesign>,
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

    function addressBase(p: Proxy<NewDesign>, layer: word, tree: word, keypair: word, tag: word) returns (word) {
        return sphincsV2Address(layer, tree, keypair, tag);
    }
}

impl SchemeParams<Sphincs160> {
    function authKind(p: Proxy<Sphincs160>) returns (AuthKind) {
        return .Hypertree;
    }
    function digestWidth(p: Proxy<Sphincs160>) returns (word) {
        return 20;
    }
    function addressLength(p: Proxy<Sphincs160>) returns (word) {
        return 22;
    }
    function messageLength(p: Proxy<Sphincs160>) returns (word) {
        return 40;
    }
    function digitBits(p: Proxy<Sphincs160>) returns (word) {
        return 4;
    }
    function digitOrder(p: Proxy<Sphincs160>) returns (DigitOrder) {
        return .BigEndian;
    }
    function chainCount(p: Proxy<Sphincs160>) returns (word) {
        return 40;
    }
    function targetSum(p: Proxy<Sphincs160>) returns (word) {
        return 375;
    }
    function forsTrees(p: Proxy<Sphincs160>) returns (word) {
        return 17;
    }
    function forsHeight(p: Proxy<Sphincs160>) returns (word) {
        return 10;
    }
    function bottomHeight(p: Proxy<Sphincs160>) returns (word) {
        return 5;
    }
    function middleHeight(p: Proxy<Sphincs160>) returns (word) {
        return 5;
    }
    function topHeight(p: Proxy<Sphincs160>) returns (word) {
        return 20;
    }
}

impl TweakHash<Sphincs160> {
    function parsePublicKey(p: Proxy<Sphincs160>, keyPtr: word) returns (PublicKey) {
        return PublicKey(mload(keyPtr), mload(keyPtr + 20));
    }

    function hashDirectMessage(
        p: Proxy<Sphincs160>,
        shortBuf: word,
        leafLeTop: word,
        key: PublicKey,
        message: word,
        randomizer: word
    ) returns (word) {
        return 0;
    }

    function hashHypertreeMessage(
        p: Proxy<Sphincs160>,
        shortBuf: word,
        randomizer: word,
        key: PublicKey,
        message: word
    ) returns (MessageDigest) {
        mstore(shortBuf, randomizer);
        mstore(shortBuf + 20, key.seed);
        mstore(shortBuf + 40, key.root);
        // 0x00 || 0x12 || "leanSPHINCS:160-v1" (20 bytes).
        mstore(shortBuf + 60, shl(96, 0x00126c65616e535048494e43533a3136302d7631));
        mstore(shortBuf + 80, mload(message));
        mstore(shortBuf + 112, mload(message + 32));
        let first: word = keccak256(shortBuf, 120);
        // Restore seed at shortBuf[0..20] for all subsequent tweakable hashes.
        mstore(shortBuf, key.seed);
        return MessageDigest(first, 0);
    }

    function hashWotsEncoding(p: Proxy<Sphincs160>, shortBuf: word, otsBase: word, current: word, counterWord: word)
    returns (word)
    {
        mstore(shortBuf + 20, otsBase | shl(176, 7));
        mstore(shortBuf + 42, current);
        mstore(shortBuf + 62, counterWord);
        return keccak256(shortBuf, 66);
    }

    function hashForsLeaf(p: Proxy<Sphincs160>, shortBuf: word, treeState: word, index: word, secret: word)
    returns (word)
    {
        // treeState points to shortBuf + 34 (word2 || word3); write height = 0 and BE32(index).
        mstore(treeState, shl(192, index));
        mstore(shortBuf + 42, secret);
        return keccak256(shortBuf, 62);
    }

    function prepareForsRoots(p: Proxy<Sphincs160>, scratch: Scratch, layer: word, tree: word, leaf: word)
    returns (word)
    {
        mstore(scratch.leafBuf + 20, sphincsV2Address(layer, tree, leaf, 4));
        return scratch.leafBuf + 42;
    }

    function prepareWots(p: Proxy<Sphincs160>, scratch: Scratch, otsBase: word) returns (word) {
        // Seed WOTS_PK in leafBuf and invariant WOTS_HASH prefix in shortBuf once.
        mstore(scratch.leafBuf + 20, otsBase | shl(176, 1));
        mstore(scratch.shortBuf + 20, otsBase);
        return scratch.leafBuf + 42;
    }

    function prepareChain(p: Proxy<Sphincs160>, shortBuf: word, chain: word) returns (word) {
        // Byte 37 is the low byte of word2 (chain < 40); bytes 20..36 and 38..40 stay intact.
        mstore8(shortBuf + 37, chain);
        return shortBuf + 41;
    }

    function stepChain(p: Proxy<Sphincs160>, shortBuf: word, chainState: word, step: word, value: word) returns (word) {
        // chainState points to byte 41 (low byte of word3, step < 15); bytes 38..40 remain zero.
        mstore8(chainState, step);
        mstore(shortBuf + 42, value);
        return keccak256(shortBuf, 62);
    }

    function prepareTree(p: Proxy<Sphincs160>, shortBuf: word, treeBase: word) returns (word) {
        // Seed ADRSc[0..14] once at shortBuf[20..34]; return pointer to height || index at +34.
        mstore(shortBuf + 20, treeBase);
        return shortBuf + 34;
    }

    function parentHash(
        p: Proxy<Sphincs160>,
        shortBuf: word,
        treeState: word,
        height: word,
        index: word,
        left: word,
        right: word
    ) returns (word) {
        // treeState points to shortBuf + 34 (word2 || word3); bytes 20..33 stay intact.
        mstore(treeState, shl(224, height) | shl(192, index));
        mstore(shortBuf + 42, left);
        mstore(shortBuf + 62, right);
        return keccak256(shortBuf, 82);
    }

    function addressBase(p: Proxy<Sphincs160>, layer: word, tree: word, keypair: word, tag: word) returns (word) {
        return sphincsV2Address(layer, tree, keypair, tag);
    }
}
