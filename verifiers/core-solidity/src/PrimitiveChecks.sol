// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solcore;
// Foundry deploys this contract to replay the Fe primitive checks.

import * from std;
import { keccak256, mload, mstore, mstore8, shl, shr } from std.opcodes;
import * from std.dispatch;
import * from HashSig;
import { Xmss, xmssAddress, xmssNodeAddress } from XmssDomain;
import { Eip8141, NewDesign } from LeanSphincs;

// Two-chain big-endian WOTS+C instance matching the small Fe primitive check.
enum ToyXmss {}

impl SchemeParams<ToyXmss> {
    function authKind(p: Proxy<ToyXmss>) returns (AuthKind) {
        return .SingleTree;
    }
    function digestWidth(p: Proxy<ToyXmss>) returns (word) {
        return 16;
    }
    function addressLength(p: Proxy<ToyXmss>) returns (word) {
        return 16;
    }
    function messageLength(p: Proxy<ToyXmss>) returns (word) {
        return 32;
    }
    function digitBits(p: Proxy<ToyXmss>) returns (word) {
        return 2;
    }
    function digitOrder(p: Proxy<ToyXmss>) returns (DigitOrder) {
        return .BigEndian;
    }
    function chainCount(p: Proxy<ToyXmss>) returns (word) {
        return 2;
    }
    function targetSum(p: Proxy<ToyXmss>) returns (word) {
        return 4;
    }
    function forsTrees(p: Proxy<ToyXmss>) returns (word) {
        return 0;
    }
    function forsHeight(p: Proxy<ToyXmss>) returns (word) {
        return 0;
    }
    function bottomHeight(p: Proxy<ToyXmss>) returns (word) {
        return 2;
    }
    function middleHeight(p: Proxy<ToyXmss>) returns (word) {
        return 0;
    }
    function topHeight(p: Proxy<ToyXmss>) returns (word) {
        return 0;
    }
}

impl TweakHash<ToyXmss> {
    function parsePublicKey(p: Proxy<ToyXmss>, keyPtr: word) returns (PublicKey) {
        return PublicKey(mload(keyPtr + 16), mload(keyPtr));
    }
    function hashDirectMessage(
        p: Proxy<ToyXmss>,
        shortBuf: word,
        leafLeTop: word,
        key: PublicKey,
        message: word,
        randomizer: word
    ) returns (word) {
        return 0;
    }
    function hashHypertreeMessage(
        p: Proxy<ToyXmss>,
        shortBuf: word,
        randomizer: word,
        key: PublicKey,
        message: word
    ) returns (MessageDigest) {
        return MessageDigest(0, 0);
    }
    function hashWotsEncoding(p: Proxy<ToyXmss>, shortBuf: word, otsBase: word, current: word, counterWord: word)
    returns (word)
    {
        return 0;
    }
    function hashForsLeaf(p: Proxy<ToyXmss>, shortBuf: word, treeState: word, index: word, secret: word) returns (word) {
        return 0;
    }
    function prepareForsRoots(p: Proxy<ToyXmss>, scratch: Scratch, layer: word, tree: word, leaf: word) returns (word) {
        return 0;
    }
    function prepareWots(p: Proxy<ToyXmss>, scratch: Scratch, otsBase: word) returns (word) {
        return TweakHash.prepareWots(@Xmss, scratch, otsBase);
    }
    function prepareChain(p: Proxy<ToyXmss>, shortBuf: word, chain: word) returns (word) {
        return TweakHash.prepareChain(@Xmss, shortBuf, chain);
    }
    function stepChain(p: Proxy<ToyXmss>, shortBuf: word, chainState: word, step: word, value: word) returns (word) {
        return TweakHash.stepChain(@Xmss, shortBuf, chainState, step, value);
    }
    function prepareTree(p: Proxy<ToyXmss>, shortBuf: word, treeBase: word) returns (word) {
        return 0;
    }
    function parentHash(
        p: Proxy<ToyXmss>,
        shortBuf: word,
        treeState: word,
        height: word,
        index: word,
        left: word,
        right: word
    ) returns (word) {
        return TweakHash.parentHash(@Xmss, shortBuf, treeState, height, index, left, right);
    }
    function addressBase(p: Proxy<ToyXmss>, layer: word, tree: word, keypair: word, tag: word) returns (word) {
        return 0;
    }
}

contract PrimitiveChecks {
    function checkPreimages() public returns (bool) {
        let seed: word = shl(128, 0x0102030405060708090a0b0c0d0e0f10);
        let value: word = shl(128, 0x09090909090909090909090909090909);
        let addressWord: word = xmssAddress(3, 5, 0x12, 0x89abcdef);
        assert(addressWord == shl(192, 0xefcdab89120000a3));
        let scratch: Scratch = allocateScratch(@ToyXmss, seed);
        mstore(scratch.shortBuf + 16, addressWord);
        mstore(scratch.shortBuf + 32, value);
        let digest: word = keccak256(scratch.shortBuf, 48);
        assert(prefix(digest, 16) == shl(128, 0xed20346467dae8ac42f128caa28a1253));
        assert(prefix(digest, 18) == shl(112, 0xed20346467dae8ac42f128caa28a1253fedd));

        let input: word = allocate_memory(64);
        mstore(input, value | shr(128, value));
        let leafLeTop: word = reverse32Top(5);
        match (recoverWotsLeaf(@ToyXmss, scratch, leafLeTop, shl(248, 0xd0), WotsOpening(0, input))) {
            case .Nothing {
                assert(false);
            }
            case .Just(node) {
                assert(digestsEqual(@Xmss, node, shl(128, 0x845a017a1f89c4c90a30d9cd6cbfedbf)));
            }
        }
        match (recoverWotsLeaf(@ToyXmss, scratch, leafLeTop, shl(248, 0xc0), WotsOpening(0, input))) {
            case .Nothing {}
            case .Just(_) {
                assert(false);
            }
        }

        // Verify little-endian vs big-endian digit normalization for the first two 2-bit digits.
        assert(sampleTwoDigits(@Xmss, 0x0d) == 4 && sampleTwoDigits(@Xmss, 0xd0) == 0);
        assert(sampleTwoDigits(@Eip8141, 0x0d) == 0 && sampleTwoDigits(@Eip8141, 0xd0) == 4);

        mstore(input, shr(128, value));
        let folded: word = foldMerklePath(@Xmss, scratch.shortBuf, 0, MerklePath(input, 2), value, 3);
        assert(digestsEqual(@Xmss, folded, shl(128, 0xc638783a03069baf199ad544875427b8)));
        return true;
    }

    function checkAddresses() public returns (bool) {
        let older: word = TweakHash.addressBase(@Eip8141, 2, 0x0123456789abcdef, 4, 3) | shl(32, 5) | 6;
        assert(older == 0x00000002000000000123456789abcdef00000003000000040000000500000006);
        let newer: word = TweakHash.addressBase(@NewDesign, 2, 0x0123456789abcdef, 4, 3) | shl(112, 5) | shl(80, 6);
        assert(newer == shl(80, 0x020123456789abcdef03000000040000000500000006));
        return true;
    }
}

function sampleTwoDigits<s>(p: Proxy<s>, byteValue: word) returns (word) where s: SchemeParams {
    let norm: word = normalizeDigits(p, shl(248, byteValue));
    let d0: word = shr(254, norm);
    let d1: word = shr(254, shl(2, norm));
    return d0 + d1;
}
