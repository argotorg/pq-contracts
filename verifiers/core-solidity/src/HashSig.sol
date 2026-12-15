// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solcore;

import * from std;
import { byte as evmByte, calldataload, keccak256, mload, mstore, shl, shr } from std.opcodes;

export {
    Maybe(*),
    AuthKind(*),
    DigitOrder(*),
    PublicKey(*),
    Scratch(*),
    MessageDigest(*),
    WotsOpening(*),
    MerklePath(*),
    LayerOpening(*),
    ForsOpening(*),
    XmssSignature(*),
    SphincsSignature(*),
    SchemeParams,
    TweakHash,
    prefix,
    mask,
    wholeBytes,
    reverse32,
    reverse32Top,
    chainLast,
    keyLength,
    totalHeight,
    wotsLength,
    forsOpeningLength,
    forsTotalLength,
    signatureLength,
    validateSchemeParams,
    allocateScratch,
    digestsEqual,
    digitSum,
    normalizeDigits,
    digestBits,
    recoverWotsLeaf,
    foldMerklePath,
    verifyHypertreeCalldata,
    verifySignature
};

// --- Algebraic data types for scheme and signature structure ---

enum Maybe<a> {
    Nothing,
    Just(a)
}

enum AuthKind {
    SingleTree,
    Hypertree
}

enum DigitOrder {
    LittleEndian,
    BigEndian
}

struct PublicKey {
    seed: word;
    root: word;
}

struct Scratch {
    shortBuf: word;
    leafBuf: word;
}

struct MessageDigest {
    first: word;
    second: word;
}

struct WotsOpening {
    counter: word;
    chains: word;
}

struct MerklePath {
    siblings: word;
    height: word;
}

struct LayerOpening {
    wots: WotsOpening;
    path: MerklePath;
}

struct ForsOpening {
    trees: word;
}

struct XmssSignature {
    leafLeTop: word;
    randomizer: word;
    layer: LayerOpening;
}

struct SphincsSignature {
    randomizer: word;
    fors: ForsOpening;
    layers: word;
}

struct VerifiedInput {
    key: PublicKey;
    message: word;
    signature: word;
}

// --- Type classes for scheme parameters and tweakable hashing ---

trait SchemeParams<s> {
    function authKind(p: Proxy<s>) returns (AuthKind);
    function digestWidth(p: Proxy<s>) returns (word);
    function addressLength(p: Proxy<s>) returns (word);
    function messageLength(p: Proxy<s>) returns (word);
    function digitBits(p: Proxy<s>) returns (word);
    function digitOrder(p: Proxy<s>) returns (DigitOrder);
    function chainCount(p: Proxy<s>) returns (word);
    function targetSum(p: Proxy<s>) returns (word);
    function forsTrees(p: Proxy<s>) returns (word);
    function forsHeight(p: Proxy<s>) returns (word);
    function bottomHeight(p: Proxy<s>) returns (word);
    function middleHeight(p: Proxy<s>) returns (word);
    function topHeight(p: Proxy<s>) returns (word);
}

trait TweakHash<s> where s: SchemeParams {
    function parsePublicKey(p: Proxy<s>, keyPtr: word) returns (PublicKey);
    function hashDirectMessage(
        p: Proxy<s>,
        shortBuf: word,
        leafLeTop: word,
        key: PublicKey,
        message: word,
        randomizer: word
    ) returns (word);
    function hashHypertreeMessage(
        p: Proxy<s>,
        shortBuf: word,
        randomizer: word,
        key: PublicKey,
        message: word
    ) returns (MessageDigest);
    function hashWotsEncoding(p: Proxy<s>, shortBuf: word, otsBase: word, current: word, counterWord: word)
    returns (word);
    function hashForsLeaf(p: Proxy<s>, shortBuf: word, treeState: word, index: word, secret: word) returns (word);
    function prepareForsRoots(p: Proxy<s>, scratch: Scratch, layer: word, tree: word, leaf: word) returns (word);
    function prepareWots(p: Proxy<s>, scratch: Scratch, otsBase: word) returns (word);
    function prepareChain(p: Proxy<s>, shortBuf: word, chain: word) returns (word);
    function stepChain(p: Proxy<s>, shortBuf: word, chainState: word, step: word, value: word) returns (word);
    function prepareTree(p: Proxy<s>, shortBuf: word, treeBase: word) returns (word);
    function parentHash(
        p: Proxy<s>,
        shortBuf: word,
        treeState: word,
        height: word,
        index: word,
        left: word,
        right: word
    ) returns (word);
    function addressBase(p: Proxy<s>, layer: word, tree: word, keypair: word, tag: word) returns (word);
}

// The caller checks the complete proof length once. Each hash consumes only
// the leading bytes of a loaded word, including at the last partial word.
enum InMemory {}
enum InCalldata {}

trait ProofSource<r> {
    function readProof(src: Proxy<r>, ptr: word) returns (word);
}

impl ProofSource<InMemory> {
    function readProof(src: Proxy<InMemory>, ptr: word) returns (word) { return mload(ptr); }
}

impl ProofSource<InCalldata> {
    function readProof(src: Proxy<InCalldata>, ptr: word) returns (word) { return calldataload(ptr); }
}

// --- Pure bit and word helpers ---

// Keep the high `width` bytes of a word and clear the low bytes.
function prefix(value: word, width: word) returns (word) {
    let shift: word = (32 - width) * 8;
    return shl(shift, shr(shift, value));
}

function mask(length: word) returns (word) {
    return shl(length, 1) - 1;
}

function wholeBytes(length: word) returns (word) {
    return ((length + 7) / 8) * 8;
}

function reverse32(value: word) returns (word) {
    let swapped: word = shl(8, value & 0x00ff00ff) | (shr(8, value) & 0x00ff00ff);
    return shl(16, swapped & 0xffff) | shr(16, swapped);
}

// Byte-reverse a 32-bit unsigned integer directly into the top 32 bits of a word.
function reverse32Top(value: word) returns (word) {
    let swapped: word = shl(8, value & 0x00ff00ff) | (shr(8, value) & 0x00ff00ff);
    return shl(240, swapped) | shl(224, shr(16, swapped));
}

// --- Derived compile-time scheme geometry ---

function chainLast<s>(p: Proxy<s>) returns (word) where s: SchemeParams {
    return shl(SchemeParams.digitBits(p), 1) - 1;
}

function keyLength<s>(p: Proxy<s>) returns (word) where s: SchemeParams {
    return 2 * SchemeParams.digestWidth(p);
}

function totalHeight<s>(p: Proxy<s>) returns (word) where s: SchemeParams {
    return SchemeParams.bottomHeight(p) + SchemeParams.middleHeight(p) + SchemeParams.topHeight(p);
}

function wotsLength<s>(p: Proxy<s>) returns (word) where s: SchemeParams {
    return 4 + SchemeParams.chainCount(p) * SchemeParams.digestWidth(p);
}

function forsOpeningLength<s>(p: Proxy<s>) returns (word) where s: SchemeParams {
    return (1 + SchemeParams.forsHeight(p)) * SchemeParams.digestWidth(p);
}

function forsTotalLength<s>(p: Proxy<s>) returns (word) where s: SchemeParams {
    return SchemeParams.forsTrees(p) * forsOpeningLength(p);
}

function signatureLength<s>(p: Proxy<s>) returns (word) where s: SchemeParams {
    let width: word = SchemeParams.digestWidth(p);
    let chains: word = SchemeParams.chainCount(p);
    match (SchemeParams.authKind(p)) {
        case .SingleTree {
            return 4 + width + chains * width + SchemeParams.bottomHeight(p) * width;
        }
        case .Hypertree {
            return width + forsTotalLength(p) + 3 * wotsLength(p) + totalHeight(p) * width;
        }
    }
}

function layerHeight<s>(p: Proxy<s>, layer: word) returns (word) where s: SchemeParams {
    match (layer) {
        case 0 {
            return SchemeParams.bottomHeight(p);
        }
        case 1 {
            return SchemeParams.middleHeight(p);
        }
        default {
            return SchemeParams.topHeight(p);
        }
    }
}

// Evaluated at comptime in `verify` so inconsistent parameter instances fail compilation.
function validateSchemeParams<s>(p: Proxy<s>) returns (word) where s: SchemeParams {
    let width: word = SchemeParams.digestWidth(p);
    let addrLen: word = SchemeParams.addressLength(p);
    let bits: word = SchemeParams.digitBits(p);
    let chains: word = SchemeParams.chainCount(p);
    let last: word = chainLast(p);
    let target: word = SchemeParams.targetSum(p);
    if (width == 0 || width > 32 || addrLen == 0 || addrLen > 32) {
        panic(0x51);
    }
    if (!((width == 16 && bits == 2) || (width == 18 && (bits == 2 || bits == 4)) || (width == 20 && bits == 4))) {
        panic(0x52);
    }
    if (chains * bits != 8 * width) {
        panic(0x53);
    }
    if (target == 0 || target >= chains * last) {
        panic(0x54);
    }
    if (chains > 256 || last >= 256) {
        panic(0x57);
    }
    match (SchemeParams.authKind(p)) {
        case .SingleTree {
            if (SchemeParams.forsTrees(p) != 0 || SchemeParams.bottomHeight(p) == 0
                || SchemeParams.middleHeight(p) != 0 || SchemeParams.topHeight(p) != 0) {
                panic(0x55);
            }
        }
        case .Hypertree {
            let trees: word = SchemeParams.forsTrees(p);
            let fh: word = SchemeParams.forsHeight(p);
            if (trees == 0 || trees >= 256 || fh == 0 || fh >= 24 || trees * fh > 256 || totalHeight(p) > 64
                || SchemeParams.bottomHeight(p) == 0 || SchemeParams.middleHeight(p) == 0
                || SchemeParams.topHeight(p) == 0) {
                panic(0x56);
            }
        }
    }
    return 1;
}

// --- Scratchpad and digest operations ---

// Allocate one pre-seeded scratchpad holding both the short tweakable-hash
// region (160 bytes) and the leaf/compression buffer. Writing `seed` once
// avoids re-storing it on every hash because address writes begin at `+width`.
function allocateScratch<s>(p: Proxy<s>, seed: word) returns (Scratch) where s: SchemeParams {
    let width: word = SchemeParams.digestWidth(p);
    let addrLen: word = SchemeParams.addressLength(p);
    let chains: word = SchemeParams.chainCount(p);
    let shortCap: word = 160;
    let leafCap: word = width + addrLen + chains * width + 32;
    let shortBuf: word = allocate_memory(shortCap + leafCap);
    let leafBuf: word = shortBuf + shortCap;
    mstore(shortBuf, seed);
    mstore(leafBuf, seed);
    return Scratch(shortBuf, leafBuf);
}

function digestsEqual<s>(p: Proxy<s>, a: word, b: word) returns (bool) where s: SchemeParams {
    let shift: word = (32 - SchemeParams.digestWidth(p)) * 8;
    return shr(shift, a) == shr(shift, b);
}

// Sum all Winternitz digits in the top `digestWidth` bytes in parallel (SWAR).
// Byte and intra-byte digit order only permute summands, so the sum is order-invariant.
function digitSum<s>(p: Proxy<s>, digest: word) returns (word) where s: SchemeParams {
    if (SchemeParams.digitBits(p) == 2) {
        if (SchemeParams.digestWidth(p) == 16) {
            let d: word = shr(128, digest);
            let m2: word = 0x33333333333333333333333333333333;
            let s: word = (d & m2) + (shr(2, d) & m2);
            let m4: word = 0x0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f;
            s = (s + shr(4, s)) & m4;
            return evmByte(16, s * 0x01010101010101010101010101010101);
        }
        let d: word = shr(112, digest);
        let m2: word = 0x333333333333333333333333333333333333;
        let s: word = (d & m2) + (shr(2, d) & m2);
        let m4: word = 0x0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f;
        s = (s + shr(4, s)) & m4;
        return evmByte(14, s * 0x010101010101010101010101010101010101);
    }
    if (SchemeParams.digestWidth(p) == 20) {
        let d: word = shr(96, digest);
        let m4: word = 0x0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f;
        let s: word = (d & m4) + (shr(4, d) & m4);
        let m8: word = 0x00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff;
        s = (s & m8) + (shr(8, s) & m8);
        return shr(144, s * 0x0001000100010001000100010001000100010001) & 0xffff;
    }
    let d: word = shr(112, digest);
    let m4: word = 0x0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f;
    let s: word = (d & m4) + (shr(4, d) & m4);
    let m8: word = 0x00ff00ff00ff00ff00ff00ff00ff00ff00ff;
    s = (s & m8) + (shr(8, s) & m8);
    return shr(128, s * 0x000100010001000100010001000100010001) & 0xffff;
}

// Reorder intra-byte 2-bit digits into MSB-first order when the scheme is little-endian,
// so every scheme consumes digits via the same constant-shift loop.
function normalizeDigits<s>(p: Proxy<s>, digest: word) returns (word) where s: SchemeParams {
    match (SchemeParams.digitOrder(p)) {
        case .BigEndian {
            return digest;
        }
        case .LittleEndian {
            let d: word = shr(128, digest);
            let m2: word = 0x33333333333333333333333333333333;
            let t: word = shl(2, d & m2) | (shr(2, d) & m2);
            let m4: word = 0x0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f;
            return shl(128, shl(4, t & m4) | (shr(4, t) & m4));
        }
    }
}

// Read an MSB-first bit slice across two consecutive 32-byte digest blocks.
// Uses strict `<` comparisons so constant-offset slices fold without `std.not`.
function digestBits(first: word, second: word, offset: word, length: word) returns (word) {
    let end: word = offset + length;
    let value: word = 0;
    if (end < 257) {
        value = shr(256 - end, first);
    } else {
        if (255 < offset) {
            value = shr(512 - end, second);
        } else {
            value = shl(end - 256, first) | shr(512 - end, second);
        }
    }
    return value & mask(length);
}

// --- Shared WOTS+C, Merkle, FORS, and Hypertree algorithms ---

// Base-16 WOTS applies steps [digit, 15). Spell out the suffixes so that
// Sonatina can merge their identical tails without a loop counter. Calling
// a shared helper for each step reintroduces jumps on the hot path.
// Digit 15 leaves the input untouched. The caller extracts exactly four bits.
function chain16<s>(p: Proxy<s>, buf: word, state: word, step: word, value: word) returns (word) where s: SchemeParams, s: TweakHash {
    match (step) {
        case 0 {
            value = TweakHash.stepChain(p, buf, state, 0, value);
            value = TweakHash.stepChain(p, buf, state, 1, value);
            value = TweakHash.stepChain(p, buf, state, 2, value);
            value = TweakHash.stepChain(p, buf, state, 3, value);
            value = TweakHash.stepChain(p, buf, state, 4, value);
            value = TweakHash.stepChain(p, buf, state, 5, value);
            value = TweakHash.stepChain(p, buf, state, 6, value);
            value = TweakHash.stepChain(p, buf, state, 7, value);
            value = TweakHash.stepChain(p, buf, state, 8, value);
            value = TweakHash.stepChain(p, buf, state, 9, value);
            value = TweakHash.stepChain(p, buf, state, 10, value);
            value = TweakHash.stepChain(p, buf, state, 11, value);
            value = TweakHash.stepChain(p, buf, state, 12, value);
            value = TweakHash.stepChain(p, buf, state, 13, value);
            value = TweakHash.stepChain(p, buf, state, 14, value);
        }
        case 1 {
            value = TweakHash.stepChain(p, buf, state, 1, value);
            value = TweakHash.stepChain(p, buf, state, 2, value);
            value = TweakHash.stepChain(p, buf, state, 3, value);
            value = TweakHash.stepChain(p, buf, state, 4, value);
            value = TweakHash.stepChain(p, buf, state, 5, value);
            value = TweakHash.stepChain(p, buf, state, 6, value);
            value = TweakHash.stepChain(p, buf, state, 7, value);
            value = TweakHash.stepChain(p, buf, state, 8, value);
            value = TweakHash.stepChain(p, buf, state, 9, value);
            value = TweakHash.stepChain(p, buf, state, 10, value);
            value = TweakHash.stepChain(p, buf, state, 11, value);
            value = TweakHash.stepChain(p, buf, state, 12, value);
            value = TweakHash.stepChain(p, buf, state, 13, value);
            value = TweakHash.stepChain(p, buf, state, 14, value);
        }
        case 2 {
            value = TweakHash.stepChain(p, buf, state, 2, value);
            value = TweakHash.stepChain(p, buf, state, 3, value);
            value = TweakHash.stepChain(p, buf, state, 4, value);
            value = TweakHash.stepChain(p, buf, state, 5, value);
            value = TweakHash.stepChain(p, buf, state, 6, value);
            value = TweakHash.stepChain(p, buf, state, 7, value);
            value = TweakHash.stepChain(p, buf, state, 8, value);
            value = TweakHash.stepChain(p, buf, state, 9, value);
            value = TweakHash.stepChain(p, buf, state, 10, value);
            value = TweakHash.stepChain(p, buf, state, 11, value);
            value = TweakHash.stepChain(p, buf, state, 12, value);
            value = TweakHash.stepChain(p, buf, state, 13, value);
            value = TweakHash.stepChain(p, buf, state, 14, value);
        }
        case 3 {
            value = TweakHash.stepChain(p, buf, state, 3, value);
            value = TweakHash.stepChain(p, buf, state, 4, value);
            value = TweakHash.stepChain(p, buf, state, 5, value);
            value = TweakHash.stepChain(p, buf, state, 6, value);
            value = TweakHash.stepChain(p, buf, state, 7, value);
            value = TweakHash.stepChain(p, buf, state, 8, value);
            value = TweakHash.stepChain(p, buf, state, 9, value);
            value = TweakHash.stepChain(p, buf, state, 10, value);
            value = TweakHash.stepChain(p, buf, state, 11, value);
            value = TweakHash.stepChain(p, buf, state, 12, value);
            value = TweakHash.stepChain(p, buf, state, 13, value);
            value = TweakHash.stepChain(p, buf, state, 14, value);
        }
        case 4 {
            value = TweakHash.stepChain(p, buf, state, 4, value);
            value = TweakHash.stepChain(p, buf, state, 5, value);
            value = TweakHash.stepChain(p, buf, state, 6, value);
            value = TweakHash.stepChain(p, buf, state, 7, value);
            value = TweakHash.stepChain(p, buf, state, 8, value);
            value = TweakHash.stepChain(p, buf, state, 9, value);
            value = TweakHash.stepChain(p, buf, state, 10, value);
            value = TweakHash.stepChain(p, buf, state, 11, value);
            value = TweakHash.stepChain(p, buf, state, 12, value);
            value = TweakHash.stepChain(p, buf, state, 13, value);
            value = TweakHash.stepChain(p, buf, state, 14, value);
        }
        case 5 {
            value = TweakHash.stepChain(p, buf, state, 5, value);
            value = TweakHash.stepChain(p, buf, state, 6, value);
            value = TweakHash.stepChain(p, buf, state, 7, value);
            value = TweakHash.stepChain(p, buf, state, 8, value);
            value = TweakHash.stepChain(p, buf, state, 9, value);
            value = TweakHash.stepChain(p, buf, state, 10, value);
            value = TweakHash.stepChain(p, buf, state, 11, value);
            value = TweakHash.stepChain(p, buf, state, 12, value);
            value = TweakHash.stepChain(p, buf, state, 13, value);
            value = TweakHash.stepChain(p, buf, state, 14, value);
        }
        case 6 {
            value = TweakHash.stepChain(p, buf, state, 6, value);
            value = TweakHash.stepChain(p, buf, state, 7, value);
            value = TweakHash.stepChain(p, buf, state, 8, value);
            value = TweakHash.stepChain(p, buf, state, 9, value);
            value = TweakHash.stepChain(p, buf, state, 10, value);
            value = TweakHash.stepChain(p, buf, state, 11, value);
            value = TweakHash.stepChain(p, buf, state, 12, value);
            value = TweakHash.stepChain(p, buf, state, 13, value);
            value = TweakHash.stepChain(p, buf, state, 14, value);
        }
        case 7 {
            value = TweakHash.stepChain(p, buf, state, 7, value);
            value = TweakHash.stepChain(p, buf, state, 8, value);
            value = TweakHash.stepChain(p, buf, state, 9, value);
            value = TweakHash.stepChain(p, buf, state, 10, value);
            value = TweakHash.stepChain(p, buf, state, 11, value);
            value = TweakHash.stepChain(p, buf, state, 12, value);
            value = TweakHash.stepChain(p, buf, state, 13, value);
            value = TweakHash.stepChain(p, buf, state, 14, value);
        }
        case 8 {
            value = TweakHash.stepChain(p, buf, state, 8, value);
            value = TweakHash.stepChain(p, buf, state, 9, value);
            value = TweakHash.stepChain(p, buf, state, 10, value);
            value = TweakHash.stepChain(p, buf, state, 11, value);
            value = TweakHash.stepChain(p, buf, state, 12, value);
            value = TweakHash.stepChain(p, buf, state, 13, value);
            value = TweakHash.stepChain(p, buf, state, 14, value);
        }
        case 9 {
            value = TweakHash.stepChain(p, buf, state, 9, value);
            value = TweakHash.stepChain(p, buf, state, 10, value);
            value = TweakHash.stepChain(p, buf, state, 11, value);
            value = TweakHash.stepChain(p, buf, state, 12, value);
            value = TweakHash.stepChain(p, buf, state, 13, value);
            value = TweakHash.stepChain(p, buf, state, 14, value);
        }
        case 10 {
            value = TweakHash.stepChain(p, buf, state, 10, value);
            value = TweakHash.stepChain(p, buf, state, 11, value);
            value = TweakHash.stepChain(p, buf, state, 12, value);
            value = TweakHash.stepChain(p, buf, state, 13, value);
            value = TweakHash.stepChain(p, buf, state, 14, value);
        }
        case 11 {
            value = TweakHash.stepChain(p, buf, state, 11, value);
            value = TweakHash.stepChain(p, buf, state, 12, value);
            value = TweakHash.stepChain(p, buf, state, 13, value);
            value = TweakHash.stepChain(p, buf, state, 14, value);
        }
        case 12 {
            value = TweakHash.stepChain(p, buf, state, 12, value);
            value = TweakHash.stepChain(p, buf, state, 13, value);
            value = TweakHash.stepChain(p, buf, state, 14, value);
        }
        case 13 {
            value = TweakHash.stepChain(p, buf, state, 13, value);
            value = TweakHash.stepChain(p, buf, state, 14, value);
        }
        case 14 {
            value = TweakHash.stepChain(p, buf, state, 14, value);
        }
        default {}
    }
    return value;
}

function recoverWotsLeaf<s>(
    p: Proxy<s>,
    scratch: Scratch,
    otsBase: word,
    digest: word,
    wots: WotsOpening
) returns (Maybe<word>) where s: SchemeParams, s: TweakHash {
    return recoverWotsLeafFrom(@InMemory, p, scratch, otsBase, digest, wots);
}

function recoverWotsLeafFrom<s, r>(
    src: Proxy<r>,
    p: Proxy<s>,
    scratch: Scratch,
    otsBase: word,
    digest: word,
    wots: WotsOpening
) returns (Maybe<word>) where r: ProofSource, s: SchemeParams, s: TweakHash {
    let width: word = SchemeParams.digestWidth(p);
    let addrLen: word = SchemeParams.addressLength(p);
    let bits: word = SchemeParams.digitBits(p);
    let chains: word = SchemeParams.chainCount(p);
    let last: word = chainLast(p);
    let target: word = SchemeParams.targetSum(p);

    if (digitSum(p, digest) == target) {
        let shortBuf: word = scratch.shortBuf;
        let cursor: word = TweakHash.prepareWots(p, scratch, otsBase);
        let rem: word = normalizeDigits(p, digest);
        let sigPtr: word = wots.chains;
        let chain: word = 0;
        // Both 36 and 40 digits divide evenly into groups of four. Keep each
        // load independent of the previous output's overlapping word store.
        if (last == 15 && (chains == 36 || chains == 40)) {
            for (; true;) {
                let v0: word = ProofSource.readProof(src, sigPtr + 0 * width);
                let s0: word = TweakHash.prepareChain(p, shortBuf, chain + 0);
                mstore(cursor + 0 * width, chain16(p, shortBuf, s0, shr(252, rem), v0));
                rem = shl(4, rem);
                let v1: word = ProofSource.readProof(src, sigPtr + 1 * width);
                let s1: word = TweakHash.prepareChain(p, shortBuf, chain + 1);
                mstore(cursor + 1 * width, chain16(p, shortBuf, s1, shr(252, rem), v1));
                rem = shl(4, rem);
                let v2: word = ProofSource.readProof(src, sigPtr + 2 * width);
                let s2: word = TweakHash.prepareChain(p, shortBuf, chain + 2);
                mstore(cursor + 2 * width, chain16(p, shortBuf, s2, shr(252, rem), v2));
                rem = shl(4, rem);
                let v3: word = ProofSource.readProof(src, sigPtr + 3 * width);
                let s3: word = TweakHash.prepareChain(p, shortBuf, chain + 3);
                mstore(cursor + 3 * width, chain16(p, shortBuf, s3, shr(252, rem), v3));
                rem = shl(4, rem);
                chain = chain + 4;
                sigPtr = sigPtr + 4 * width;
                cursor = cursor + 4 * width;
                if (chain == chains) { break; }
            }
        } else {
            for (; true;) {
                let value: word = ProofSource.readProof(src, sigPtr);
                let step: word = shr(256 - bits, rem);
                rem = shl(bits, rem);
                if (step < last) {
                    let chainState: word = TweakHash.prepareChain(p, shortBuf, chain);
                    for (; true;) {
                        value = TweakHash.stepChain(p, shortBuf, chainState, step, value);
                        step = step + 1;
                        if (step == last) {
                            break;
                        }
                    }
                }
                mstore(cursor, value);
                cursor = cursor + width;
                sigPtr = sigPtr + width;
                chain = chain + 1;
                if (chain == chains) {
                    break;
                }
            }
        }
        return .Just(keccak256(scratch.leafBuf, width + addrLen + chains * width));
    }
    return .Nothing;
}

function foldMerklePath<s>(
    p: Proxy<s>,
    shortBuf: word,
    treeState: word,
    path: MerklePath,
    leaf: word,
    leafIndex: word
) returns (word) where s: SchemeParams, s: TweakHash {
    return foldMerklePathFrom(@InMemory, p, shortBuf, treeState, path, leaf, leafIndex);
}

function foldMerklePathFrom<s, r>(
    src: Proxy<r>,
    p: Proxy<s>,
    shortBuf: word,
    treeState: word,
    path: MerklePath,
    leaf: word,
    leafIndex: word
) returns (word) where r: ProofSource, s: SchemeParams, s: TweakHash {
    let width: word = SchemeParams.digestWidth(p);
    let node: word = leaf;
    let index: word = leafIndex;
    let sibPtr: word = path.siblings;
    let limit: word = path.height + 1;
    let level: word = 1;
    while (level < limit) {
        let sibling: word = ProofSource.readProof(src, sibPtr);
        let swap: word = (node ^ sibling) * (index & 1);
        index = shr(1, index);
        node = TweakHash.parentHash(p, shortBuf, treeState, level, index, node ^ swap, sibling ^ swap);
        sibPtr = sibPtr + width;
        level = level + 1;
    }
    return node;
}

function splitHypertreeIndex<s>(p: Proxy<s>, digest: MessageDigest) returns (word) where s: SchemeParams {
    let bottom: word = SchemeParams.bottomHeight(p);
    let treeBits: word = SchemeParams.middleHeight(p) + SchemeParams.topHeight(p);
    let forsBits: word = wholeBytes(SchemeParams.forsTrees(p) * SchemeParams.forsHeight(p));
    let treeWidth: word = wholeBytes(treeBits);
    let tree: word = digestBits(digest.first, digest.second, forsBits, treeWidth) & mask(treeBits);
    let leaf: word = digestBits(digest.first, digest.second, forsBits + treeWidth, wholeBytes(bottom)) & mask(bottom);
    return shl(bottom, tree) | leaf;
}

// The ten FORS levels have constant address tags and sibling offsets.
function foldFors10<s, r>(src: Proxy<r>, p: Proxy<s>, buf: word, state: word, ptr: word, node: word, index: word)
    returns (word) where r: ProofSource, s: SchemeParams, s: TweakHash {
    let width: word = SchemeParams.digestWidth(p);
    node = foldLevel(p, buf, state, 1, shr(0, index), node, ProofSource.readProof(src, ptr + 1 * width));
    node = foldLevel(p, buf, state, 2, shr(1, index), node, ProofSource.readProof(src, ptr + 2 * width));
    node = foldLevel(p, buf, state, 3, shr(2, index), node, ProofSource.readProof(src, ptr + 3 * width));
    node = foldLevel(p, buf, state, 4, shr(3, index), node, ProofSource.readProof(src, ptr + 4 * width));
    node = foldLevel(p, buf, state, 5, shr(4, index), node, ProofSource.readProof(src, ptr + 5 * width));
    node = foldLevel(p, buf, state, 6, shr(5, index), node, ProofSource.readProof(src, ptr + 6 * width));
    node = foldLevel(p, buf, state, 7, shr(6, index), node, ProofSource.readProof(src, ptr + 7 * width));
    node = foldLevel(p, buf, state, 8, shr(7, index), node, ProofSource.readProof(src, ptr + 8 * width));
    node = foldLevel(p, buf, state, 9, shr(8, index), node, ProofSource.readProof(src, ptr + 9 * width));
    node = foldLevel(p, buf, state, 10, shr(9, index), node, ProofSource.readProof(src, ptr + 10 * width));
    return node;
}

function foldLevel<s>(p: Proxy<s>, buf: word, state: word, level: word, index: word, node: word, sibling: word)
    returns (word) where s: SchemeParams, s: TweakHash {
    let swap: word = (node ^ sibling) * (index & 1);
    return TweakHash.parentHash(p, buf, state, level, shr(1, index), node ^ swap, sibling ^ swap);
}

function recoverFors<s, r>(
    src: Proxy<r>,
    p: Proxy<s>,
    scratch: Scratch,
    digest: MessageDigest,
    index: word,
    fors: ForsOpening
) returns (word) where r: ProofSource, s: SchemeParams, s: TweakHash {
    let width: word = SchemeParams.digestWidth(p);
    let addrLen: word = SchemeParams.addressLength(p);
    let trees: word = SchemeParams.forsTrees(p);
    let fh: word = SchemeParams.forsHeight(p);
    let bottom: word = SchemeParams.bottomHeight(p);
    let openingLen: word = forsOpeningLength(p);
    let treeStride: word = shl(fh, 1);
    let treeEnd: word = shl(fh, trees);

    let tree: word = shr(bottom, index);
    let leaf: word = index & mask(bottom);
    let shortBuf: word = scratch.shortBuf;
    let cursor: word = TweakHash.prepareForsRoots(p, scratch, 0, tree, leaf);
    let treeState: word = TweakHash.prepareTree(p, shortBuf, TweakHash.addressBase(p, 0, tree, leaf, 3));

    let rem: word = digest.first;
    let treePtr: word = fors.trees;
    let treeOffset: word = 0;
    for (; true;) {
        let leafIdx: word = treeOffset | shr(256 - fh, rem);
        rem = shl(fh, rem);
        let leafNode: word = TweakHash.hashForsLeaf(p, shortBuf, treeState, leafIdx, ProofSource.readProof(src, treePtr));
        let root: word = 0;
        if (fh == 10) {
            root = foldFors10(src, p, shortBuf, treeState, treePtr, leafNode, leafIdx);
        } else {
            root = foldMerklePathFrom(src, p, shortBuf, treeState, MerklePath(treePtr + width, fh), leafNode, leafIdx);
        }
        mstore(cursor, root);
        cursor = cursor + width;
        treePtr = treePtr + openingLen;
        treeOffset = treeOffset + treeStride;
        if (treeOffset == treeEnd) {
            break;
        }
    }
    return keccak256(scratch.leafBuf, width + addrLen + trees * width);
}

function parseLayerOpening<s>(p: Proxy<s>, layerPtr: word, height: word) returns (LayerOpening)
where s: SchemeParams
{
    let wots: WotsOpening = WotsOpening(layerPtr, layerPtr + 4);
    let path: MerklePath = MerklePath(layerPtr + wotsLength(p), height);
    return LayerOpening(wots, path);
}

function walkHypertree<s, r>(
    src: Proxy<r>,
    p: Proxy<s>,
    scratch: Scratch,
    initial: word,
    initialIndex: word,
    layersStart: word
) returns (Maybe<word>) where r: ProofSource, s: SchemeParams, s: TweakHash {
    let width: word = SchemeParams.digestWidth(p);
    let wotsLen: word = wotsLength(p);
    let shortBuf: word = scratch.shortBuf;
    let current: word = initial;
    let index: word = initialIndex;
    let layerPtr: word = layersStart;
    let layer: word = 0;
    let ok: bool = true;
    for (; true;) {
        let height: word = layerHeight(p, layer);
        let leaf: word = index & mask(height);
        index = shr(height, index);
        let opening: LayerOpening = parseLayerOpening(p, layerPtr, height);
        let otsBase: word = TweakHash.addressBase(p, layer, index, leaf, 0);
        let digest: word = TweakHash.hashWotsEncoding(p, shortBuf, otsBase, current, ProofSource.readProof(src, opening.wots.counter));
        match (recoverWotsLeafFrom(src, p, scratch, otsBase, digest, opening.wots)) {
            case .Nothing {
                ok = false;
                break;
            }
            case .Just(leafNode) {
                let treeState: word = TweakHash.prepareTree(p, shortBuf, TweakHash.addressBase(p, layer, index, 0, 2));
                current = foldMerklePathFrom(src, p, shortBuf, treeState, opening.path, leafNode, leaf);
            }
        }
        layerPtr = layerPtr + wotsLen + height * width;
        layer = layer + 1;
        if (layer == 3) {
            break;
        }
    }
    if (ok) {
        return .Just(current);
    }
    return .Nothing;
}

// --- Input and signature parsing ---

function parseXmssSignature<s>(p: Proxy<s>, sigPtr: word) returns (XmssSignature) where s: SchemeParams {
    let width: word = SchemeParams.digestWidth(p);
    let chains: word = SchemeParams.chainCount(p);
    let height: word = SchemeParams.bottomHeight(p);
    let leafLeTop: word = shl(224, shr(224, mload(sigPtr)));
    let randomizer: word = mload(sigPtr + 4);
    let chainsStart: word = sigPtr + 4 + width;
    let pathStart: word = chainsStart + chains * width;
    let layer: LayerOpening = LayerOpening(WotsOpening(0, chainsStart), MerklePath(pathStart, height));
    return XmssSignature(leafLeTop, randomizer, layer);
}

function parseSphincsSignature<s, r>(src: Proxy<r>, p: Proxy<s>, sigPtr: word) returns (SphincsSignature) where r: ProofSource, s: SchemeParams {
    let width: word = SchemeParams.digestWidth(p);
    let randomizer: word = ProofSource.readProof(src, sigPtr);
    let forsStart: word = sigPtr + width;
    let layersStart: word = forsStart + forsTotalLength(p);
    return SphincsSignature(randomizer, ForsOpening(forsStart), layersStart);
}

function parseVerifiedInput<s>(
    p: Proxy<s>,
    key: memory<bytes>,
    message: memory<bytes>,
    signature: memory<bytes>
) returns (Maybe<VerifiedInput>) where s: SchemeParams, s: TweakHash {
    if (MemorySize.len(key) == keyLength(p) && MemorySize.len(message) == SchemeParams.messageLength(p)
        && MemorySize.len(signature) == signatureLength(p)) {
        let pk: PublicKey = TweakHash.parsePublicKey(p, MemoryPointer.ptr(key));
        return .Just(VerifiedInput(pk, MemoryPointer.ptr(message), MemoryPointer.ptr(signature)));
    }
    return .Nothing;
}

// --- Unified generic verifier serving leanXMSS and both leanSPHINCS schemes ---

function verifyHypertreeCalldata<s>(p: Proxy<s>, keyPtr: word, msgPtr: word, sigPtr: word) returns (bool)
where s: SchemeParams, s: TweakHash
{
    let valid: comptime<word> = validateSchemeParams(p);
    let pk: PublicKey = TweakHash.parsePublicKey(p, keyPtr);
    let scratch: Scratch = allocateScratch(p, pk.seed);
    let sig: SphincsSignature = parseSphincsSignature(@InCalldata, p, sigPtr);
    let msgDigest: MessageDigest = TweakHash.hashHypertreeMessage(
        p, scratch.shortBuf, sig.randomizer, pk, msgPtr
    );
    let index: word = splitHypertreeIndex(p, msgDigest);
    let forsRoot: word = recoverFors(@InCalldata, p, scratch, msgDigest, index, sig.fors);
    match (walkHypertree(@InCalldata, p, scratch, forsRoot, index, sig.layers)) {
        case .Nothing {
            return false;
        }
        case .Just(computed) {
            return digestsEqual(p, computed, pk.root);
        }
    }
}

function verifySignature<s>(
    p: Proxy<s>,
    key: memory<bytes>,
    message: memory<bytes>,
    signature: memory<bytes>
) returns (bool) where s: SchemeParams, s: TweakHash {
    let valid: comptime<word> = validateSchemeParams(p);
    match (parseVerifiedInput(p, key, message, signature)) {
        case .Nothing {
            return false;
        }
        case .Just(input) {
            let scratch: Scratch = allocateScratch(p, input.key.seed);
            match (SchemeParams.authKind(p)) {
                case .SingleTree {
                    let sig: XmssSignature = parseXmssSignature(p, input.signature);
                    let digest: word = TweakHash.hashDirectMessage(
                        p, scratch.shortBuf, sig.leafLeTop, input.key, input.message, sig.randomizer
                    );
                    match (recoverWotsLeafFrom(@InMemory, p, scratch, sig.leafLeTop, digest, sig.layer.wots)) {
                        case .Nothing {
                            return false;
                        }
                        case .Just(leaf) {
                            let leafIndex: word = reverse32(shr(224, mload(input.signature)));
                            let treeState: word = TweakHash.prepareTree(
                                p, scratch.shortBuf, TweakHash.addressBase(p, 0, 0, 0, 2)
                            );
                            let computed: word = foldMerklePathFrom(
                                @InMemory, p, scratch.shortBuf, treeState, sig.layer.path, leaf, leafIndex
                            );
                            return digestsEqual(p, computed, input.key.root);
                        }
                    }
                }
                case .Hypertree {
                    let sig: SphincsSignature = parseSphincsSignature(@InMemory, p, input.signature);
                    let msgDigest: MessageDigest = TweakHash.hashHypertreeMessage(
                        p, scratch.shortBuf, sig.randomizer, input.key, input.message
                    );
                    let index: word = splitHypertreeIndex(p, msgDigest);
                    let forsRoot: word = recoverFors(@InMemory, p, scratch, msgDigest, index, sig.fors);
                    match (walkHypertree(@InMemory, p, scratch, forsRoot, index, sig.layers)) {
                        case .Nothing {
                            return false;
                        }
                        case .Just(computed) {
                            return digestsEqual(p, computed, input.key.root);
                        }
                    }
                }
            }
        }
    }
}
