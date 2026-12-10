pragma solcore;

import * from std;
import { keccak256, mcopy, mload, mstore, shl, shr } from std.opcodes;
import * from std.dispatch;
import * from HashSig;
export { Eip8141(*), NewDesign(*), SphincsParams, addressSuffix, verifySphincs };

// The parameter instances select the wire lengths, address encoding and
// message digest. FORS, WOTS+C and the hypertree walk are common.
struct Parameters {
    width: word;
    messageLength: word;
    addressLength: word;
    forsTrees: word;
    digitBits: word;
    targetSum: word;
    bottomHeight: word;
    middleHeight: word;
    topHeight: word;
}

struct MessageDigest {
    first: word;
    second: word;
}

trait SphincsParams<variant> {
    function parameters(marker: variant) returns (Parameters);
    function addressBase(marker: variant, layer: word, tree: word, keypair: word) returns (word);
    function messageDigest(marker: variant, work: word, randomizer: word, seed: word, root: word, message: word)
    returns (MessageDigest);
}

enum Eip8141 {
    Eip8141
}

enum NewDesign {
    NewDesign
}

impl SphincsParams<Eip8141> {
    function parameters(marker: Eip8141) returns (Parameters) {
        return Parameters(16, 32, 32, 24, 2, 128, 8, 8, 10);
    }

    function addressBase(marker: Eip8141, layer: word, tree: word, keypair: word) returns (word) {
        return shl(224, layer) | shl(128, tree) | shl(64, keypair);
    }

    function messageDigest(marker: Eip8141, work: word, randomizer: word, seed: word, root: word, message: word)
    returns (MessageDigest)
    {
        mstore(work, randomizer);
        mstore(work + 16, seed);
        mstore(work + 32, root);
        mstore(work + 48, mload(message));
        mstore(work + 80, 0);
        let first = keccak256(work, 84);
        mstore(work + 80, shl(224, 1));
        return MessageDigest(first, keccak256(work, 84));
    }
}

impl SphincsParams<NewDesign> {
    function parameters(marker: NewDesign) returns (Parameters) {
        return Parameters(18, 36, 22, 16, 4, 340, 5, 5, 18);
    }

    function addressBase(marker: NewDesign, layer: word, tree: word, keypair: word) returns (word) {
        return shl(248, layer) | shl(184, tree) | shl(144, keypair);
    }

    function messageDigest(marker: NewDesign, work: word, randomizer: word, seed: word, root: word, message: word)
    returns (MessageDigest)
    {
        mstore(work, randomizer);
        mstore(work + 18, seed);
        mstore(work + 36, root);
        // BE16(40) || "leanSPHINCS:n18:h5.5.18:k16a10w16v36T340".
        mstore(work + 54, 0x00286c65616e535048494e43533a6e31383a68352e352e31383a6b3136613130);
        mstore(work + 86, shl(176, 0x77313676333654333430));
        mcopy(work + 96, message, 36);
        return MessageDigest(keccak256(work, 132), 0);
    }
}

struct SphincsDomain {
    seed: word;
    base: word;
    width: word;
    addressLength: word;
}

// The six common address tags are WOTS_HASH (0), WOTS_PK (1), TREE (2),
// FORS_TREE (3), FORS_ROOTS (4) and WOTS_ENC (7).
function addressSuffix(addressLength: word, tag: word, word2: word, word3: word) returns (word) {
    return shl(8 * (32 - addressLength), shl(96, tag) | shl(32, word2) | word3);
}

function beginSphincs(buffer: word, domain: SphincsDomain, tag: word, word2: word, word3: word) returns (word) {
    let addressWord = domain.base | addressSuffix(domain.addressLength, tag, word2, word3);
    return begin(buffer, domain.seed, domain.width, addressWord, domain.addressLength);
}

impl ChainHash<SphincsDomain> {
    function stepHash(domain: SphincsDomain, work: word, chain: word, step: word, value: word) returns (word) {
        let payload = beginSphincs(work, domain, 0, chain, step);
        mstore(payload, value);
        return prefix(keccak256(work, payload + domain.width - work), domain.width);
    }
}

impl NodeHash<SphincsDomain> {
    function parentHash(domain: SphincsDomain, work: word, height: word, index: word, left: word, right: word)
    returns (word)
    {
        // The tree tag is already part of the base address.
        let payload = beginSphincs(work, domain, 0, height, index);
        mstore(payload, left);
        mstore(payload + domain.width, right);
        return prefix(keccak256(work, payload + 2 * domain.width - work), domain.width);
    }
}

function wholeBytes(length: word) returns (word) {
    return ((length + 7) / 8) * 8;
}

function mask(length: word) returns (word) {
    return shl(length, 1) - 1;
}

// Read an MSB-first field from the consecutive message digest blocks.
function digestBits(first: word, second: word, offset: word, length: word) returns (word) {
    let end = offset + length;
    let value: word = 0;
    if (end <= 256) {
        value = shr(256 - end, first);
    } else {
        if (offset >= 256) {
            value = shr(512 - end, second);
        } else {
            value = shl(end - 256, first) | shr(512 - end, second);
        }
    }
    return value & mask(length);
}

function recoverFors(
    params: Parameters, domain: SphincsDomain, work: word, compression: word, first: word, second: word, signature: word
) returns (word) {
    let width = params.width;
    let forsHeight: word = 10;
    let end = beginSphincs(compression, domain, 4, 0, 0);
    let tree = SphincsDomain(domain.seed, domain.base | addressSuffix(domain.addressLength, 3, 0, 0), width, domain.addressLength);
    let opening: word = 0;
    while (opening < params.forsTrees) {
        // The high bits select the tree and remain part of each parent index.
        let index = shl(forsHeight, opening) | digestBits(first, second, opening * forsHeight, forsHeight);
        let offset = signature + opening * (1 + forsHeight) * width;
        let payload = beginSphincs(work, tree, 0, 0, index);
        mstore(payload, readPrefix(offset, width));
        let node = prefix(keccak256(work, payload + width - work), width);
        let root = foldPath(tree, work, width, offset + width, node, index, forsHeight);
        mstore(end, root);
        end = end + width;
        opening = opening + 1;
    }
    return prefix(keccak256(compression, end - compression), width);
}

function verifySphincs<variant>(marker: variant, key: memory<bytes>, message: memory<bytes>, signature: memory<bytes>)
returns (bool) where variant: SphincsParams
{
    let params = SphincsParams.parameters(marker);
    let n = params.width;
    let treeBits = params.middleHeight + params.topHeight;
    let height = params.bottomHeight + treeBits;
    let chains = 8 * n / params.digitBits;
    let wotsLength = 4 + chains * n;
    let layersOffset = n + params.forsTrees * (1 + 10) * n;
    if (MemorySize.len(key) != 2 * n || MemorySize.len(message) != params.messageLength
        || MemorySize.len(signature) != layersOffset + 3 * wotsLength + height * n) {
        return false;
    }

    let keyPtr = MemoryPointer.ptr(key);
    let sigPtr = MemoryPointer.ptr(signature);
    let seed = readPrefix(keyPtr, n);
    let root = readPrefix(keyPtr + n, n);
    let work = allocate_memory(132 + 32);
    let compression = allocate_memory(n + params.addressLength + chains * n + 32);
    let digestBlocks = SphincsParams.messageDigest(
        marker, work, readPrefix(sigPtr, n), seed, root, MemoryPointer.ptr(message)
    );
    let forsBits = wholeBytes(params.forsTrees * 10);
    let tree = digestBits(digestBlocks.first, digestBlocks.second, forsBits, wholeBytes(treeBits)) & mask(treeBits);
    let leaf = digestBits(digestBlocks.first, digestBlocks.second, forsBits + wholeBytes(treeBits), wholeBytes(params.bottomHeight))
    & mask(params.bottomHeight);
    let index = shl(params.bottomHeight, tree) | leaf;
    let domain = SphincsDomain(seed, SphincsParams.addressBase(marker, 0, tree, leaf), n, params.addressLength);
    let current = recoverFors(params, domain, work, compression, digestBlocks.first, digestBlocks.second, sigPtr + n);
    let code = WotsCode(n, params.digitBits, chains, params.targetSum, false);

    let offset = sigPtr + layersOffset;
    let layer: word = 0;
    while (layer < 3) {
        let layerHeight = params.bottomHeight;
        if (layer == 1) {
            layerHeight = params.middleHeight;
        }
        if (layer == 2) {
            layerHeight = params.topHeight;
        }
        leaf = index & mask(layerHeight);
        index = shr(layerHeight, index);
        let base = SphincsParams.addressBase(marker, layer, index, leaf);
        let ots = SphincsDomain(seed, base, n, params.addressLength);
        let payload = beginSphincs(work, ots, 7, 0, 0);
        mstore(payload, current);
        mstore(payload + n, readPrefix(offset, 4));
        let digest = keccak256(work, payload + n + 4 - work);
        let end = beginSphincs(compression, ots, 1, 0, 0);
        let leafNode = wotsLeaf(code, digest, offset + 4, ots, work, compression, end);
        if (!leafNode.valid) {
            return false;
        }
        offset = offset + wotsLength;
        base = SphincsParams.addressBase(marker, layer, index, 0) | addressSuffix(params.addressLength, 2, 0, 0);
        let merkle = SphincsDomain(seed, base, n, params.addressLength);
        current = foldPath(merkle, work, n, offset, leafNode.node, leaf, layerHeight);
        offset = offset + layerHeight * n;
        layer = layer + 1;
    }
    return current == root;
}
