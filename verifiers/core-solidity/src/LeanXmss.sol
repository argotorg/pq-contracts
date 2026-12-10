pragma solcore;

import * from std;
import { keccak256, mload, mstore, shl, shr } from std.opcodes;
import * from std.dispatch;
import * from HashSig;
import * from XmssDomain;

contract LeanXmss {
    function verify(key: memory<bytes>, message: memory<bytes>, signature: memory<bytes>) public returns (bool) {
        if (MemorySize.len(key) != 32 || MemorySize.len(message) != 32 || MemorySize.len(signature) != 1556) {
            return false;
        }
        let width: word = 16;
        let height: word = 32;
        let chains: word = 64;
        let keyPtr = MemoryPointer.ptr(key);
        let sigPtr = MemoryPointer.ptr(signature);
        let root = readPrefix(keyPtr, width);
        let seed = readPrefix(keyPtr + width, width);
        let leafIndex = reverse32(shr(224, mload(sigPtr)));
        let domain = XmssDomain(seed, leafIndex);

        let work = allocate_memory(80 + 32);
        let payload = begin(work, seed, width, xmssAddress(12, 0, 0, leafIndex), 16);
        mstore(payload, mload(MemoryPointer.ptr(message)));
        mstore(payload + 32, readPrefix(sigPtr + 4, width));
        let digest = keccak256(work, 80);

        let compression = allocate_memory(32 + chains * width + 32);
        let end = begin(compression, seed, width, xmssAddress(2, 0, 0, leafIndex), 16);
        let code = WotsCode(width, 2, chains, 133, true);
        let chainsStart: word = sigPtr + 4 + width;
        let leaf = wotsLeaf(code, digest, chainsStart, domain, work, compression, end);
        if (!leaf.valid) {
            return false;
        }
        let path = chainsStart + chains * width;
        return foldPath(domain, work, width, path, leaf.node, leafIndex, height) == root;
    }
}
