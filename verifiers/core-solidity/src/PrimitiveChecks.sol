pragma solcore;
// Foundry deploys this contract to replay the Fe primitive checks.

import * from std;
import { keccak256, mstore, shl, shr } from std.opcodes;
import * from std.dispatch;
import * from HashSig;
import * from XmssDomain;
import { Eip8141, NewDesign, SphincsParams, addressSuffix } from LeanSphincs;

contract PrimitiveChecks {
    function checkPreimages() public returns (bool) {
        let seed = shl(128, 0x0102030405060708090a0b0c0d0e0f10);
        let value = shl(128, 0x09090909090909090909090909090909);
        let addressWord = xmssAddress(3, 5, 0x12, 0x89abcdef);
        assert(addressWord == shl(192, 0xefcdab89120000a3));
        let work = allocate_memory(80 + 32);
        let payload = begin(work, seed, 16, addressWord, 16);
        mstore(payload, value);
        let digest = keccak256(work, 48);
        assert(prefix(digest, 16) == shl(128, 0xed20346467dae8ac42f128caa28a1253));
        assert(prefix(digest, 18) == shl(112, 0xed20346467dae8ac42f128caa28a1253fedd));

        let input = allocate_memory(64);
        mstore(input, value | shr(128, value));
        let compression = allocate_memory(64 + 32);
        let end = begin(compression, seed, 16, xmssAddress(2, 0, 0, 5), 16);
        let domain = XmssDomain(seed, 5);
        let code = WotsCode(16, 2, 2, 4, false);
        let leaf = wotsLeaf(code, shl(248, 0xd0), input, domain, work, compression, end);
        assert(leaf.valid && leaf.node == shl(128, 0x845a017a1f89c4c90a30d9cd6cbfedbf));
        let rejected = wotsLeaf(code, shl(248, 0xc0), input, domain, work, compression, end);
        assert(!rejected.valid);

        let little = WotsCode(16, 2, 2, 4, true);
        assert(sampleSum(little, 0x0d) == 4 && sampleSum(little, 0xd0) == 0);
        assert(sampleSum(code, 0x0d) == 0);

        mstore(input, shr(128, value));
        assert(foldPath(domain, work, 16, input, value, 3, 2) == shl(128, 0xc638783a03069baf199ad544875427b8));
        return true;
    }

    function checkAddresses() public returns (bool) {
        let older = SphincsParams.addressBase(Eip8141.Eip8141, 2, 0x0123456789abcdef, 4)
        | addressSuffix(32, 3, 5, 6);
        assert(older == 0x00000002000000000123456789abcdef00000003000000040000000500000006);
        let newer = SphincsParams.addressBase(NewDesign.NewDesign, 2, 0x0123456789abcdef, 4)
        | addressSuffix(22, 3, 5, 6);
        assert(newer == shl(80, 0x020123456789abcdef03000000040000000500000006));
        return true;
    }
}

function sampleSum(code: WotsCode, byteValue: word) returns (word) {
    let digest = shl(248, byteValue);
    return digit(code, digest, 0) + digit(code, digest, 1);
}
