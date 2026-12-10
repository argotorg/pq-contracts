// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.24;

import {HashSig, Digest, Address} from "../src/HashSig.sol";
import {LeanXmss, LeafIndex} from "../src/LeanXmss.sol";
import {LeanSphincs} from "../src/LeanSphincs.sol";

contract PrimitiveTest is LeanXmss {
    uint256 constant SEED = uint256(0x0102030405060708090a0b0c0d0e0f10) << 128;
    uint256 constant VALUE = uint256(0x09090909090909090909090909090909) << 128;

    function testFePrimitivePreimages() external view {
        Address addr = encodeAddress(3, 5, 0x12, 0x89abcdef);
        uint256 addressWord = uint256(Address.unwrap(addr));
        require(addressWord == uint256(0xefcdab89120000a3) << 192, "XMSS address");
        bytes memory work = new bytes(80 + 32);
        HashSig.Domain memory domain = HashSig.Domain(SEED, 5, 16, 16);
        uint256 end = HashSig.begin(work, domain, addressWord);
        HashSig.put(work, end, VALUE);
        uint256 digest = HashSig.hash(work, end + 16);
        require(HashSig.prefix(digest, 16) == uint256(0xed20346467dae8ac42f128caa28a1253) << 128, "16-byte hash");
        require(HashSig.prefix(digest, 18) == uint256(0xed20346467dae8ac42f128caa28a1253fedd) << 112, "18-byte hash");

        bytes memory input = abi.encode(VALUE | (VALUE >> 128));
        (bool valid, uint256 leaf) = this.sampleWots(input, uint256(0xd0) << 248);
        require(valid && leaf == uint256(0x845a017a1f89c4c90a30d9cd6cbfedbf) << 128, "WOTS leaf");
        (valid,) = this.sampleWots(input, uint256(0xc0) << 248);
        require(!valid, "WOTS digit sum");

        HashSig.WotsCode memory code = HashSig.WotsCode(16, 2, 2, 4, true);
        require(sampleSum(code, 0x0d) == 4 && sampleSum(code, 0xd0) == 0, "LSB-first WOTS digits");
        code.leastFirst = false;
        require(sampleSum(code, 0x0d) == 0, "MSB-first WOTS digits");

        uint256 root = this.samplePath(abi.encode(VALUE >> 128));
        require(root == uint256(0xc638783a03069baf199ad544875427b8) << 128, "XMSS path root");
    }

    function testFeSphincsAddresses() external pure {
        HashSig.Domain memory domain = HashSig.Domain(0, LeanSphincs.addressBase(32, 2, 0x0123456789abcdef, 4), 16, 32);
        require(
            LeanSphincs.encodeAddress(domain, 3, 5, 6)
                == 0x00000002000000000123456789abcdef00000003000000040000000500000006,
            "v1 address"
        );
        domain = HashSig.Domain(0, LeanSphincs.addressBase(22, 2, 0x0123456789abcdef, 4), 18, 22);
        require(
            LeanSphincs.encodeAddress(domain, 3, 5, 6) == uint256(0x020123456789abcdef03000000040000000500000006) << 80,
            "v2 address"
        );
    }

    function sampleWots(bytes calldata input, uint256 digest) external pure returns (bool, uint256) {
        bytes memory work = new bytes(80 + 32);
        bytes memory compression = new bytes(64 + 32);
        HashSig.Domain memory domain = HashSig.Domain(SEED, 5, 16, 16);
        uint256 end = HashSig.begin(compression, domain, uint256(Address.unwrap(encodeAddress(2, 0, 0, 5))));
        return HashSig.wotsLeaf(
            HashSig.WotsCode(16, 2, 2, 4, false), digest, input, domain, work, compression, end, xmssChainStep
        );
    }

    function samplePath(bytes calldata input) external pure returns (uint256) {
        return HashSig.foldPath(input, HashSig.Domain(SEED, 5, 16, 16), new bytes(80 + 32), VALUE, 3, 2, xmssParentHash);
    }

    function xmssChainStep(bytes memory, HashSig.Domain memory domain, uint256 chain, uint256 step, uint256 value)
        private
        pure
        returns (uint256)
    {
        Digest out = chainStep(
            Digest.wrap(bytes32(domain.seed)),
            LeafIndex.wrap(uint32(domain.addressBase)),
            chain,
            step,
            Digest.wrap(bytes32(value))
        );
        return uint256(Digest.unwrap(out));
    }

    function xmssParentHash(
        bytes memory,
        HashSig.Domain memory domain,
        uint256 height,
        uint256 index,
        uint256 left,
        uint256 right
    ) private pure returns (uint256) {
        Digest out = parentHash(
            Digest.wrap(bytes32(domain.seed)), height, index, Digest.wrap(bytes32(left)), Digest.wrap(bytes32(right))
        );
        return uint256(Digest.unwrap(out));
    }

    function sampleSum(HashSig.WotsCode memory code, uint256 byteValue) private pure returns (uint256) {
        uint256 digest = byteValue << 248;
        return HashSig.digit(code, digest, 0) + HashSig.digit(code, digest, 1);
    }
}
