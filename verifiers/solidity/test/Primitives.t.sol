// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.24;

import {Digest, Address, HashScratch, HashSig} from "../src/HashSig.sol";
import {LeanXmss, LeafIndex} from "../src/LeanXmss.sol";
import {LeanSphincsV1, LeanSphincsV2} from "../src/LeanSphincs.sol";

contract SphincsV1Harness is LeanSphincsV1 {
    function addressOf(uint256 layer, uint256 tree, uint256 tag, uint256 keypair, uint256 word2, uint256 word3)
        external
        pure
        returns (bytes32)
    {
        return Address.unwrap(encodeAddress(layer, tree, tag, keypair, word2, word3));
    }
}

contract SphincsV2Harness is LeanSphincsV2 {
    function addressOf(uint256 layer, uint256 tree, uint256 tag, uint256 keypair, uint256 word2, uint256 word3)
        external
        pure
        returns (bytes32)
    {
        return Address.unwrap(encodeAddress(layer, tree, tag, keypair, word2, word3));
    }
}

contract PrimitiveTest is LeanXmss {
    bytes32 constant SEED = bytes32(uint256(0x0102030405060708090a0b0c0d0e0f10) << 128);
    bytes32 constant VALUE = bytes32(uint256(0x09090909090909090909090909090909) << 128);

    function testFePrimitivePreimages() external view {
        Address addr = encodeAddress(3, 5, 0x12, 0x89abcdef);
        require(Address.unwrap(addr) == bytes32(uint256(0xefcdab89120000a3) << 192), "XMSS address");
        LeafIndex leafIdx = LeafIndex.wrap(bytes4(0xefcdab89));
        require(leafIdx.toUint() == 0x89abcdef, "XMSS leaf index decode");
        require(leafIdx.toAddressBase() == (uint256(0xefcdab89) << 224), "XMSS leaf index base");

        bytes memory work = HashScratch.alloc(80);
        HashScratch.write(work, 0, SEED);
        HashScratch.write(work, 16, Address.unwrap(addr));
        HashScratch.write(work, 32, VALUE);
        Digest digest = Digest.wrap(HashScratch.keccak(work, 0, 48));
        require(
            Digest.unwrap(digest.truncate(16)) == bytes32(uint256(0xed20346467dae8ac42f128caa28a1253) << 128),
            "16-byte hash"
        );
        require(
            Digest.unwrap(digest.truncate(18)) == bytes32(uint256(0xed20346467dae8ac42f128caa28a1253fedd) << 112),
            "18-byte hash"
        );

        bytes memory input = abi.encode(uint256(VALUE) | (uint256(VALUE) >> 128));
        (bool valid, bytes32 leaf) = this.sampleWots(input, bytes32(uint256(0xd0) << 248));
        require(valid && leaf == bytes32(uint256(0x845a017a1f89c4c90a30d9cd6cbfedbf) << 128), "WOTS leaf");
        (valid,) = this.sampleWots(input, bytes32(uint256(0xc0) << 248));
        require(!valid, "WOTS digit sum");

        require(sampleSum(true, 0x0d) == 4 && sampleSum(true, 0xd0) == 0, "LSB-first WOTS digits");
        require(sampleSum(false, 0x0d) == 0, "MSB-first WOTS digits");
        require(HashSig.digitSum2(bytes32(type(uint256).max)) == 192, "SWAR 2-bit max sum");
        require(HashSig.digitSum2_18(bytes32(type(uint256).max)) == 216, "SWAR 18-byte 2-bit max sum");
        require(HashSig.digitSum4(bytes32(type(uint256).max)) == 540, "SWAR 4-bit max sum");
        require(HashSig.digitSum4_20(bytes32(type(uint256).max)) == 600, "SWAR 20-byte 4-bit max sum");

        bytes32 root = this.samplePath(abi.encode(uint256(VALUE) >> 128));
        require(root == bytes32(uint256(0xc638783a03069baf199ad544875427b8) << 128), "XMSS path root");
    }

    function testFeSphincsAddresses() external {
        SphincsV1Harness v1 = new SphincsV1Harness();
        require(
            v1.addressOf(2, 0x0123456789abcdef, 3, 4, 5, 6)
                == bytes32(uint256(0x00000002000000000123456789abcdef00000003000000040000000500000006)),
            "v1 address"
        );
        SphincsV2Harness v2 = new SphincsV2Harness();
        require(
            v2.addressOf(2, 0x0123456789abcdef, 3, 4, 5, 6)
                == bytes32(uint256(0x020123456789abcdef03000000040000000500000006) << 80),
            "v2 address"
        );
    }

    function sampleWots(bytes calldata input, bytes32 digest) external pure returns (bool, bytes32) {
        bytes memory scratch = HashScratch.alloc(96 + 64);
        HashScratch.write(scratch, 0, SEED);
        HashScratch.write(scratch, 96, SEED);
        HashScratch.write(scratch, 112, Address.unwrap(encodeAddress(2, 0, 0, 5)));
        uint256 chainAddrBase = (reverse32(5) << 224) | (uint256(TWEAK_CHAIN) << 192);
        (bool valid, Digest leaf) = _wotsLeaf(input, 0, digest, scratch, 96, 32, chainAddrBase, 16, 2, 2, 4, false);
        return (valid, Digest.unwrap(leaf.truncate(16)));
    }

    function samplePath(bytes calldata input) external pure returns (bytes32) {
        bytes memory scratch = HashScratch.alloc(64);
        HashScratch.write(scratch, 0, SEED);
        Digest root = _foldPath(input, 0, 16, scratch, 0, Digest.wrap(VALUE), 3, 2);
        return Digest.unwrap(root.truncate(16));
    }

    function sampleSum(bool leastFirst, uint256 byteValue) private pure returns (uint256) {
        bytes32 digest = bytes32(byteValue << 248);
        return HashSig.digit(digest, 2, leastFirst, 0) + HashSig.digit(digest, 2, leastFirst, 1);
    }
}
