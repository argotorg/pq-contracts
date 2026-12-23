// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.24;

import {Digest, Address, HashScratch, HashSig} from "../src/HashSig.sol";
import {LeanSphincs160} from "../src/LeanSphincs.sol";

contract Sphincs160Harness is LeanSphincs160 {
    function addressOf(uint256 layer, uint256 tree, uint256 tag, uint256 keypair, uint256 word2, uint256 word3)
        external
        pure
        returns (bytes32)
    {
        return Address.unwrap(encodeAddress(layer, tree, tag, keypair, word2, word3));
    }
}

contract PrimitiveTest {
    bytes32 constant SEED = bytes32(uint256(0x0102030405060708090a0b0c0d0e0f10) << 128);
    bytes32 constant VALUE = bytes32(uint256(0x09090909090909090909090909090909) << 128);

    function testFePrimitivePreimages() external pure {
        bytes memory work = HashScratch.alloc(80);
        HashScratch.write(work, 0, SEED);
        HashScratch.write(work, 16, bytes32(uint256(0xefcdab89120000a3) << 192));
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

        require(sampleSum(true, 0x0d) == 4 && sampleSum(true, 0xd0) == 0, "LSB-first WOTS digits");
        require(sampleSum(false, 0x0d) == 0, "MSB-first WOTS digits");
        require(HashSig.digitSum2(bytes32(type(uint256).max)) == 192, "SWAR 2-bit max sum");
        require(HashSig.digitSum2_18(bytes32(type(uint256).max)) == 216, "SWAR 18-byte 2-bit max sum");
        require(HashSig.digitSum4(bytes32(type(uint256).max)) == 540, "SWAR 4-bit max sum");
        require(HashSig.digitSum4_20(bytes32(type(uint256).max)) == 600, "SWAR 20-byte 4-bit max sum");
    }

    function testFeSphincs160Address() external {
        Sphincs160Harness s160 = new Sphincs160Harness();
        require(
            s160.addressOf(2, 0x0123456789abcdef, 3, 4, 5, 6)
                == bytes32(uint256(0x020123456789abcdef03000000040000000500000006) << 80),
            "sphincs-160 address"
        );
    }

    function sampleSum(bool leastFirst, uint256 byteValue) private pure returns (uint256) {
        bytes32 digest = bytes32(byteValue << 248);
        return HashSig.digit(digest, 2, leastFirst, 0) + HashSig.digit(digest, 2, leastFirst, 1);
    }
}
