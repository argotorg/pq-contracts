// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.24;

interface Vm {
    function readFile(string calldata path) external view returns (string memory);
    function split(string calldata input, string calldata delimiter) external pure returns (string[] memory);
    function parseBytes(string calldata input) external pure returns (bytes memory);
}

interface Verifier {
    function verify(bytes calldata key, bytes calldata message, bytes calldata signature) external view returns (bool);
}

abstract contract VerifierVectors {
    Vm internal constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    event log_named_uint(string key, uint256 val);

    struct Vector {
        bytes key;
        bytes message;
        bytes signature;
        bool accepted;
    }

    // The Fe generators write the fixture functions in order of their first
    // use. Parse the three decode_hex literals so there is one fixture source.
    function fixtureFunctions(string memory file) internal view returns (string[] memory) {
        return vm.split(vm.readFile(string.concat("../fe/src/", file, "_vectors.fe")), "fn ");
    }

    function vector(string[] memory fixtures, uint256 index, bool xmss) internal pure returns (Vector memory) {
        string[] memory fields = vm.split(fixtures[index + 1], '"');
        require(fields.length == 7, "malformed Fe fixture");
        bool accepted = xmss ? index == 0 : vm.split(fields[6], "true)").length == 2;
        return Vector(hexBytes(fields[1]), hexBytes(fields[3]), hexBytes(fields[5]), accepted);
    }

    function hexBytes(string memory encoded) private pure returns (bytes memory) {
        bytes memory raw = bytes(encoded);
        if (raw.length >= 2 && raw[0] == "0" && raw[1] == "x") return vm.parseBytes(encoded);
        return vm.parseBytes(string.concat("0x", encoded));
    }

    function verifyCall(Vector memory item) internal pure virtual returns (bytes memory) {
        return abi.encodeCall(Verifier.verify, (item.key, item.message, item.signature));
    }

    function expect(address target, Vector memory item, string memory label, uint256 index) internal view {
        uint256 freePointer;
        assembly ("memory-safe") {
            freePointer := mload(0x40)
        }
        bytes memory input = verifyCall(item);
        bool expected = item.accepted;
        bool matches;
        assembly ("memory-safe") {
            let ok := staticcall(gas(), target, add(input, 32), mload(input), 0, 32)
            matches := and(and(ok, eq(returndatasize(), 32)), eq(mload(0), expected))
            // Each mutation call uses the same temporary memory for its encoding.
            mstore(0x40, freePointer)
        }
        if (!matches) {
            revert UnexpectedVerification(label, index, item.accepted);
        }
    }

    error UnexpectedVerification(string label, uint256 index, bool expected);

    function measure(address target, Vector memory item, string memory label) internal {
        bytes memory input = verifyCall(item);
        require(target.code.length != 0, "verifier has no code");
        uint256 used;
        bool accepted;
        assembly ("memory-safe") {
            let start := gas()
            let ok := staticcall(gas(), target, add(input, 32), mload(input), 0, 32)
            used := sub(start, gas())
            accepted := and(and(ok, eq(returndatasize(), 32)), eq(mload(0), 1))
        }
        require(accepted, "gas sample did not verify");
        emit log_named_uint(label, used);
    }

    function replay(address target, string[] memory fixtures, uint256 count, bool xmss)
        internal
        view
        returns (uint256 accepted)
    {
        for (uint256 i; i < count; ++i) {
            Vector memory item = vector(fixtures, i, xmss);
            expect(target, item, "known answer", i);
            if (item.accepted) ++accepted;
        }
    }

    function rejectFlip(
        address target,
        Vector memory item,
        bytes memory field,
        uint256 offset,
        uint256 bit,
        string memory label
    ) internal view {
        bytes1 change = bytes1(uint8(1 << bit));
        field[offset] ^= change;
        expect(target, item, label, offset * 8 + bit);
        field[offset] ^= change;
    }

    function flipAllBits(address target, Vector memory item, bytes memory field, string memory label) internal view {
        for (uint256 i; i < field.length; ++i) {
            for (uint256 bit; bit < 8; ++bit) {
                rejectFlip(target, item, field, i, bit, label);
            }
        }
    }

    function badLengths(address target, Vector memory item, bool longSignature) internal view virtual {
        expect(
            target, Vector(resize(item.key, item.key.length - 1), item.message, item.signature, false), "short key", 0
        );
        expect(
            target,
            Vector(item.key, resize(item.message, item.message.length - 1), item.signature, false),
            "short message",
            0
        );
        signatureLengths(target, item, longSignature);
    }

    function signatureLengths(address target, Vector memory item, bool longSignature) internal view {
        expect(
            target,
            Vector(item.key, item.message, resize(item.signature, item.signature.length - 1), false),
            "short signature",
            0
        );
        if (longSignature) {
            expect(
                target,
                Vector(item.key, item.message, resize(item.signature, item.signature.length + 1), false),
                "long signature",
                0
            );
        }
    }

    function resize(bytes memory value, uint256 length) private pure returns (bytes memory result) {
        result = new bytes(length);
        uint256 copyLength = length < value.length ? length : value.length;
        assembly ("memory-safe") {
            mcopy(add(result, 32), add(value, 32), copyLength)
        }
    }
}

abstract contract XmssVectors is VerifierVectors {
    function deployXmss() internal virtual returns (address);

    function testXmssKnownAnswers() public {
        address target = deployXmss();
        string[] memory fixtures = fixtureFunctions("xmss");
        require(fixtures.length == 14, "unexpected XMSS fixture count");
        require(replay(target, fixtures, 12, true) == 1, "wrong acceptance count");
        badLengths(target, vector(fixtures, 0, true), false);
    }

    function testXmssGas() public {
        measure(deployXmss(), vector(fixtureFunctions("xmss"), 0, true), "leanXMSS gas");
    }
}

abstract contract Xmss144Vectors is VerifierVectors {
    function deployXmss144() internal virtual returns (address);

    function testXmss144KnownAnswers() public {
        address target = deployXmss144();
        string[] memory fixtures = fixtureFunctions("xmss_144");
        require(fixtures.length == 25, "unexpected XMSS 144-bit fixture count");
        require(replay(target, fixtures, 23, false) == 6, "wrong acceptance count");
        badLengths(target, vector(fixtures, 0, false), true);
    }

    function testXmss144Mutations() public {
        address target = deployXmss144();
        Vector memory item = vector(fixtureFunctions("xmss_144"), 0, false);
        item.accepted = false;
        flipAllBits(target, item, item.key, "xmss144 key");
        flipAllBits(target, item, item.message, "xmss144 message");
        for (uint256 i; i < 4; ++i) {
            for (uint256 bit; bit < 8; ++bit) {
                rejectFlip(target, item, item.signature, i, bit, "xmss144 leaf index");
            }
        }
        for (uint256 i; i < item.signature.length; ++i) {
            rejectFlip(target, item, item.signature, i, i % 8, "xmss144 signature");
        }
        badLengths(target, item, true);
    }

    function testXmss144Gas() public {
        measure(deployXmss144(), vector(fixtureFunctions("xmss_144"), 0, false), "leanXMSS 144-bit gas");
    }
}

abstract contract SphincsV1Vectors is VerifierVectors {
    function deploySphincsV1() internal virtual returns (address);

    function testSphincsV1KnownAnswers() public {
        string[] memory fixtures = fixtureFunctions("sphincs_v1");
        require(fixtures.length == 28, "unexpected v1 fixture count");
        address target = deploySphincsV1();
        require(replay(target, fixtures, 26, false) == 3, "wrong acceptance count");
        // Fe reuses the fixed known answer as the upstream verify_valid case.
        Vector memory repeated = vector(fixtures, 0, false);
        require(repeated.accepted, "wrong expectation for repeated known answer");
        expect(target, repeated, "v1 repeated known answer", 19);
    }

    function testSphincsV1FieldMutations() public {
        address target = deploySphincsV1();
        Vector memory item = vector(fixtureFunctions("sphincs_v1"), 0, false);
        item.accepted = false;
        uint256 width = 16;
        uint256 offset = width * (1 + 24 * (1 + 10));
        uint256 count = offset / width;
        for (uint256 field; field < count; ++field) {
            rejectFlip(target, item, item.signature, field * width, 0, "v1 FORS and randomizer");
        }
        uint256[3] memory heights = [uint256(8), 8, 10];
        for (uint256 layer; layer < heights.length; ++layer) {
            for (uint256 i; i < 4; ++i) {
                rejectFlip(target, item, item.signature, offset + i, 0, "v1 counter");
            }
            offset += 4;
            uint256 nodes = 64 + heights[layer];
            for (uint256 field; field < nodes; ++field) {
                rejectFlip(target, item, item.signature, offset + field * width, 0, "v1 WOTS and path");
            }
            offset += nodes * width;
            count += 4 + nodes;
        }
        require(count == 495 && offset == item.signature.length, "wrong v1 mutation coverage");
    }

    function testSphincsV1Gas() public {
        measure(deploySphincsV1(), vector(fixtureFunctions("sphincs_v1"), 0, false), "leanSPHINCS EIP-8141 gas");
    }
}

abstract contract SphincsV2Vectors is VerifierVectors {
    function deploySphincsV2() internal virtual returns (address);

    function testSphincsV2KnownAnswers() public {
        string[] memory fixtures = fixtureFunctions("sphincs_v2");
        require(fixtures.length == 57, "unexpected v2 fixture count");
        require(replay(deploySphincsV2(), fixtures, 55, false) == 17, "wrong acceptance count");
    }

    function testSphincsV2Mutations0() public {
        mutations(0);
    }

    function testSphincsV2Mutations1() public {
        mutations(1);
    }

    function testSphincsV2Mutations2() public {
        mutations(2);
    }

    function testSphincsV2Mutations3() public {
        mutations(3);
    }

    function mutations(uint256 index) private {
        address target = deploySphincsV2();
        Vector memory item = vector(fixtureFunctions("sphincs_v2"), index, false);
        item.accepted = false;
        flipAllBits(target, item, item.key, "v2 key");
        flipAllBits(target, item, item.message, "v2 message");
        for (uint256 i; i < item.signature.length; ++i) {
            rejectFlip(target, item, item.signature, i, i % 8, "v2 signature");
        }

        uint256[3] memory heights = [uint256(5), 5, 18];
        uint256 offset = 18 * (1 + 16 * (1 + 10));
        for (uint256 layer; layer < heights.length; ++layer) {
            for (uint256 i; i < 4; ++i) {
                for (uint256 bit; bit < 8; ++bit) {
                    rejectFlip(target, item, item.signature, offset + i, bit, "v2 counter");
                }
            }
            offset += 4 + (36 + heights[layer]) * 18;
        }
        require(offset == item.signature.length, "wrong v2 mutation coverage");
        badLengths(target, item, true);
    }

    function testSphincsV2LeanMutations() public {
        address target = deploySphincsV2();
        string[] memory fixtures = fixtureFunctions("sphincs_v2");
        Vector memory standard = vector(fixtures, 35, false);
        bytes memory reversed = new bytes(standard.message.length);
        for (uint256 i; i < reversed.length; ++i) {
            reversed[i] = standard.message[reversed.length - 1 - i];
        }
        expect(target, Vector(standard.key, reversed, standard.signature, false), "v2 reversed message", 35);
        standard.accepted = false;
        rejectFlip(target, standard, standard.signature, standard.signature.length - 1, 0, "v2 last path byte");
        badLengths(target, vector(fixtures, 36, false), true);
    }

    function testSphincsV2Gas() public {
        measure(deploySphincsV2(), vector(fixtureFunctions("sphincs_v2"), 0, false), "leanSPHINCS newer design gas");
    }
}
