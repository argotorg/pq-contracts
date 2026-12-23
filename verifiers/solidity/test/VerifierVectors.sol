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
        measure(deploySphincsV1(), vector(fixtureFunctions("sphincs_v1"), 0, false), "leanSPHINCS (pre-2026-12-11) gas");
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
        measure(deploySphincsV2(), vector(fixtureFunctions("sphincs_v2"), 0, false), "leanSPHINCS (EIP-8141) gas");
    }
}

abstract contract SphincsEip8141Vectors is VerifierVectors {
    uint256 private constant HEGOTA_VALID = 46;
    uint256 private constant HEGOTA_TOP_LEAF_3FFFF = 49;
    uint256 private constant HEGOTA_NONZERO_PADDING = 50;
    uint256 private constant HEGOTA_ROOT_BIT143 = 54;
    uint256 private constant PROTOCOL_INPUT_LENGTH = 5746;

    function deploySphincsEip8141() internal virtual returns (address);

    function protocolInput(Vector memory item) internal pure returns (bytes memory) {
        require(item.key.length == 36 && item.message.length == 36 && item.signature.length == 5646, "bad vector");
        bytes32 keyHash = keccak256(item.key);
        bytes32 msgWord;
        bytes memory msgBuf = item.message;
        assembly ("memory-safe") {
            msgWord := mload(add(msgBuf, 32))
        }
        return abi.encodePacked(keyHash, msgWord, item.key, item.signature);
    }

    function expectProtocol(address target, bytes memory input, bool expected, string memory label, uint256 index)
        internal
        view
    {
        uint256 freePointer;
        assembly ("memory-safe") {
            freePointer := mload(0x40)
        }
        bool ok;
        uint256 retSize;
        assembly ("memory-safe") {
            ok := staticcall(gas(), target, add(input, 32), mload(input), 0, 0)
            retSize := returndatasize()
            mstore(0x40, freePointer)
        }
        if (ok != expected || retSize != 0) {
            revert UnexpectedVerification(label, index, expected);
        }
    }

    function testSphincsEip8141Valid() public {
        address target = deploySphincsEip8141();
        string[] memory fixtures = fixtureFunctions("sphincs_v2");
        for (uint256 i = HEGOTA_VALID; i <= HEGOTA_TOP_LEAF_3FFFF; ++i) {
            Vector memory item = vector(fixtures, i, false);
            require(item.accepted, "expected valid hegota vector");
            expectProtocol(target, protocolInput(item), true, "eip8141 valid", i);
        }
    }

    function testSphincsEip8141WrongKeyHash() public {
        address target = deploySphincsEip8141();
        Vector memory item = vector(fixtureFunctions("sphincs_v2"), HEGOTA_VALID, false);
        bytes memory validInput = protocolInput(item);

        // Flip top byte and low byte of key hash.
        validInput[0] ^= 0x01;
        expectProtocol(target, validInput, false, "eip8141 key top byte", 0);
        validInput[0] ^= 0x01;
        validInput[31] ^= 0x01;
        expectProtocol(target, validInput, false, "eip8141 key low byte", 31);
        validInput[31] ^= 0x01;

        // Low 20 bytes left-padded as an Ethereum address.
        bytes memory addrKey = protocolInput(item);
        for (uint256 i; i < 12; ++i) {
            addrKey[i] = 0;
        }
        expectProtocol(target, addrKey, false, "eip8141 address as key", 0);

        // First 32 bytes of pk placed in key slot.
        bytes memory pkPrefixKey = protocolInput(item);
        for (uint256 i; i < 32; ++i) {
            pkPrefixKey[i] = item.key[i];
        }
        expectProtocol(target, pkPrefixKey, false, "eip8141 pk prefix as key", 0);

        // Another valid key hash with original pk and signature.
        Vector memory other = vector(fixtureFunctions("sphincs_v2"), HEGOTA_TOP_LEAF_3FFFF, false);
        bytes32 otherHash = keccak256(other.key);
        bytes memory wrongHash = protocolInput(item);
        assembly ("memory-safe") {
            mstore(add(wrongHash, 32), otherHash)
        }
        expectProtocol(target, wrongHash, false, "eip8141 other key hash", 0);
    }

    function testSphincsEip8141WrongLength() public {
        address target = deploySphincsEip8141();
        Vector memory item = vector(fixtureFunctions("sphincs_v2"), HEGOTA_VALID, false);
        bytes memory validInput = protocolInput(item);
        require(validInput.length == PROTOCOL_INPUT_LENGTH, "wrong protocol input length");

        expectProtocol(target, new bytes(0), false, "eip8141 empty", 0);
        expectProtocol(target, sliceCopy(validInput, 64), false, "eip8141 claim only", 64);
        expectProtocol(target, sliceCopy(validInput, 100), false, "eip8141 no sig", 100);
        // Signature without pk: key || msg || signature (5,710 bytes).
        bytes memory sigAlone = abi.encodePacked(sliceCopy(validInput, 64), item.signature);
        expectProtocol(target, sigAlone, false, "eip8141 signature alone", sigAlone.length);
        // One byte short (5,745) and one byte long (5,747).
        expectProtocol(target, sliceCopy(validInput, PROTOCOL_INPUT_LENGTH - 1), false, "eip8141 short", 5745);
        expectProtocol(target, bytes.concat(validInput, hex"00"), false, "eip8141 long", 5747);
    }

    function testSphincsEip8141PublicKeyAfterSignature() public {
        address target = deploySphincsEip8141();
        Vector memory item = vector(fixtureFunctions("sphincs_v2"), HEGOTA_VALID, false);
        bytes32 keyHash = keccak256(item.key);
        bytes32 msgWord;
        bytes memory msgBuf = item.message;
        assembly ("memory-safe") {
            msgWord := mload(add(msgBuf, 32))
        }
        // key (32 B) || msg (32 B) || signature (5,646 B) || pk (36 B) = 5,746 bytes.
        bytes memory pkLast = abi.encodePacked(keyHash, msgWord, item.signature, item.key);
        require(pkLast.length == PROTOCOL_INPUT_LENGTH, "wrong pkLast length");
        expectProtocol(target, pkLast, false, "eip8141 pk after signature", 0);
    }

    function testSphincsEip8141CorruptedSignatureAndPadding() public {
        address target = deploySphincsEip8141();
        string[] memory fixtures = fixtureFunctions("sphincs_v2");
        Vector memory item = vector(fixtures, HEGOTA_VALID, false);
        bytes memory input = protocolInput(item);

        // Corrupt randomizer, FORS secret, FORS path, layer counters, chains, paths, last byte.
        uint256[10] memory offsets =
            [uint256(100), 118, 3285, 3289, 3937, 4027, 4031, 4773, 5421, PROTOCOL_INPUT_LENGTH - 1];
        for (uint256 i; i < offsets.length; ++i) {
            uint256 pos = offsets[i];
            input[pos] ^= 0x01;
            expectProtocol(target, input, false, "eip8141 corrupted sig", pos);
            input[pos] ^= 0x01;
        }

        // Wrong message byte.
        input[32] ^= 0x01;
        expectProtocol(target, input, false, "eip8141 wrong msg", 32);
        input[32] ^= 0x01;

        // All-zero and all-0xff signatures with matching key hash.
        bytes memory zeroSig = protocolInput(item);
        for (uint256 i = 100; i < PROTOCOL_INPUT_LENGTH; ++i) {
            zeroSig[i] = 0x00;
        }
        expectProtocol(target, zeroSig, false, "eip8141 zero sig", 0);

        bytes memory maxSig = protocolInput(item);
        for (uint256 i = 100; i < PROTOCOL_INPUT_LENGTH; ++i) {
            maxSig[i] = 0xff;
        }
        expectProtocol(target, maxSig, false, "eip8141 max sig", 0);

        // Replay hegota-devnet v0.1.0 negative fixtures: nonzero padding, zeros before msg, forged sums, root bit 143.
        for (uint256 i = HEGOTA_NONZERO_PADDING; i <= HEGOTA_ROOT_BIT143; ++i) {
            Vector memory bad = vector(fixtures, i, false);
            require(!bad.accepted, "expected invalid hegota vector");
            expectProtocol(target, protocolInput(bad), false, "eip8141 invalid fixture", i);
        }
    }

    function testSphincsEip8141Gas() public {
        address target = deploySphincsEip8141();
        require(target.code.length != 0, "verifier has no code");
        string[] memory fixtures = fixtureFunctions("sphincs_v2");
        uint256 peak;
        for (uint256 i = HEGOTA_VALID; i <= HEGOTA_TOP_LEAF_3FFFF; ++i) {
            uint256 used = protocolGas(target, protocolInput(vector(fixtures, i, false)));
            if (i == HEGOTA_VALID) emit log_named_uint("leanSPHINCS (EIP-8141 protocol verifier) gas", used);
            if (used > peak) peak = used;
        }
        emit log_named_uint("leanSPHINCS peak gas across valid protocol fixtures", peak);
    }

    function protocolGas(address target, bytes memory input) private view returns (uint256 used) {
        bool ok;
        uint256 retSize;
        assembly ("memory-safe") {
            let start := gas()
            ok := staticcall(gas(), target, add(input, 32), mload(input), 0, 0)
            used := sub(start, gas())
            retSize := returndatasize()
        }
        require(ok && retSize == 0, "protocol gas sample did not verify");
    }

    function sliceCopy(bytes memory value, uint256 length) private pure returns (bytes memory result) {
        result = new bytes(length);
        assembly ("memory-safe") {
            mcopy(add(result, 32), add(value, 32), length)
        }
    }
}

abstract contract Sphincs160Vectors is VerifierVectors {
    uint256 internal constant SPHINCS160_CASES = 50;

    function deploySphincs160() internal virtual returns (address);

    function testSphincs160KnownAnswers() public {
        string[] memory fixtures = fixtureFunctions("sphincs_160");
        // The split also includes the file header and the final case selector.
        require(fixtures.length == SPHINCS160_CASES + 2, "unexpected sphincs-160 fixture count");
        require(replay(deploySphincs160(), fixtures, SPHINCS160_CASES, false) == 16, "wrong acceptance count");
    }

    function testSphincs160Mutations0() public {
        mutations(0);
    }

    function testSphincs160Mutations1() public {
        mutations(1);
    }

    function testSphincs160Mutations2() public {
        mutations(2);
    }

    function testSphincs160Mutations3() public {
        mutations(3);
    }

    function mutations(uint256 index) private {
        address target = deploySphincs160();
        Vector memory item = vector(fixtureFunctions("sphincs_160"), index, false);
        item.accepted = false;
        flipAllBits(target, item, item.key, "sphincs160 key");
        flipAllBits(target, item, item.message, "sphincs160 message");
        for (uint256 i; i < item.signature.length; ++i) {
            rejectFlip(target, item, item.signature, i, i % 8, "sphincs160 signature");
        }

        uint256[3] memory heights = [uint256(5), 5, 20];
        uint256 offset = 20 * (1 + 17 * (1 + 10));
        for (uint256 layer; layer < heights.length; ++layer) {
            for (uint256 i; i < 4; ++i) {
                for (uint256 bit; bit < 8; ++bit) {
                    rejectFlip(target, item, item.signature, offset + i, bit, "sphincs160 counter");
                }
            }
            offset += 4 + (40 + heights[layer]) * 20;
        }
        require(offset == item.signature.length, "wrong sphincs160 mutation coverage");
        badLengths(target, item, true);
    }

    function testSphincs160LeanMutations() public {
        address target = deploySphincs160();
        string[] memory fixtures = fixtureFunctions("sphincs_160");
        Vector memory standard = vector(fixtures, 37, false);
        bytes memory reversed = new bytes(standard.message.length);
        for (uint256 i; i < reversed.length; ++i) {
            reversed[i] = standard.message[reversed.length - 1 - i];
        }
        expect(target, Vector(standard.key, reversed, standard.signature, false), "sphincs160 reversed message", 37);
        standard.accepted = false;
        rejectFlip(target, standard, standard.signature, standard.signature.length - 1, 0, "sphincs160 last path byte");
        badLengths(target, vector(fixtures, 38, false), true);
    }

    function testSphincs160Gas() public {
        measure(deploySphincs160(), vector(fixtureFunctions("sphincs_160"), 0, false), "leanSPHINCS (sphincs-160) gas");
    }
}

abstract contract Sphincs160Eip8141Vectors is VerifierVectors {
    uint256 private constant EIP8141_VALID = 41;
    uint256 private constant EIP8141_TOP_LEAF_FFFFF = 44;
    uint256 private constant EIP8141_NONZERO_PADDING = 45;
    uint256 private constant EIP8141_ROOT_BIT159 = 49;
    uint256 private constant PROTOCOL_INPUT_LENGTH = 6876;

    function deploySphincs160Eip8141() internal virtual returns (address);

    function protocolInput(Vector memory item) internal pure returns (bytes memory) {
        require(item.key.length == 40 && item.message.length == 40 && item.signature.length == 6772, "bad vector");
        bytes32 keyHash = keccak256(item.key);
        bytes32 msgWord;
        bytes memory msgBuf = item.message;
        assembly ("memory-safe") {
            msgWord := mload(add(msgBuf, 32))
        }
        return abi.encodePacked(keyHash, msgWord, item.key, item.signature);
    }

    function expectProtocol(address target, bytes memory input, bool expected, string memory label, uint256 index)
        internal
        view
    {
        uint256 freePointer;
        assembly ("memory-safe") {
            freePointer := mload(0x40)
        }
        bool ok;
        uint256 retSize;
        assembly ("memory-safe") {
            ok := staticcall(gas(), target, add(input, 32), mload(input), 0, 0)
            retSize := returndatasize()
            mstore(0x40, freePointer)
        }
        if (ok != expected || retSize != 0) {
            revert UnexpectedVerification(label, index, expected);
        }
    }

    function testSphincs160Eip8141Valid() public {
        address target = deploySphincs160Eip8141();
        string[] memory fixtures = fixtureFunctions("sphincs_160");
        for (uint256 i = EIP8141_VALID; i <= EIP8141_TOP_LEAF_FFFFF; ++i) {
            Vector memory item = vector(fixtures, i, false);
            require(item.accepted, "expected valid sphincs160 eip8141 vector");
            expectProtocol(target, protocolInput(item), true, "eip8141-160 valid", i);
        }
    }

    function testSphincs160Eip8141WrongKeyHash() public {
        address target = deploySphincs160Eip8141();
        Vector memory item = vector(fixtureFunctions("sphincs_160"), EIP8141_VALID, false);
        bytes memory validInput = protocolInput(item);

        validInput[0] ^= 0x01;
        expectProtocol(target, validInput, false, "eip8141-160 key top byte", 0);
        validInput[0] ^= 0x01;
        validInput[31] ^= 0x01;
        expectProtocol(target, validInput, false, "eip8141-160 key low byte", 31);
        validInput[31] ^= 0x01;

        bytes memory addrKey = protocolInput(item);
        for (uint256 i; i < 12; ++i) {
            addrKey[i] = 0;
        }
        expectProtocol(target, addrKey, false, "eip8141-160 address as key", 0);

        bytes memory pkPrefixKey = protocolInput(item);
        for (uint256 i; i < 32; ++i) {
            pkPrefixKey[i] = item.key[i];
        }
        expectProtocol(target, pkPrefixKey, false, "eip8141-160 pk prefix as key", 0);

        Vector memory other = vector(fixtureFunctions("sphincs_160"), EIP8141_TOP_LEAF_FFFFF, false);
        bytes32 otherHash = keccak256(other.key);
        bytes memory wrongHash = protocolInput(item);
        assembly ("memory-safe") {
            mstore(add(wrongHash, 32), otherHash)
        }
        expectProtocol(target, wrongHash, false, "eip8141-160 other key hash", 0);
    }

    function testSphincs160Eip8141WrongLength() public {
        address target = deploySphincs160Eip8141();
        Vector memory item = vector(fixtureFunctions("sphincs_160"), EIP8141_VALID, false);
        bytes memory validInput = protocolInput(item);
        require(validInput.length == PROTOCOL_INPUT_LENGTH, "wrong protocol input length");

        expectProtocol(target, new bytes(0), false, "eip8141-160 empty", 0);
        expectProtocol(target, sliceCopy(validInput, 64), false, "eip8141-160 claim only", 64);
        expectProtocol(target, sliceCopy(validInput, 104), false, "eip8141-160 no sig", 104);
        bytes memory sigAlone = abi.encodePacked(sliceCopy(validInput, 64), item.signature);
        expectProtocol(target, sigAlone, false, "eip8141-160 signature alone", sigAlone.length);
        expectProtocol(target, sliceCopy(validInput, PROTOCOL_INPUT_LENGTH - 1), false, "eip8141-160 short", 6875);
        expectProtocol(target, bytes.concat(validInput, hex"00"), false, "eip8141-160 long", 6877);
    }

    function testSphincs160Eip8141PublicKeyAfterSignature() public {
        address target = deploySphincs160Eip8141();
        Vector memory item = vector(fixtureFunctions("sphincs_160"), EIP8141_VALID, false);
        bytes32 keyHash = keccak256(item.key);
        bytes32 msgWord;
        bytes memory msgBuf = item.message;
        assembly ("memory-safe") {
            msgWord := mload(add(msgBuf, 32))
        }
        bytes memory pkLast = abi.encodePacked(keyHash, msgWord, item.signature, item.key);
        require(pkLast.length == PROTOCOL_INPUT_LENGTH, "wrong pkLast length");
        expectProtocol(target, pkLast, false, "eip8141-160 pk after signature", 0);
    }

    function testSphincs160Eip8141CorruptedSignatureAndPadding() public {
        address target = deploySphincs160Eip8141();
        string[] memory fixtures = fixtureFunctions("sphincs_160");
        Vector memory item = vector(fixtures, EIP8141_VALID, false);
        bytes memory input = protocolInput(item);

        uint256[10] memory offsets =
            [uint256(104), 124, 3863, 3864, 4667, 4767, 4768, 5671, 5672, PROTOCOL_INPUT_LENGTH - 1];
        for (uint256 i; i < offsets.length; ++i) {
            uint256 pos = offsets[i];
            input[pos] ^= 0x01;
            expectProtocol(target, input, false, "eip8141-160 corrupted sig", pos);
            input[pos] ^= 0x01;
        }

        input[32] ^= 0x01;
        expectProtocol(target, input, false, "eip8141-160 wrong msg", 32);
        input[32] ^= 0x01;

        bytes memory zeroSig = protocolInput(item);
        for (uint256 i = 104; i < PROTOCOL_INPUT_LENGTH; ++i) {
            zeroSig[i] = 0x00;
        }
        expectProtocol(target, zeroSig, false, "eip8141-160 zero sig", 0);

        bytes memory maxSig = protocolInput(item);
        for (uint256 i = 104; i < PROTOCOL_INPUT_LENGTH; ++i) {
            maxSig[i] = 0xff;
        }
        expectProtocol(target, maxSig, false, "eip8141-160 max sig", 0);

        for (uint256 i = EIP8141_NONZERO_PADDING; i <= EIP8141_ROOT_BIT159; ++i) {
            Vector memory bad = vector(fixtures, i, false);
            require(!bad.accepted, "expected invalid sphincs160 eip8141 vector");
            expectProtocol(target, protocolInput(bad), false, "eip8141-160 invalid fixture", i);
        }
    }

    function testSphincs160Eip8141Gas() public {
        address target = deploySphincs160Eip8141();
        require(target.code.length != 0, "verifier has no code");
        bytes memory input = protocolInput(vector(fixtureFunctions("sphincs_160"), EIP8141_VALID, false));
        uint256 used;
        bool ok;
        uint256 retSize;
        assembly ("memory-safe") {
            let start := gas()
            ok := staticcall(gas(), target, add(input, 32), mload(input), 0, 0)
            used := sub(start, gas())
            retSize := returndatasize()
        }
        require(ok && retSize == 0, "protocol gas sample did not verify");
        emit log_named_uint("leanSPHINCS (sphincs-160, EIP-8141 protocol verifier) gas", used);
    }

    function sliceCopy(bytes memory value, uint256 length) private pure returns (bytes memory result) {
        result = new bytes(length);
        assembly ("memory-safe") {
            mcopy(add(result, 32), add(value, 32), length)
        }
    }
}
