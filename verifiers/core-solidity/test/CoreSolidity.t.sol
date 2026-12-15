// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.24;

import {
    Vm,
    XmssVectors,
    Xmss144Vectors,
    SphincsV1Vectors,
    SphincsV2Vectors,
    SphincsEip8141Vectors,
    Sphincs160Vectors,
    Sphincs160Eip8141Vectors
} from "verifier-tests/VerifierVectors.sol";

library CoreSolidity {
    function deploy(Vm vm, string memory backend, string memory name) internal returns (address target) {
        string memory path = string.concat("out/bytecode/", backend, "/", name, ".hex");
        bytes memory creation = vm.parseBytes(vm.readFile(path));
        assembly ("memory-safe") {
            target := create(0, add(creation, 32), mload(creation))
        }
        require(target.code.length != 0, "Core Solidity deployment failed");
    }
}

contract YulXmssTest is XmssVectors {
    function deployXmss() internal override returns (address) {
        return CoreSolidity.deploy(vm, "yul", "LeanXmss");
    }
}

contract YulXmss144Test is Xmss144Vectors {
    function deployXmss144() internal override returns (address) {
        return CoreSolidity.deploy(vm, "yul", "LeanXmss144");
    }
}

contract YulSphincsV1Test is SphincsV1Vectors {
    function deploySphincsV1() internal override returns (address) {
        return CoreSolidity.deploy(vm, "yul", "LeanSphincsV1");
    }
}

contract YulSphincsV2Test is SphincsV2Vectors {
    function deploySphincsV2() internal override returns (address) {
        return CoreSolidity.deploy(vm, "yul", "LeanSphincsV2");
    }
}

contract YulSphincsEip8141Test is SphincsEip8141Vectors {
    function deploySphincsEip8141() internal override returns (address) {
        return CoreSolidity.deploy(vm, "yul", "LeanSphincsEip8141");
    }
}

contract YulSphincs160Test is Sphincs160Vectors {
    function deploySphincs160() internal override returns (address) {
        return CoreSolidity.deploy(vm, "yul", "LeanSphincs160");
    }
}

contract YulSphincs160Eip8141Test is Sphincs160Eip8141Vectors {
    function deploySphincs160Eip8141() internal override returns (address) {
        return CoreSolidity.deploy(vm, "yul", "LeanSphincs160Eip8141");
    }
}

contract SonatinaXmssTest is XmssVectors {
    function deployXmss() internal override returns (address) {
        return CoreSolidity.deploy(vm, "sonatina", "LeanXmss");
    }
}

contract SonatinaXmss144Test is Xmss144Vectors {
    function deployXmss144() internal override returns (address) {
        return CoreSolidity.deploy(vm, "sonatina", "LeanXmss144");
    }
}

contract SonatinaSphincsV1Test is SphincsV1Vectors {
    function deploySphincsV1() internal override returns (address) {
        return CoreSolidity.deploy(vm, "sonatina", "LeanSphincsV1");
    }
}

contract SonatinaSphincsV2Test is SphincsV2Vectors {
    function deploySphincsV2() internal override returns (address) {
        return CoreSolidity.deploy(vm, "sonatina", "LeanSphincsV2");
    }
}

contract SonatinaSphincsEip8141Test is SphincsEip8141Vectors {
    function deploySphincsEip8141() internal override returns (address) {
        return CoreSolidity.deploy(vm, "sonatina", "LeanSphincsEip8141");
    }
}

contract SonatinaSphincs160Test is Sphincs160Vectors {
    function deploySphincs160() internal override returns (address) {
        return CoreSolidity.deploy(vm, "sonatina", "LeanSphincs160");
    }
}

contract SonatinaSphincs160Eip8141Test is Sphincs160Eip8141Vectors {
    function deploySphincs160Eip8141() internal override returns (address) {
        return CoreSolidity.deploy(vm, "sonatina", "LeanSphincs160Eip8141");
    }
}

interface CorePrimitiveChecks {
    function checkPreimages() external view returns (bool);
    function checkAddresses() external view returns (bool);
}

contract CorePrimitiveTest {
    Vm private constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    function testYulFePrimitives() external {
        check("yul");
    }

    function testSonatinaFePrimitives() external {
        check("sonatina");
    }

    function check(string memory backend) private {
        CorePrimitiveChecks target = CorePrimitiveChecks(CoreSolidity.deploy(vm, backend, "PrimitiveChecks"));
        require(target.checkPreimages(), "Core Solidity preimage checks");
        require(target.checkAddresses(), "Core Solidity address checks");
    }
}
