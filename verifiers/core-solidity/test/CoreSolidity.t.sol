// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.24;

import {Vm, Sphincs160Vectors, Sphincs160Eip8141Vectors} from "verifier-tests/VerifierVectors.sol";
import {Xmss160Vectors} from "verifier-tests/Xmss160Vectors.sol";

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

contract YulXmss160Test is Xmss160Vectors {
    function deployXmss160() internal override returns (address) {
        return CoreSolidity.deploy(vm, "yul", "LeanXmss160");
    }
}

contract SonatinaXmss160Test is Xmss160Vectors {
    function deployXmss160() internal override returns (address) {
        return CoreSolidity.deploy(vm, "sonatina", "LeanXmss160");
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
