// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.24;

import {CoreSolidity} from "./CoreSolidity.t.sol";
import {XmssVectors, SphincsV1Vectors, SphincsV2Vectors} from "verifier-tests/VerifierVectors.sol";

contract FeXmssTest is XmssVectors {
    function deployXmss() internal override returns (address) {
        return CoreSolidity.deploy(vm, "fe", "LeanXmssBytesVerifier");
    }
}

contract FeSphincsV1Test is SphincsV1Vectors {
    function deploySphincsV1() internal override returns (address) {
        return CoreSolidity.deploy(vm, "fe", "LeanSphincsV1BytesVerifier");
    }
}

contract FeSphincsV2Test is SphincsV2Vectors {
    function deploySphincsV2() internal override returns (address) {
        return CoreSolidity.deploy(vm, "fe", "LeanSphincsV2BytesVerifier");
    }
}
