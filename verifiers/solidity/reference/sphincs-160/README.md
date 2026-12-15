# Upstream leanSPHINCS verifier

`LeanSphincs.sol` is the unmodified verifier from ethereum/lean-sphincs
at commit [b8baf1bfaf5037632236cad4cb3479dfc36985fb](https://github.com/ethereum/lean-sphincs/blob/b8baf1bfaf5037632236cad4cb3479dfc36985fb/evm/src/LeanSphincs.sol)
(160-bit hashes, FORS 17×10, layers 20 + 5 + 5, WOTS+C 40 chains, target sum 375).
It is included as the gas baseline and differential reference for the leanSPHINCS v2 design.
