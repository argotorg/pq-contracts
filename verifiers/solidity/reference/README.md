# Upstream leanSPHINCS verifier

`LeanSphincs.sol` is the unmodified verifier from ethereum/lean-sphincs
at commit [d8cb6163ea7dfe89d591eb4f1c6c50a08df53e16](https://github.com/ethereum/lean-sphincs/blob/d8cb6163ea7dfe89d591eb4f1c6c50a08df53e16/evm/src/LeanSphincs.sol).
It is included as the gas baseline for the EIP-8141 leanSPHINCS design.
The EIP-8141 pin `e03316dff00781c6e11a9ddaba15d3f6b63a87d5` defines the
same scheme and accept/reject behavior, but bumps `pragma solidity` to
`0.8.39` and returns before running WOTS+C chains on an invalid digit
sum; this `solc 0.8.33` tree keeps `d8cb6163` so the file compiles
unmodified.
