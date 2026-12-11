// SPDX-License-Identifier: CC0-1.0
pragma solidity >=0.8.24;

/// @notice The canonical paymaster of EIP-8141 as one contract in plain Solidity, with no pay helper and no inline
/// assembly. It is what the paymaster looks like when the compiler supports the instructions (`tx.hasclaim`,
/// `tx.sighash`, `tx.approve`). The behaviour of the proposal's two-contract version is kept, apart from the
/// differences that README.md lists.
/// @dev A `pay` frame that targets an instance carries no data. The paymaster approves payment only if the
///      transaction proves the claim `(SECP256K1_VERIFIER, owner, compute_sig_hash(tx))`, i.e. the owner's
///      secp256k1 signature over the canonical signature hash. The protocol verifies every claim before any
///      other frame executes, so the paymaster only tests for the claim and approves payment.
///      Ether leaves an instance only as payment for a transaction, or through a withdrawal that the owner
///      requests and, after `WITHDRAWAL_DELAY`, executes.
contract CanonicalPaymasterSingle {
    uint256 public constant WITHDRAWAL_DELAY = 12 hours;

    /// @dev The protocol verifier of secp256k1 claims (provisional devnet address, EIP-8141).
    address public immutable secp256k1Verifier;
    /// @dev APPROVE_PAYMENT.
    uint256 private constant APPROVE_PAYMENT = 1;

    // The authorized secp256k1 signer address. Kept in storage, not as an immutable, so that the runtime code is
    // identical across all instances and can be recognized canonically by code match.
    address public owner;

    address payable public pendingWithdrawalTo;
    uint256 public pendingWithdrawalAmount;
    uint256 public pendingWithdrawalReadyAt;

    error NotOwner();
    error ZeroAddress();
    error InvalidProof();
    error NoPendingWithdrawal();
    error WithdrawalNotReady();
    error TransferFailed();

    event WithdrawalRequested(address indexed to, uint256 amount, uint256 readyAt);
    event WithdrawalExecuted(address indexed to, uint256 amount);

    constructor(address owner_, address secp256k1Verifier_) payable {
        if (owner_ == address(0) || secp256k1Verifier_ == address(0)) revert ZeroAddress();
        owner = owner_;
        secp256k1Verifier = secp256k1Verifier_;
    }

    /// @dev With value, a call with empty calldata deposits. Without value, this is the paymaster validation
    ///      entrypoint: the target of the `pay` frame, whose value is always zero. Outside a frame transaction,
    ///      a zero-value call from the entry point is impossible; from any other caller it halts at the first
    ///      frame member, using up all gas that was forwarded (the proposal's helper halts in the same way).
    receive() external payable {
        if (msg.value != 0) return;
        if (!tx.hasclaim(secp256k1Verifier, bytes32(uint256(uint160(owner))), tx.sighash)) revert InvalidProof();
        tx.approve(APPROVE_PAYMENT);
    }

    function requestWithdrawal(address payable to, uint256 amount) external {
        if (msg.sender != owner) revert NotOwner();
        if (to == address(0)) revert ZeroAddress();

        pendingWithdrawalTo = to;
        pendingWithdrawalAmount = amount;
        pendingWithdrawalReadyAt = block.timestamp + WITHDRAWAL_DELAY;

        emit WithdrawalRequested(to, amount, pendingWithdrawalReadyAt);
    }

    function executeWithdrawal() external {
        if (msg.sender != owner) revert NotOwner();

        address payable to = pendingWithdrawalTo;
        uint256 amount = pendingWithdrawalAmount;
        uint256 readyAt = pendingWithdrawalReadyAt;

        if (readyAt == 0) revert NoPendingWithdrawal();
        if (block.timestamp < readyAt) revert WithdrawalNotReady();

        delete pendingWithdrawalTo;
        delete pendingWithdrawalAmount;
        delete pendingWithdrawalReadyAt;

        (bool ok, ) = to.call{value: amount}("");
        if (!ok) revert TransferFailed();

        emit WithdrawalExecuted(to, amount);
    }
}
