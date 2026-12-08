// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

interface IERC20 {
    function balanceOf(address account) external view returns (uint256);
    function transfer(address to, uint256 amount) external returns (bool);
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
}

/// @title QwardVault
/// @notice Non-custodial vault where every withdrawal needs two factors:
///         (1) a transaction signed by the depositor's EOA (msg.sender), and
///         (2) the preimage (secret salt) of the depositor's active keccak256 commitment.
///         Each withdrawal rotates the commitment and increments a per-user nonce.
///
/// Commitment preimage (native asset):
///   keccak256(abi.encodePacked(secretSalt, depositor, recipient, amount, nonce, vault, chainId))
/// Commitment preimage (ERC-20):
///   keccak256(abi.encodePacked(secretSalt, depositor, recipient, amount, nonce, vault, chainId, token))
///
/// The two encodings have different lengths (188 vs 208 bytes), so a native commitment
/// can never be satisfied by an ERC-20 withdrawal or the other way round.
///
/// Withdrawals take two transactions. First `announceWithdrawal(intent)` stores
///   intent = keccak256(abi.encode(secretSalt, recipient, amount, token, nextCommitment, nonce))
/// (token = address(0) for the native asset). The reveal in a later block must match it.
/// A pending announcement cannot be replaced for INTENT_TTL, so someone who holds the
/// depositor's key and copies the salt from a pending reveal cannot swap in their own
/// nextCommitment.
contract QwardVault {
    /// @dev Pseudo-address used as the balance key for the native asset.
    address public constant NATIVE = address(0);

    /// @notice Active commitment per depositor. bytes32(0) means "no commitment".
    mapping(address depositor => bytes32) public commitments;
    /// @notice Number of successful withdrawals per depositor; part of the preimage.
    mapping(address depositor => uint256) public nonces;
    /// @notice depositor => asset (NATIVE or ERC-20 address) => balance.
    mapping(address depositor => mapping(address asset => uint256)) public balances;
    /// @notice Number of assets with a non-zero balance per depositor.
    mapping(address depositor => uint256) public activeAssetCount;

    struct Intent {
        bytes32 hash;
        uint64 blockNumber;
        uint64 timestamp;
    }

    /// @notice Pending withdrawal announcement per depositor.
    mapping(address depositor => Intent) public intents;

    /// @notice How long a pending announcement blocks a new one.
    uint256 public constant INTENT_TTL = 1 days;

    uint256 private _lock = 1;

    event CommitmentUpdated(address indexed depositor, bytes32 indexed previous, bytes32 indexed next, uint256 nonce);
    event Deposited(address indexed depositor, address indexed asset, uint256 amount);
    event WithdrawalAnnounced(address indexed depositor, bytes32 indexed intent, uint256 nonce);
    event Withdrawn(
        address indexed depositor, address indexed recipient, address indexed asset, uint256 amount, uint256 nonce
    );

    error ZeroAmount();
    error ZeroAddress();
    error ZeroCommitment();
    error CommitmentAlreadySet();
    error NoCommitment();
    error InvalidPreimage();
    error InsufficientBalance(uint256 available, uint256 requested);
    error CommitmentRequiredWhileFunded();
    error Reentrancy();
    error TransferFailed();
    error CommitmentMismatch();
    error ZeroIntent();
    error NoAnnouncement();
    error AnnouncementPending(uint256 replaceableAt);
    error AnnouncedThisBlock();
    error IntentMismatch();

    modifier nonReentrant() {
        if (_lock != 1) revert Reentrancy();
        _lock = 2;
        _;
        _lock = 1;
    }

    // ------------------------------------------------------------------
    // Commitment setup
    // ------------------------------------------------------------------

    /// @notice Set the first commitment. Only allowed while no commitment is active;
    ///         afterwards the commitment can only change through a withdrawal (which proves the preimage).
    function setCommitment(bytes32 nextCommitment) external {
        _setInitialCommitment(nextCommitment);
    }

    // ------------------------------------------------------------------
    // Native asset
    // ------------------------------------------------------------------

    /// @notice Deposit native asset and set the first commitment in one call.
    function depositAndCommit(bytes32 nextCommitment) external payable nonReentrant {
        _setInitialCommitment(nextCommitment);
        _credit(msg.sender, NATIVE, msg.value);
    }

    /// @notice Top up native balance. Reverts unless the active commitment equals `expectedCommitment`,
    ///         so a top-up never lands under a commitment the depositor did not make.
    function deposit(bytes32 expectedCommitment) external payable nonReentrant {
        _requireCommitment(expectedCommitment);
        _credit(msg.sender, NATIVE, msg.value);
    }

    // ------------------------------------------------------------------
    // Withdrawal announcement
    // ------------------------------------------------------------------

    /// @notice Step 1 of a withdrawal: commit to everything the reveal will contain.
    ///         Cannot replace a pending announcement younger than INTENT_TTL.
    function announceWithdrawal(bytes32 intent) external {
        if (intent == bytes32(0)) revert ZeroIntent();
        if (commitments[msg.sender] == bytes32(0)) revert NoCommitment();
        Intent memory cur = intents[msg.sender];
        if (cur.hash != bytes32(0) && block.timestamp < uint256(cur.timestamp) + INTENT_TTL) {
            revert AnnouncementPending(uint256(cur.timestamp) + INTENT_TTL);
        }
        intents[msg.sender] = Intent(intent, uint64(block.number), uint64(block.timestamp));
        emit WithdrawalAnnounced(msg.sender, intent, nonces[msg.sender]);
    }

    /// @notice Withdraw native asset by revealing the preimage of the active commitment.
    /// @param nextCommitment New commitment (for nonce + 1). bytes32(0) closes the account,
    ///        which is only allowed once every balance of the caller is zero.
    function withdrawWithSecret(bytes32 secretSalt, address recipient, uint256 amount, bytes32 nextCommitment)
        external
        nonReentrant
    {
        uint256 nonce = _consume(computeCommitment(secretSalt, msg.sender, recipient, amount, nonces[msg.sender]));
        _useIntent(computeIntent(secretSalt, recipient, amount, NATIVE, nextCommitment, nonce));
        _debit(msg.sender, NATIVE, amount);
        _rotate(nextCommitment, nonce);

        emit Withdrawn(msg.sender, recipient, NATIVE, amount, nonce);

        (bool ok,) = recipient.call{value: amount}("");
        if (!ok) revert TransferFailed();
    }

    // ------------------------------------------------------------------
    // ERC-20
    // ------------------------------------------------------------------

    /// @notice Deposit an ERC-20 token and set the first commitment in one call.
    function depositErc20AndCommit(address token, uint256 amount, bytes32 nextCommitment) external nonReentrant {
        _setInitialCommitment(nextCommitment);
        _pullErc20(token, amount);
    }

    /// @notice Top up an ERC-20 balance. Same commitment check as `deposit`. Caller must approve first.
    function depositErc20(address token, uint256 amount, bytes32 expectedCommitment) external nonReentrant {
        _requireCommitment(expectedCommitment);
        _pullErc20(token, amount);
    }

    /// @notice Withdraw an ERC-20 token by revealing the preimage of the active commitment.
    function withdrawErc20WithSecret(
        address token,
        bytes32 secretSalt,
        address recipient,
        uint256 amount,
        bytes32 nextCommitment
    ) external nonReentrant {
        if (token == NATIVE) revert ZeroAddress();
        uint256 nonce =
            _consume(computeErc20Commitment(secretSalt, msg.sender, recipient, amount, nonces[msg.sender], token));
        _useIntent(computeIntent(secretSalt, recipient, amount, token, nextCommitment, nonce));
        _debit(msg.sender, token, amount);
        _rotate(nextCommitment, nonce);

        emit Withdrawn(msg.sender, recipient, token, amount, nonce);

        _callOptionalReturn(token, abi.encodeCall(IERC20.transfer, (recipient, amount)));
    }

    // ------------------------------------------------------------------
    // Views
    // ------------------------------------------------------------------

    function computeCommitment(bytes32 secretSalt, address depositor, address recipient, uint256 amount, uint256 nonce)
        public
        view
        returns (bytes32)
    {
        return
            keccak256(abi.encodePacked(secretSalt, depositor, recipient, amount, nonce, address(this), block.chainid));
    }

    function computeErc20Commitment(
        bytes32 secretSalt,
        address depositor,
        address recipient,
        uint256 amount,
        uint256 nonce,
        address token
    ) public view returns (bytes32) {
        return keccak256(
            abi.encodePacked(secretSalt, depositor, recipient, amount, nonce, address(this), block.chainid, token)
        );
    }

    /// @notice Announcement hash for a withdrawal. `token` is address(0) for the native asset.
    function computeIntent(
        bytes32 secretSalt,
        address recipient,
        uint256 amount,
        address token,
        bytes32 nextCommitment,
        uint256 nonce
    ) public pure returns (bytes32) {
        return keccak256(abi.encode(secretSalt, recipient, amount, token, nextCommitment, nonce));
    }

    // ------------------------------------------------------------------
    // Internals
    // ------------------------------------------------------------------

    function _setInitialCommitment(bytes32 nextCommitment) private {
        if (nextCommitment == bytes32(0)) revert ZeroCommitment();
        bytes32 previous = commitments[msg.sender];
        if (previous != bytes32(0)) revert CommitmentAlreadySet();
        commitments[msg.sender] = nextCommitment;
        emit CommitmentUpdated(msg.sender, previous, nextCommitment, nonces[msg.sender]);
    }

    /// @dev Checks the preimage, bumps the nonce, returns the nonce that was used.
    function _consume(bytes32 computed) private returns (uint256 usedNonce) {
        bytes32 current = commitments[msg.sender];
        if (current == bytes32(0)) revert NoCommitment();
        if (computed != current) revert InvalidPreimage();
        usedNonce = nonces[msg.sender];
        nonces[msg.sender] = usedNonce + 1;
    }

    function _requireCommitment(bytes32 expected) private view {
        bytes32 current = commitments[msg.sender];
        if (current == bytes32(0)) revert NoCommitment();
        if (current != expected) revert CommitmentMismatch();
    }

    /// @dev Requires a matching announcement from an earlier block, then clears it.
    function _useIntent(bytes32 intent) private {
        Intent memory it = intents[msg.sender];
        if (it.hash == bytes32(0)) revert NoAnnouncement();
        if (it.hash != intent) revert IntentMismatch();
        if (block.number <= it.blockNumber) revert AnnouncedThisBlock();
        delete intents[msg.sender];
    }

    function _rotate(bytes32 nextCommitment, uint256 usedNonce) private {
        if (nextCommitment == bytes32(0) && activeAssetCount[msg.sender] != 0) {
            revert CommitmentRequiredWhileFunded();
        }
        bytes32 previous = commitments[msg.sender];
        commitments[msg.sender] = nextCommitment;
        emit CommitmentUpdated(msg.sender, previous, nextCommitment, usedNonce + 1);
    }

    function _credit(address depositor, address asset, uint256 amount) private {
        if (amount == 0) revert ZeroAmount();
        uint256 before = balances[depositor][asset];
        if (before == 0) activeAssetCount[depositor] += 1;
        balances[depositor][asset] = before + amount;
        emit Deposited(depositor, asset, amount);
    }

    function _debit(address depositor, address asset, uint256 amount) private {
        if (amount == 0) revert ZeroAmount();
        uint256 available = balances[depositor][asset];
        if (available < amount) revert InsufficientBalance(available, amount);
        uint256 remaining = available - amount;
        balances[depositor][asset] = remaining;
        if (remaining == 0) activeAssetCount[depositor] -= 1;
    }

    /// @dev Credits the amount actually received, so fee-on-transfer tokens are accounted correctly.
    function _pullErc20(address token, uint256 amount) private {
        if (token == NATIVE) revert ZeroAddress();
        if (amount == 0) revert ZeroAmount();
        uint256 before = IERC20(token).balanceOf(address(this));
        _callOptionalReturn(token, abi.encodeCall(IERC20.transferFrom, (msg.sender, address(this), amount)));
        uint256 received = IERC20(token).balanceOf(address(this)) - before;
        _credit(msg.sender, token, received);
    }

    /// @dev Supports tokens that return nothing (e.g. USDT-style) as well as tokens that return bool.
    function _callOptionalReturn(address token, bytes memory data) private {
        if (token.code.length == 0) revert TransferFailed();
        (bool ok, bytes memory ret) = token.call(data);
        if (!ok || (ret.length != 0 && !abi.decode(ret, (bool)))) revert TransferFailed();
    }
}
