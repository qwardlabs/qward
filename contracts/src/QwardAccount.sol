// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

/// @title QwardAccount
/// @notice Smart account controlled by a one-time hash-based signature (Winternitz, w = 16) instead of an
///         ECDSA key. Security rests only on keccak256, which is not broken by known quantum algorithms
///         (Grover's search reduces its strength but leaves a wide margin). No lattice cryptography.
///
/// Every call to `execute` is authorised by a Winternitz signature under the current one-time public key and
/// names the hash of the next public key. The key rotates on every execution, so each key signs exactly one
/// message. Anyone may submit a signed message (the owner's own EOA or a relayer); the submitter cannot change
/// anything that was signed.
///
/// Scheme (mirrored in cli/src/wots.rs):
///   step(x, i, j)  = keccak256(abi.encode(SEED, x, i * 256 + j))          chain i, position j
///   chain i        : x_0 = secret, x_{j+1} = step(x_j, i, j), public end x_15
///   pkHash         = keccak256(abi.encodePacked(x_15 of chains 0..66))
///   message digits : 64 base-16 digits of the message hash (high nibble first),
///                    then 3 digits of checksum = sum(15 - d) (big-endian)
///   signature      : for chain i, x_{d_i}; the verifier walks it forward to x_15
///
/// Once a signature has been broadcast, the account behaves as if the key were spent: `execute` does not revert
/// when the inner call fails, so a signed message can always be included and the key always rotates.
///
/// Optional, configured only through `execute` (a call from the account to itself, so it needs a signature):
///   - Guardian: one address that can do exactly one thing, `evacuate`, which sends the whole balance of ETH
///     or of one token to the fixed `home` address. It cannot change settings or choose a destination.
///   - Allowances: a spender (an agent, a script, a person) may send up to `perDay` of one asset (ETH or a token)
///     per UTC day, until `expiresAt`, optionally only to one fixed recipient. Revoked by setting perDay = 0.
interface IERC20Min {
    function balanceOf(address account) external view returns (uint256);
    function transfer(address to, uint256 amount) external returns (bool);
}

contract QwardAccount {
    uint256 public constant CHAINS = 67;
    uint256 internal constant MSG_DIGITS = 64;
    uint256 internal constant W_MAX = 15;

    /// @dev v2 adds the gas limit of the inner call to the signed message (audit A-1).
    bytes32 public constant EXECUTE_TYPEHASH = keccak256("QwardAccount.execute.v2");
    /// @notice At most this many bytes of the inner call's return data are copied (audit A-2).
    uint256 public constant MAX_RETURN = 256;
    /// @dev Gas kept back for the work after the inner call (event, return).
    uint256 internal constant CALL_OVERHEAD = 10_000;

    /// @notice Public per-account seed: domain-separates every hash chain from those of other accounts.
    bytes32 public immutable SEED;

    /// @notice Hash of the current one-time public key.
    bytes32 public pkHash;
    /// @notice Number of executed messages; part of every signed message.
    uint256 public nonce;

    /// @notice May only call `evacuate`. Zero means no guardian.
    address public guardian;
    /// @notice Where `evacuate` sends funds. Set together with the guardian.
    address public home;

    struct Allowance {
        address token; // address(0) = ETH
        address recipient; // address(0) = any recipient
        uint128 perDay; // 0 = revoked
        uint64 expiresAt; // unix seconds
        uint64 day; // UTC day of `spentToday`
        uint128 spentToday;
    }

    /// @notice One allowance per spender.
    mapping(address spender => Allowance) public allowances;

    uint256 private _lock = 1;

    event Executed(uint256 indexed nonce, address indexed to, uint256 value, bool success, bytes32 nextPkHash);
    event Received(address indexed from, uint256 amount);
    event GuardianSet(address indexed guardian, address indexed home);
    event Evacuated(address indexed token, address indexed home, uint256 amount);
    event AllowanceSet(
        address indexed spender, address indexed token, address recipient, uint256 perDay, uint256 expiresAt
    );
    event Spent(address indexed spender, address indexed token, address indexed to, uint256 amount);

    error ZeroPublicKey();
    error SameKey();
    error InvalidSignature();
    error NotEnoughGas();
    error OnlySelf();
    error OnlyGuardian();
    error ZeroAddress();
    error NoAllowance();
    error AllowanceExpired();
    error WrongRecipient();
    error OverDailyLimit(uint256 left);
    error TransferFailed();
    error Reentrancy();

    modifier onlySelf() {
        if (msg.sender != address(this)) revert OnlySelf();
        _;
    }

    modifier nonReentrant() {
        if (_lock != 1) revert Reentrancy();
        _lock = 2;
        _;
        _lock = 1;
    }

    constructor(bytes32 seed, bytes32 initialPkHash) {
        if (initialPkHash == bytes32(0)) revert ZeroPublicKey();
        SEED = seed;
        pkHash = initialPkHash;
    }

    receive() external payable {
        emit Received(msg.sender, msg.value);
    }

    /// @notice Hash the owner signs for one execution.
    function messageHash(
        address to,
        uint256 value,
        bytes calldata data,
        uint256 gasLimit,
        bytes32 nextPkHash,
        uint256 atNonce
    ) public view returns (bytes32) {
        return keccak256(
            abi.encode(
                EXECUTE_TYPEHASH,
                block.chainid,
                address(this),
                atNonce,
                to,
                value,
                keccak256(data),
                gasLimit,
                nextPkHash
            )
        );
    }

    /// @notice Run one call signed with the current one-time key and rotate to `nextPkHash`.
    /// @param gasLimit Gas the inner call receives, fixed by the signature. The transaction reverts (key unspent)
    ///        if the submitter did not provide enough gas, so a relayer cannot starve the call (audit A-1).
    /// @return success Whether the inner call succeeded. A failed inner call still consumes the key.
    /// @return ret The first MAX_RETURN bytes of the inner call's return or revert data.
    function execute(
        address to,
        uint256 value,
        bytes calldata data,
        uint256 gasLimit,
        bytes32 nextPkHash,
        bytes32[CHAINS] calldata signature
    ) external returns (bool success, bytes memory ret) {
        if (nextPkHash == bytes32(0)) revert ZeroPublicKey();
        if (nextPkHash == pkHash) revert SameKey();
        uint256 n = nonce;
        bytes32 m = messageHash(to, value, data, gasLimit, nextPkHash, n);
        if (recoverPkHash(m, signature) != pkHash) revert InvalidSignature();

        // Effects before the call: a re-entering call needs a signature under the next key.
        pkHash = nextPkHash;
        nonce = n + 1;

        // 63/64 rule: the call only gets the full gasLimit if this much is left.
        if (gasleft() < gasLimit + gasLimit / 63 + CALL_OVERHEAD) revert NotEnoughGas();
        (success, ret) = _boundedCall(to, value, data, gasLimit);
        // If the callee got less than gasLimit (large calldata, cold access, value transfer), it consumed all but
        // 1/64 of what was left, so less than gasLimit/63 remains: revert and keep the key unspent (review R-1).
        if (gasleft() <= gasLimit / 63) revert NotEnoughGas();
        emit Executed(n, to, value, success, nextPkHash);
    }

    /// @dev Like `to.call{gas: gasLimit, value: value}(data)` but copies at most MAX_RETURN bytes of return data,
    ///      so a callee cannot make the copy run this frame out of gas (audit A-2).
    function _boundedCall(address to, uint256 value, bytes calldata data, uint256 gasLimit)
        private
        returns (bool ok, bytes memory ret)
    {
        bytes memory input = data;
        assembly ("memory-safe") {
            // Checked here, after the calldata copy: CALL itself costs at most 2600 (cold) + 9000 (value)
            // + 25000 (new account) < 40000, so the callee is guaranteed the full gasLimit (review R-1).
            if lt(gas(), add(add(gasLimit, div(gasLimit, 63)), 40000)) {
                mstore(0, 0xdd629f8600000000000000000000000000000000000000000000000000000000) // NotEnoughGas()
                revert(0, 4)
            }
            ok := call(gasLimit, to, value, add(input, 0x20), mload(input), 0, 0)
            let size := returndatasize()
            if gt(size, MAX_RETURN) { size := MAX_RETURN }
            ret := mload(0x40)
            mstore(ret, size)
            returndatacopy(add(ret, 0x20), 0, size)
            mstore(0x40, add(add(ret, 0x20), and(add(size, 31), not(31))))
        }
    }

    // ------------------------------------------------------------------ guardian

    /// @notice Set (or clear, with both zero) the guardian and the home address. Reached only through `execute`.
    function setGuardian(address newGuardian, address newHome) external onlySelf {
        if ((newGuardian == address(0)) != (newHome == address(0))) revert ZeroAddress();
        if (newHome == address(this)) revert ZeroAddress();
        guardian = newGuardian;
        home = newHome;
        emit GuardianSet(newGuardian, newHome);
    }

    /// @notice Guardian only: send the whole balance of ETH (`token` = 0) or of `token` to `home`.
    function evacuate(address token) external nonReentrant returns (uint256 amount) {
        if (msg.sender != guardian || guardian == address(0)) revert OnlyGuardian();
        address to = home;
        if (token == address(0)) {
            amount = address(this).balance;
            (bool ok,) = to.call{value: amount}("");
            if (!ok) revert TransferFailed();
        } else {
            amount = IERC20Min(token).balanceOf(address(this));
            _safeTransfer(token, to, amount);
        }
        emit Evacuated(token, to, amount);
    }

    // ------------------------------------------------------------------ allowances

    /// @notice Grant, change or revoke (perDay = 0) a spender's allowance. Reached only through `execute`.
    function setAllowance(address spender, address token, address recipient, uint128 perDay, uint64 expiresAt)
        external
        onlySelf
    {
        if (spender == address(0)) revert ZeroAddress();
        Allowance storage a = allowances[spender];
        // Keep today's spending when only limits or recipient change, so a mid-day edit cannot
        // raise what the spender gets today beyond the new perDay (audit A-3).
        if (a.token != token) {
            a.day = 0;
            a.spentToday = 0;
        }
        a.token = token;
        a.recipient = recipient;
        a.perDay = perDay;
        a.expiresAt = expiresAt;
        emit AllowanceSet(spender, token, recipient, perDay, expiresAt);
    }

    /// @notice How much `spender` may still send today (0 when revoked or expired).
    function allowanceLeft(address spender) external view returns (uint256) {
        Allowance memory a = allowances[spender];
        if (a.perDay == 0 || block.timestamp >= a.expiresAt) return 0;
        uint64 today = uint64(block.timestamp / 1 days);
        if (a.day != today) return a.perDay;
        return a.spentToday >= a.perDay ? 0 : a.perDay - a.spentToday;
    }

    /// @notice Spender only: send `amount` of the allowance's asset to `to`, within today's limit.
    function spend(address to, uint256 amount) external nonReentrant {
        Allowance storage a = allowances[msg.sender];
        if (a.perDay == 0) revert NoAllowance();
        if (block.timestamp >= a.expiresAt) revert AllowanceExpired();
        if (to == address(0)) revert ZeroAddress();
        if (a.recipient != address(0) && to != a.recipient) revert WrongRecipient();
        uint64 today = uint64(block.timestamp / 1 days);
        if (a.day != today) {
            a.day = today;
            a.spentToday = 0;
        }
        uint256 left = a.spentToday >= a.perDay ? 0 : a.perDay - a.spentToday;
        if (amount > left) revert OverDailyLimit(left);
        a.spentToday += uint128(amount);
        address token = a.token;
        emit Spent(msg.sender, token, to, amount);
        if (token == address(0)) {
            (bool ok,) = to.call{value: amount}("");
            if (!ok) revert TransferFailed();
        } else {
            _safeTransfer(token, to, amount);
        }
    }

    function _safeTransfer(address token, address to, uint256 amount) private {
        if (token.code.length == 0) revert TransferFailed();
        (bool ok, bytes memory ret) = token.call(abi.encodeCall(IERC20Min.transfer, (to, amount)));
        if (!ok || (ret.length != 0 && !abi.decode(ret, (bool)))) revert TransferFailed();
    }

    /// @notice Public-key hash that `signature` implies for `message`. Equals `pkHash` only for a valid signature.
    function recoverPkHash(bytes32 message, bytes32[CHAINS] calldata signature) public view returns (bytes32) {
        uint8[CHAINS] memory d = digits(message);
        bytes32 seed = SEED;
        bytes32[CHAINS] memory ends;
        for (uint256 i; i < CHAINS; ++i) {
            ends[i] = _walk(seed, signature[i], i, d[i]);
        }
        return keccak256(abi.encodePacked(ends));
    }

    /// @notice Base-16 digits of `message` followed by the 3-digit checksum.
    function digits(bytes32 message) public pure returns (uint8[CHAINS] memory d) {
        uint256 m = uint256(message);
        uint256 checksum;
        for (uint256 i; i < MSG_DIGITS; ++i) {
            uint8 v = uint8((m >> (252 - 4 * i)) & 0xf);
            d[i] = v;
            checksum += W_MAX - v;
        }
        d[64] = uint8((checksum >> 8) & 0xf);
        d[65] = uint8((checksum >> 4) & 0xf);
        d[66] = uint8(checksum & 0xf);
    }

    /// @dev Applies step(·, i, j) for j = from .. 14. Uses scratch memory so the loop does not grow memory.
    function _walk(bytes32 seed, bytes32 x, uint256 i, uint256 from) private pure returns (bytes32 out) {
        assembly ("memory-safe") {
            let buf := mload(0x40)
            mstore(buf, seed)
            for { let j := from } lt(j, 15) { j := add(j, 1) } {
                mstore(add(buf, 0x20), x)
                mstore(add(buf, 0x40), add(mul(i, 256), j))
                x := keccak256(buf, 0x60)
            }
            out := x
        }
    }
}
