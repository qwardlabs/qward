// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {QwardVault} from "../src/QwardVault.sol";
import {MockERC20} from "./QwardVault.t.sol";

/// Drives random deposits / withdrawals for a few actors. Each actor always knows the
/// preimage of its own active commitment (like an honest CLI user), so withdrawals succeed;
/// random guesses by other callers must always fail.
contract VaultHandler is Test {
    QwardVault public vault;
    MockERC20 public token;
    address[] public actors;

    struct Plan {
        bytes32 salt;
        address recipient;
        uint256 amount;
        bool erc20;
    }

    mapping(address => Plan) public plans;
    mapping(address => uint256) public ghostWithdrawals;
    uint256 public ghostUnauthorizedSuccess;
    uint256 public ghostNativeOut;
    uint256 public ghostTokenOut;
    uint256 private saltCounter;

    address constant SINK = address(0xBEEF);

    constructor(QwardVault v, MockERC20 t) {
        vault = v;
        token = t;
        for (uint256 i; i < 3; ++i) {
            address a = makeAddr(string(abi.encodePacked("actor", vm.toString(i))));
            actors.push(a);
            vm.deal(a, 1_000_000 ether);
            token.mint(a, 1_000_000e18);
            vm.prank(a);
            token.approve(address(vault), type(uint256).max);
        }
    }

    function actorCount() external view returns (uint256) {
        return actors.length;
    }

    function _actor(uint256 seed) internal view returns (address) {
        return actors[seed % actors.length];
    }

    function _commit(address a, Plan memory p) internal view returns (bytes32) {
        uint256 n = vault.nonces(a);
        return p.erc20
            ? vault.computeErc20Commitment(p.salt, a, p.recipient, p.amount, n, address(token))
            : vault.computeCommitment(p.salt, a, p.recipient, p.amount, n);
    }

    /// Commitment for the withdrawal *after* the current one (nonce + 1).
    function _commitNext(address a, Plan memory p) internal view returns (bytes32) {
        uint256 n = vault.nonces(a) + 1;
        return p.erc20
            ? vault.computeErc20Commitment(p.salt, a, p.recipient, p.amount, n, address(token))
            : vault.computeCommitment(p.salt, a, p.recipient, p.amount, n);
    }

    function _newSalt() internal returns (bytes32) {
        return keccak256(abi.encode("salt", ++saltCounter));
    }

    // ------------------------------------------------------------------ actions

    function depositNative(uint256 actorSeed, uint256 amount) external {
        address a = _actor(actorSeed);
        amount = bound(amount, 1, 1000 ether);
        if (vault.commitments(a) == bytes32(0)) {
            Plan memory p = Plan(_newSalt(), SINK, amount, false);
            plans[a] = p;
            bytes32 c = _commit(a, p); // compute before prank: prank applies only to the next call
            vm.prank(a);
            vault.depositAndCommit{value: amount}(c);
        } else {
            bytes32 c = vault.commitments(a);
            vm.prank(a);
            vault.deposit{value: amount}(c);
        }
    }

    function depositToken(uint256 actorSeed, uint256 amount) external {
        address a = _actor(actorSeed);
        amount = bound(amount, 1, 1000e18);
        if (vault.commitments(a) == bytes32(0)) {
            Plan memory p = Plan(_newSalt(), SINK, amount, true);
            plans[a] = p;
            bytes32 c = _commit(a, p);
            vm.prank(a);
            vault.depositErc20AndCommit(address(token), amount, c);
        } else {
            bytes32 c = vault.commitments(a);
            vm.prank(a);
            vault.depositErc20(address(token), amount, c);
        }
    }

    function withdraw(uint256 actorSeed, uint256 nextSeed) external {
        address a = _actor(actorSeed);
        if (vault.commitments(a) == bytes32(0)) return;
        Plan memory p = plans[a];

        uint256 nativeLeft = vault.balances(a, address(0)) - (p.erc20 ? 0 : p.amount);
        uint256 tokenLeft = vault.balances(a, address(token)) - (p.erc20 ? p.amount : 0);

        bytes32 next;
        Plan memory np;
        if (nativeLeft == 0 && tokenLeft == 0) {
            next = bytes32(0); // close
        } else {
            bool useToken = nativeLeft == 0 || (tokenLeft != 0 && nextSeed % 2 == 0);
            uint256 left = useToken ? tokenLeft : nativeLeft;
            np = Plan(_newSalt(), SINK, bound(nextSeed, 1, left), useToken);
            next = _commitNext(a, np);
        }

        // Step 1: announce. If someone left a pending announcement, wait until it can be replaced.
        (bytes32 pending,, uint64 at) = vault.intents(a);
        if (pending != bytes32(0) && block.timestamp < uint256(at) + vault.INTENT_TTL()) {
            vm.warp(uint256(at) + vault.INTENT_TTL());
        }
        uint256 n = vault.nonces(a);
        bytes32 intent =
            vault.computeIntent(p.salt, p.recipient, p.amount, p.erc20 ? address(token) : address(0), next, n);
        vm.prank(a);
        vault.announceWithdrawal(intent);
        vm.roll(block.number + 1);

        // Step 2: reveal.
        vm.prank(a);
        if (p.erc20) {
            vault.withdrawErc20WithSecret(address(token), p.salt, p.recipient, p.amount, next);
            ghostTokenOut += p.amount;
        } else {
            vault.withdrawWithSecret(p.salt, p.recipient, p.amount, next);
            ghostNativeOut += p.amount;
        }
        ghostWithdrawals[a] += 1;
        plans[a] = np;
    }

    /// Someone without the preimage tries to withdraw from any account.
    function guessWithdraw(uint256 actorSeed, bytes32 salt, uint256 amount, bool erc20) external {
        address a = _actor(actorSeed);
        amount = bound(amount, 1, 1000 ether);
        vm.prank(a);
        bool ok;
        if (erc20) {
            (ok,) = address(vault)
                .call(
                    abi.encodeCall(
                        vault.withdrawErc20WithSecret, (address(token), salt, SINK, amount, bytes32(uint256(1)))
                    )
                );
        } else {
            (ok,) = address(vault)
                .call(abi.encodeCall(vault.withdrawWithSecret, (salt, SINK, amount, bytes32(uint256(1)))));
        }
        if (ok) ghostUnauthorizedSuccess += 1;
    }

    /// A key holder without the salt posts a junk announcement. Allowed, but it must never
    /// let them withdraw; at most it delays the owner until it expires.
    function junkAnnounce(uint256 actorSeed, bytes32 intent) external {
        address a = _actor(actorSeed);
        if (intent == bytes32(0)) return;
        vm.prank(a);
        (bool ok,) = address(vault).call(abi.encodeCall(vault.announceWithdrawal, (intent)));
        ok;
    }

    /// Re-setting a commitment while one is active must always fail.
    function overwriteCommitment(uint256 actorSeed, bytes32 c) external {
        address a = _actor(actorSeed);
        if (vault.commitments(a) == bytes32(0) || c == bytes32(0)) return;
        vm.prank(a);
        (bool ok,) = address(vault).call(abi.encodeCall(vault.setCommitment, (c)));
        if (ok) ghostUnauthorizedSuccess += 1;
    }
}

contract QwardVaultInvariantTest is Test {
    QwardVault vault;
    MockERC20 token;
    VaultHandler handler;

    function setUp() public {
        vault = new QwardVault();
        token = new MockERC20();
        handler = new VaultHandler(vault, token);
        targetContract(address(handler));
    }

    function _sum(address asset) internal view returns (uint256 total) {
        for (uint256 i; i < handler.actorCount(); ++i) {
            total += vault.balances(handler.actors(i), asset);
        }
    }

    /// The vault holds exactly what it owes.
    function invariant_solvency() public view {
        assertEq(address(vault).balance, _sum(address(0)), "native accounting");
        assertEq(token.balanceOf(address(vault)), _sum(address(token)), "token accounting");
    }

    /// Funds only leave through planned (preimage-backed) withdrawals.
    function invariant_onlyAuthorizedOutflow() public view {
        assertEq(handler.ghostUnauthorizedSuccess(), 0, "unauthorized call succeeded");
        assertEq(address(0xBEEF).balance, handler.ghostNativeOut(), "native outflow");
        assertEq(token.balanceOf(address(0xBEEF)), handler.ghostTokenOut(), "token outflow");
    }

    /// Guards against a vacuous run where no withdrawal ever executed.
    function afterInvariant() public view {
        assertGt(handler.ghostNativeOut() + handler.ghostTokenOut(), 0, "no withdrawal executed");
    }

    /// Per-actor bookkeeping stays consistent.
    function invariant_perActor() public view {
        for (uint256 i; i < handler.actorCount(); ++i) {
            address a = handler.actors(i);
            uint256 n = vault.balances(a, address(0));
            uint256 t = vault.balances(a, address(token));
            uint256 expectedActive = (n != 0 ? 1 : 0) + (t != 0 ? 1 : 0);
            assertEq(vault.activeAssetCount(a), expectedActive, "activeAssetCount");
            if (n != 0 || t != 0) assertTrue(vault.commitments(a) != bytes32(0), "funded without commitment");
            assertEq(vault.nonces(a), handler.ghostWithdrawals(a), "nonce == withdrawals");
        }
    }
}
