// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {QwardVault} from "../src/QwardVault.sol";

contract MockERC20 {
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;

    function mint(address to, uint256 amount) external {
        balanceOf[to] += amount;
    }

    function approve(address spender, uint256 amount) external returns (bool) {
        allowance[msg.sender][spender] = amount;
        return true;
    }

    function transfer(address to, uint256 amount) external returns (bool) {
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += amount;
        return true;
    }

    function transferFrom(address from, address to, uint256 amount) external returns (bool) {
        allowance[from][msg.sender] -= amount;
        balanceOf[from] -= amount;
        balanceOf[to] += amount;
        return true;
    }
}

/// Recipient that tries to re-enter the vault when it receives native asset.
contract ReentrantRecipient {
    QwardVault public vault;
    bytes32 public salt;
    uint256 public amount;

    constructor(QwardVault v) {
        vault = v;
    }

    function arm(bytes32 s, uint256 a) external {
        salt = s;
        amount = a;
    }

    receive() external payable {
        vault.withdrawWithSecret(salt, address(this), amount, bytes32(uint256(1)));
    }
}

contract QwardVaultTest is Test {
    QwardVault vault;
    MockERC20 token;

    address alice = makeAddr("alice");
    address bob = makeAddr("bob");
    address mallory = makeAddr("mallory");

    bytes32 constant SALT0 = keccak256("salt-0");
    bytes32 constant SALT1 = keccak256("salt-1");
    bytes32 constant SALT2 = keccak256("salt-2");

    function setUp() public {
        vault = new QwardVault();
        token = new MockERC20();
        vm.deal(alice, 100 ether);
        vm.deal(mallory, 100 ether);
    }

    function _c(bytes32 salt, address dep, address rec, uint256 amount, uint256 nonce) internal view returns (bytes32) {
        return keccak256(abi.encodePacked(salt, dep, rec, amount, nonce, address(vault), block.chainid));
    }

    function _cErc(bytes32 salt, address dep, address rec, uint256 amount, uint256 nonce)
        internal
        view
        returns (bytes32)
    {
        return keccak256(abi.encodePacked(salt, dep, rec, amount, nonce, address(vault), block.chainid, address(token)));
    }

    function _aliceDeposits(uint256 value, bytes32 commitment) internal {
        vm.prank(alice);
        vault.depositAndCommit{value: value}(commitment);
    }

    function _intent(bytes32 salt, address rec, uint256 amount, address tok, bytes32 next, uint256 nonce)
        internal
        pure
        returns (bytes32)
    {
        return keccak256(abi.encode(salt, rec, amount, tok, next, nonce));
    }

    /// Step 1 of a withdrawal, then move to the next block so the reveal is allowed.
    function _announce(address dep, bytes32 salt, address rec, uint256 amount, address tok, bytes32 next) internal {
        bytes32 i = _intent(salt, rec, amount, tok, next, vault.nonces(dep)); // before prank
        vm.prank(dep);
        vault.announceWithdrawal(i);
        vm.roll(block.number + 1);
    }

    function _withdraw(address dep, bytes32 salt, address rec, uint256 amount, bytes32 next) internal {
        _announce(dep, salt, rec, amount, address(0), next);
        vm.prank(dep);
        vault.withdrawWithSecret(salt, rec, amount, next);
    }

    function _withdrawErc(address dep, bytes32 salt, address rec, uint256 amount, bytes32 next) internal {
        _announce(dep, salt, rec, amount, address(token), next);
        vm.prank(dep);
        vault.withdrawErc20WithSecret(address(token), salt, rec, amount, next);
    }

    // ---------------------------------------------------------------- vectors

    /// Same vector is asserted in cli/src/lib.rs (tests::solidity_vector_*). Values were cross-checked with `cast keccak`.
    function test_crossLanguageVector() public pure {
        bytes32 salt = 0x1111111111111111111111111111111111111111111111111111111111111111;
        address dep = address(0xA1);
        address rec = address(0xB2);
        address vaultAddr = address(0xC3);
        address tok = address(0xD4);
        uint256 chainId = 46630;

        bytes memory nativePre = abi.encodePacked(salt, dep, rec, uint256(1 ether), uint256(7), vaultAddr, chainId);
        assertEq(nativePre.length, 188);
        assertEq(keccak256(nativePre), 0x6441d08c9090ede54f679c4c992757104af0310fd89de742e28ce6acf52aeead);

        bytes memory ercPre = abi.encodePacked(salt, dep, rec, uint256(1 ether), uint256(7), vaultAddr, chainId, tok);
        assertEq(ercPre.length, 208);
        assertEq(keccak256(ercPre), 0xec693746f036133d0728a6903cac5e7dd8bad9e1876995b7c1a0febd48ce7f09);

        assertEq(QwardVault.withdrawWithSecret.selector, bytes4(0x961af102));
        assertEq(QwardVault.withdrawErc20WithSecret.selector, bytes4(0x76c122d0));
    }

    function test_viewHelpersMatchFormula() public view {
        assertEq(vault.computeCommitment(SALT0, alice, bob, 1 ether, 3), _c(SALT0, alice, bob, 1 ether, 3));
        assertEq(
            vault.computeErc20Commitment(SALT0, alice, bob, 1 ether, 3, address(token)),
            _cErc(SALT0, alice, bob, 1 ether, 3)
        );
    }

    /// Same vector is asserted in cli/src/lib.rs (tests::intent_vector). Value cross-checked with
    /// `cast keccak $(cast abi-encode "f(bytes32,address,uint256,address,bytes32,uint256)" ...)`.
    function test_crossLanguageIntentVector() public view {
        bytes32 salt = 0x1111111111111111111111111111111111111111111111111111111111111111;
        bytes32 next = 0x2222222222222222222222222222222222222222222222222222222222222222;
        bytes32 expected = 0xa8417bb7aa23bc466a754aea261a21a21ad352ac433e4025789ad2e39c762149;
        assertEq(vault.computeIntent(salt, address(0xB2), 1 ether, address(0xD4), next, 7), expected);
        assertEq(_intent(salt, address(0xB2), 1 ether, address(0xD4), next, 7), expected);
    }

    // ---------------------------------------------------------------- deposit / setup

    function test_depositAndCommit() public {
        bytes32 c0 = _c(SALT0, alice, bob, 1 ether, 0);
        vm.expectEmit(true, true, true, true);
        emit QwardVault.CommitmentUpdated(alice, bytes32(0), c0, 0);
        vm.expectEmit(true, true, true, true);
        emit QwardVault.Deposited(alice, address(0), 2 ether);
        _aliceDeposits(2 ether, c0);

        assertEq(vault.commitments(alice), c0);
        assertEq(vault.nonces(alice), 0);
        assertEq(vault.balances(alice, address(0)), 2 ether);
        assertEq(vault.activeAssetCount(alice), 1);
        assertEq(address(vault).balance, 2 ether);
    }

    function test_revert_depositAndCommit_zeroCommitment() public {
        vm.prank(alice);
        vm.expectRevert(QwardVault.ZeroCommitment.selector);
        vault.depositAndCommit{value: 1 ether}(bytes32(0));
    }

    function test_revert_depositAndCommit_zeroValue() public {
        vm.prank(alice);
        vm.expectRevert(QwardVault.ZeroAmount.selector);
        vault.depositAndCommit(_c(SALT0, alice, bob, 1 ether, 0));
    }

    function test_revert_cannotOverwriteCommitmentWithoutPreimage() public {
        _aliceDeposits(1 ether, _c(SALT0, alice, bob, 1 ether, 0));
        bytes32 attackerChosen = _c(SALT1, alice, mallory, 1 ether, 0);

        vm.startPrank(alice);
        vm.expectRevert(QwardVault.CommitmentAlreadySet.selector);
        vault.setCommitment(attackerChosen);
        vm.expectRevert(QwardVault.CommitmentAlreadySet.selector);
        vault.depositAndCommit{value: 1 ether}(attackerChosen);
        vm.stopPrank();
    }

    function test_topUpRequiresExpectedCommitment() public {
        bytes32 c0 = _c(SALT0, alice, bob, 2 ether, 0);
        vm.prank(alice);
        vm.expectRevert(QwardVault.NoCommitment.selector);
        vault.deposit{value: 1 ether}(c0);

        _aliceDeposits(1 ether, c0);
        vm.prank(alice);
        vm.expectRevert(QwardVault.CommitmentMismatch.selector);
        vault.deposit{value: 1 ether}(keccak256("something else"));

        vm.prank(alice);
        vault.deposit{value: 1 ether}(c0);
        assertEq(vault.balances(alice, address(0)), 2 ether);
    }

    /// Audit regression: a key holder installs their own commitment on an empty account;
    /// the owner's top-up names the commitment they made, so it is rejected instead of
    /// landing under the attacker's.
    function test_revert_topUpUnderForeignCommitment() public {
        bytes32 thiefC = _c(SALT2, alice, mallory, 5 ether, 0);
        vm.prank(alice); // attacker holding alice's key
        vault.setCommitment(thiefC);

        bytes32 aliceExpects = _c(SALT0, alice, bob, 5 ether, 0);
        vm.prank(alice);
        vm.expectRevert(QwardVault.CommitmentMismatch.selector);
        vault.deposit{value: 5 ether}(aliceExpects);
        assertEq(address(vault).balance, 0);
    }

    function test_revert_plainTransferRejected() public {
        vm.prank(alice);
        (bool ok,) = address(vault).call{value: 1 ether}("");
        assertFalse(ok);
    }

    // ---------------------------------------------------------------- announcement

    function test_revert_announceWithoutCommitment() public {
        vm.prank(alice);
        vm.expectRevert(QwardVault.NoCommitment.selector);
        vault.announceWithdrawal(keccak256("x"));
    }

    function test_revert_announceZero() public {
        _aliceDeposits(1 ether, _c(SALT0, alice, bob, 1 ether, 0));
        vm.prank(alice);
        vm.expectRevert(QwardVault.ZeroIntent.selector);
        vault.announceWithdrawal(bytes32(0));
    }

    function test_revert_withdrawWithoutAnnouncement() public {
        _aliceDeposits(1 ether, _c(SALT0, alice, bob, 1 ether, 0));
        vm.prank(alice);
        vm.expectRevert(QwardVault.NoAnnouncement.selector);
        vault.withdrawWithSecret(SALT0, bob, 1 ether, SALT2);
    }

    function test_revert_revealInAnnouncementBlock() public {
        _aliceDeposits(2 ether, _c(SALT0, alice, bob, 1 ether, 0));
        bytes32 i = _intent(SALT0, bob, 1 ether, address(0), SALT2, 0);
        vm.startPrank(alice);
        vault.announceWithdrawal(i);
        vm.expectRevert(QwardVault.AnnouncedThisBlock.selector);
        vault.withdrawWithSecret(SALT0, bob, 1 ether, SALT2);
        vm.stopPrank();
    }

    /// Audit regression: the attacker holds alice's key and copies the salt from her pending
    /// reveal. Swapping in their own nextCommitment fails, and they cannot re-announce while
    /// her announcement is pending.
    function test_revert_nextCommitmentHijack() public {
        _aliceDeposits(10 ether, _c(SALT0, alice, bob, 1 ether, 0));
        bytes32 honestNext = _c(SALT1, alice, bob, 9 ether, 1);
        _announce(alice, SALT0, bob, 1 ether, address(0), honestNext);

        bytes32 thiefNext = _c(SALT2, alice, mallory, 9 ether, 1);
        vm.prank(alice);
        vm.expectRevert(QwardVault.IntentMismatch.selector);
        vault.withdrawWithSecret(SALT0, bob, 1 ether, thiefNext);

        bytes32 thiefIntent = _intent(SALT0, bob, 1 ether, address(0), thiefNext, 0);
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(QwardVault.AnnouncementPending.selector, block.timestamp + 1 days));
        vault.announceWithdrawal(thiefIntent);

        // The honest reveal still goes through and installs alice's next commitment.
        vm.prank(alice);
        vault.withdrawWithSecret(SALT0, bob, 1 ether, honestNext);
        assertEq(vault.commitments(alice), honestNext);
        (bytes32 h,,) = vault.intents(alice);
        assertEq(h, bytes32(0), "announcement cleared");
    }

    function test_announcementReplaceableAfterTtl() public {
        _aliceDeposits(1 ether, _c(SALT0, alice, bob, 1 ether, 0));
        vm.prank(alice);
        vault.announceWithdrawal(keccak256("typo"));
        vm.warp(block.timestamp + 1 days);
        vm.roll(block.number + 1);
        _withdraw(alice, SALT0, bob, 1 ether, bytes32(0));
        assertEq(bob.balance, 1 ether);
    }

    // ---------------------------------------------------------------- withdraw

    function test_withdraw_validPreimage_rotatesAndIncrementsNonce() public {
        _aliceDeposits(3 ether, _c(SALT0, alice, bob, 1 ether, 0));
        bytes32 c1 = _c(SALT1, alice, bob, 2 ether, 1);

        _announce(alice, SALT0, bob, 1 ether, address(0), c1);
        vm.expectEmit(true, true, true, true);
        emit QwardVault.Withdrawn(alice, bob, address(0), 1 ether, 0);
        vm.prank(alice);
        vault.withdrawWithSecret(SALT0, bob, 1 ether, c1);

        assertEq(bob.balance, 1 ether);
        assertEq(vault.nonces(alice), 1);
        assertEq(vault.commitments(alice), c1);
        assertEq(vault.balances(alice, address(0)), 2 ether);

        // Second hop with the rotated commitment, closing the account.
        _withdraw(alice, SALT1, bob, 2 ether, bytes32(0));
        assertEq(bob.balance, 3 ether);
        assertEq(vault.nonces(alice), 2);
        assertEq(vault.commitments(alice), bytes32(0));
        assertEq(vault.activeAssetCount(alice), 0);
    }

    function test_revert_invalidSecret() public {
        _aliceDeposits(1 ether, _c(SALT0, alice, bob, 1 ether, 0));
        vm.prank(alice);
        vm.expectRevert(QwardVault.InvalidPreimage.selector);
        vault.withdrawWithSecret(SALT1, bob, 1 ether, SALT2);
    }

    function test_revert_wrongAmount() public {
        _aliceDeposits(2 ether, _c(SALT0, alice, bob, 1 ether, 0));
        vm.prank(alice);
        vm.expectRevert(QwardVault.InvalidPreimage.selector);
        vault.withdrawWithSecret(SALT0, bob, 2 ether, SALT2);
    }

    function test_revert_wrongRecipient() public {
        _aliceDeposits(1 ether, _c(SALT0, alice, bob, 1 ether, 0));
        vm.prank(alice);
        vm.expectRevert(QwardVault.InvalidPreimage.selector);
        vault.withdrawWithSecret(SALT0, mallory, 1 ether, SALT2);
    }

    function test_revert_otherSenderCannotUseRevealedSalt() public {
        _aliceDeposits(1 ether, _c(SALT0, alice, bob, 1 ether, 0));
        // Mallory copies Alice's revealed salt from the mempool: the hash binds msg.sender, so it fails.
        vm.prank(mallory);
        vm.expectRevert(QwardVault.NoCommitment.selector);
        vault.withdrawWithSecret(SALT0, bob, 1 ether, SALT2);

        vm.prank(mallory);
        vault.depositAndCommit{value: 1 ether}(keccak256("mallory"));
        vm.prank(mallory);
        vm.expectRevert(QwardVault.InvalidPreimage.selector);
        vault.withdrawWithSecret(SALT0, bob, 1 ether, SALT2);
    }

    function test_revert_replay() public {
        bytes32 c0 = _c(SALT0, alice, bob, 1 ether, 0);
        _aliceDeposits(3 ether, c0);
        _withdraw(alice, SALT0, bob, 1 ether, _c(SALT1, alice, bob, 1 ether, 1));

        // Replaying the same preimage fails: commitment rotated and nonce advanced.
        vm.prank(alice);
        vm.expectRevert(QwardVault.InvalidPreimage.selector);
        vault.withdrawWithSecret(SALT0, bob, 1 ether, c0);
    }

    function test_revert_staleNonceEvenIfCommitmentReused() public {
        // Alice (mistakenly) rotates to a commitment computed with the old nonce 0.
        bytes32 c0 = _c(SALT0, alice, bob, 1 ether, 0);
        _aliceDeposits(3 ether, c0);
        _withdraw(alice, SALT0, bob, 1 ether, c0);
        // Nonce is now 1, so the old preimage no longer hashes to the stored commitment.
        vm.prank(alice);
        vm.expectRevert(QwardVault.InvalidPreimage.selector);
        vault.withdrawWithSecret(SALT0, bob, 1 ether, c0);
    }

    function test_revert_insufficientBalance() public {
        _aliceDeposits(1 ether, _c(SALT0, alice, bob, 2 ether, 0));
        _announce(alice, SALT0, bob, 2 ether, address(0), SALT2);
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(QwardVault.InsufficientBalance.selector, 1 ether, 2 ether));
        vault.withdrawWithSecret(SALT0, bob, 2 ether, SALT2);
    }

    function test_revert_closeWhileFunded() public {
        _aliceDeposits(2 ether, _c(SALT0, alice, bob, 1 ether, 0));
        _announce(alice, SALT0, bob, 1 ether, address(0), bytes32(0));
        vm.prank(alice);
        vm.expectRevert(QwardVault.CommitmentRequiredWhileFunded.selector);
        vault.withdrawWithSecret(SALT0, bob, 1 ether, bytes32(0));
    }

    function test_revert_reentrancy() public {
        ReentrantRecipient attacker = new ReentrantRecipient(vault);
        _aliceDeposits(2 ether, _c(SALT0, alice, address(attacker), 1 ether, 0));
        attacker.arm(SALT0, 1 ether);
        _announce(alice, SALT0, address(attacker), 1 ether, address(0), SALT2);
        vm.prank(alice);
        // Re-entry reverts inside receive(), so the outer native transfer fails.
        vm.expectRevert(QwardVault.TransferFailed.selector);
        vault.withdrawWithSecret(SALT0, address(attacker), 1 ether, SALT2);
    }

    // ---------------------------------------------------------------- ERC-20

    function test_erc20_depositAndWithdraw() public {
        bytes32 c0 = _cErc(SALT0, alice, bob, 100e18, 0);
        token.mint(alice, 500e18);
        vm.startPrank(alice);
        token.approve(address(vault), 500e18);
        vault.depositErc20AndCommit(address(token), 300e18, c0);
        vault.depositErc20(address(token), 200e18, c0);
        vm.stopPrank();
        assertEq(vault.balances(alice, address(token)), 500e18);

        _withdrawErc(alice, SALT0, bob, 100e18, _cErc(SALT1, alice, bob, 400e18, 1));
        assertEq(token.balanceOf(bob), 100e18);
        assertEq(vault.nonces(alice), 1);

        _withdrawErc(alice, SALT1, bob, 400e18, bytes32(0));
        assertEq(token.balanceOf(bob), 500e18);
        assertEq(vault.activeAssetCount(alice), 0);
    }

    function test_revert_erc20IntentBindsToken() public {
        token.mint(alice, 10e18);
        vm.startPrank(alice);
        token.approve(address(vault), 10e18);
        vault.depositErc20AndCommit(address(token), 10e18, _cErc(SALT0, alice, bob, 10e18, 0));
        vm.stopPrank();
        // Announced as a native withdrawal: the ERC-20 reveal does not match it.
        _announce(alice, SALT0, bob, 10e18, address(0), bytes32(0));
        vm.prank(alice);
        vm.expectRevert(QwardVault.IntentMismatch.selector);
        vault.withdrawErc20WithSecret(address(token), SALT0, bob, 10e18, bytes32(0));
    }

    function test_revert_nativeCommitmentCannotWithdrawErc20() public {
        token.mint(alice, 10e18);
        vm.startPrank(alice);
        token.approve(address(vault), 10e18);
        vault.depositErc20AndCommit(address(token), 10e18, _c(SALT0, alice, bob, 10e18, 0));
        vm.expectRevert(QwardVault.InvalidPreimage.selector);
        vault.withdrawErc20WithSecret(address(token), SALT0, bob, 10e18, SALT2);
        vm.stopPrank();
    }

    function test_mixedAssets_closeBlockedUntilAllEmpty() public {
        bytes32 c0 = _c(SALT0, alice, bob, 1 ether, 0);
        token.mint(alice, 10e18);
        vm.startPrank(alice);
        token.approve(address(vault), 10e18);
        vault.depositAndCommit{value: 1 ether}(c0);
        vault.depositErc20(address(token), 10e18, c0);
        vm.stopPrank();
        assertEq(vault.activeAssetCount(alice), 2);

        _announce(alice, SALT0, bob, 1 ether, address(0), bytes32(0));
        vm.prank(alice);
        vm.expectRevert(QwardVault.CommitmentRequiredWhileFunded.selector);
        vault.withdrawWithSecret(SALT0, bob, 1 ether, bytes32(0));

        vm.warp(block.timestamp + 1 days); // let the unused announcement expire
        _withdraw(alice, SALT0, bob, 1 ether, _cErc(SALT1, alice, bob, 10e18, 1));
        _withdrawErc(alice, SALT1, bob, 10e18, bytes32(0));
        assertEq(vault.activeAssetCount(alice), 0);
    }

    // ---------------------------------------------------------------- fuzz

    function testFuzz_withdrawRoundTrip(bytes32 salt, uint96 deposit_, uint96 amount, address recipient) public {
        vm.assume(recipient.code.length == 0 && uint160(recipient) > 0x100 && recipient != address(vault));
        vm.assume(recipient != address(vm) && recipient != CONSOLE);
        deposit_ = uint96(bound(deposit_, 1, 50 ether));
        amount = uint96(bound(amount, 1, deposit_));

        _aliceDeposits(deposit_, _c(salt, alice, recipient, amount, 0));
        uint256 before = recipient.balance;
        _withdraw(alice, salt, recipient, amount, keccak256(abi.encode(salt)));
        assertEq(recipient.balance - before, amount);
        assertEq(vault.balances(alice, address(0)), uint256(deposit_) - amount);
        assertEq(vault.nonces(alice), 1);
    }
}
