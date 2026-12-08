// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {QwardAccount} from "../src/QwardAccount.sol";
import {QwardVault} from "../src/QwardVault.sol";

/// Off-chain signer, written independently of the contract's verifier (mirrors cli/src/wots.rs).
library Wots {
    uint256 constant CHAINS = 67;

    function seedOf(bytes32 master) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked("qward-wots-seed", master));
    }

    function secret(bytes32 master, uint256 k, uint256 i) internal pure returns (bytes32) {
        return keccak256(abi.encode(keccak256("qward-wots-sk"), master, k, i));
    }

    function step(bytes32 seed, bytes32 x, uint256 i, uint256 j) internal pure returns (bytes32) {
        return keccak256(abi.encode(seed, x, i * 256 + j));
    }

    function chainTo(bytes32 seed, bytes32 x, uint256 i, uint256 from, uint256 to) internal pure returns (bytes32) {
        for (uint256 j = from; j < to; j++) {
            x = step(seed, x, i, j);
        }
        return x;
    }

    function pkHash(bytes32 master, uint256 k) internal pure returns (bytes32) {
        bytes32 seed = seedOf(master);
        bytes memory ends;
        for (uint256 i; i < CHAINS; i++) {
            ends = bytes.concat(ends, chainTo(seed, secret(master, k, i), i, 0, 15));
        }
        return keccak256(ends);
    }

    function digitsOf(bytes32 m) internal pure returns (uint256[CHAINS] memory d) {
        uint256 sum;
        for (uint256 i; i < 32; i++) {
            uint8 b = uint8(m[i]);
            d[2 * i] = b >> 4;
            d[2 * i + 1] = b & 0x0f;
            sum += 30 - (b >> 4) - (b & 0x0f);
        }
        d[64] = sum / 256;
        d[65] = (sum / 16) % 16;
        d[66] = sum % 16;
    }

    function sign(bytes32 master, uint256 k, bytes32 m) internal pure returns (bytes32[CHAINS] memory sig) {
        bytes32 seed = seedOf(master);
        uint256[CHAINS] memory d = digitsOf(m);
        for (uint256 i; i < CHAINS; i++) {
            sig[i] = chainTo(seed, secret(master, k, i), i, 0, d[i]);
        }
    }
}

contract Token {
    mapping(address => uint256) public balanceOf;

    function mint(address to, uint256 v) external {
        balanceOf[to] += v;
    }

    function transfer(address to, uint256 v) external returns (bool) {
        balanceOf[msg.sender] -= v;
        balanceOf[to] += v;
        return true;
    }
}

/// Spender that tries to spend again while receiving ETH.
contract GreedySpender {
    QwardAccount public acct;

    function setAcct(QwardAccount a) external {
        acct = a;
    }

    function go(uint256 v) external {
        acct.spend(address(this), v);
    }

    receive() external payable {
        acct.spend(address(this), msg.value);
    }
}

/// Returns (or reverts with) a huge payload, to try to make the caller run out of gas while copying it.
contract Bomb {
    fallback() external payable {
        assembly {
            revert(0, 60000)
        }
    }
}

/// Fails unless it receives at least `min` gas.
contract Gauge {
    uint256 public hits;

    function need(uint256 min, bytes calldata) external {
        require(gasleft() >= min, "starved");
        hits++;
    }
}

/// Burns every unit of gas it receives.
contract Burner {
    fallback() external payable {
        while (true) {}
    }
}

contract Sink {
    uint256 public got;

    function take(uint256 v) external payable {
        got = v;
    }

    function boom() external pure {
        revert("boom");
    }
}

contract QwardAccountTest is Test {
    uint256 constant G = 300_000; // gas limit signed into every test message
    bytes32 constant MASTER = bytes32(uint256(0x1111111111111111111111111111111111111111111111111111111111111111));
    QwardAccount acct;
    Sink sink;
    address bob = makeAddr("bob");
    address relayer = makeAddr("relayer");

    function setUp() public {
        acct = new QwardAccount(Wots.seedOf(MASTER), Wots.pkHash(MASTER, 0));
        vm.deal(address(acct), 10 ether);
        sink = new Sink();
    }

    function _signed(uint256 k, address to, uint256 value, bytes memory callData)
        internal
        view
        returns (bytes32 next, bytes32[67] memory sig)
    {
        next = Wots.pkHash(MASTER, k + 1);
        sig = Wots.sign(MASTER, k, acct.messageHash(to, value, callData, G, next, k));
    }

    function test_crossLanguageMessageVector() public {
        // Same value asserted in cli/src/wots.rs (message_vector_v2); computed independently with
        // cast abi-encode + cast keccak (see docs/upstream/audit-2026-12.md, R-4).
        vm.chainId(46630);
        address at = address(0xc3);
        vm.etch(at, address(acct).code);
        bytes32 m = QwardAccount(payable(at))
            .messageHash(
                address(0xb2),
                1 ether,
                hex"010203",
                200_000,
                bytes32(uint256(0x2222222222222222222222222222222222222222222222222222222222222222)),
                5
            );
        assertEq(m, 0x7015b07698eef26679652b08398242deda77aaa42be10ab57a9c8cdb9ec25e9f);
        assertEq(acct.EXECUTE_TYPEHASH(), 0x4063005a18f3ed2ea4082aa416b0adf465bd6899aad9db8d31424a5394c6c3c3);
    }

    function test_crossLanguageWotsVector() public pure {
        // Same values are asserted in cli/src/wots.rs (wots_vector).
        assert(Wots.seedOf(MASTER) == 0xd1b7870b40d9b22b2f4f5108f350f9834b345e21161c17dabd2792cb00776386);
        assert(Wots.pkHash(MASTER, 0) == 0x57311c5188d052c65ebbbb83d30e0c8beb76e68000ac753726c3979129aaef3d);
    }

    function test_executeTransfersAndRotates() public {
        (bytes32 next, bytes32[67] memory sig) = _signed(0, bob, 1 ether, "");
        vm.prank(relayer);
        (bool ok,) = acct.execute(bob, 1 ether, "", G, next, sig);
        assertTrue(ok);
        assertEq(bob.balance, 1 ether);
        assertEq(acct.nonce(), 1);
        assertEq(acct.pkHash(), next);

        // Second execution with key 1.
        (bytes32 next2, bytes32[67] memory sig2) = _signed(1, address(sink), 0, abi.encodeCall(Sink.take, (42)));
        acct.execute(address(sink), 0, abi.encodeCall(Sink.take, (42)), G, next2, sig2);
        assertEq(sink.got(), 42);
        assertEq(acct.nonce(), 2);
    }

    function test_replayRejected() public {
        (bytes32 next, bytes32[67] memory sig) = _signed(0, bob, 1 ether, "");
        acct.execute(bob, 1 ether, "", G, next, sig);
        vm.expectRevert(QwardAccount.SameKey.selector); // the old message names the now-current key as next
        acct.execute(bob, 1 ether, "", G, next, sig);
    }

    function test_submitterCannotChangeSignedFields() public {
        (bytes32 next, bytes32[67] memory sig) = _signed(0, bob, 1 ether, "");
        vm.startPrank(relayer);
        vm.expectRevert(QwardAccount.InvalidSignature.selector);
        acct.execute(relayer, 1 ether, "", G, next, sig);
        vm.expectRevert(QwardAccount.InvalidSignature.selector);
        acct.execute(bob, 2 ether, "", G, next, sig);
        vm.expectRevert(QwardAccount.InvalidSignature.selector);
        acct.execute(bob, 1 ether, hex"00", G, next, sig);
        vm.expectRevert(QwardAccount.InvalidSignature.selector);
        acct.execute(bob, 1 ether, "", G, keccak256("attacker key"), sig);
        vm.stopPrank();
    }

    function test_failedInnerCallStillConsumesKey() public {
        bytes memory data = abi.encodeCall(Sink.boom, ());
        (bytes32 next, bytes32[67] memory sig) = _signed(0, address(sink), 0, data);
        (bool ok, bytes memory ret) = acct.execute(address(sink), 0, data, G, next, sig);
        assertFalse(ok);
        assertEq(ret, abi.encodeWithSignature("Error(string)", "boom"));
        assertEq(acct.nonce(), 1);
        assertEq(acct.pkHash(), next);

        // Value larger than the balance: inner call fails, key still rotates.
        (bytes32 next2, bytes32[67] memory sig2) = _signed(1, bob, 100 ether, "");
        (ok,) = acct.execute(bob, 100 ether, "", G, next2, sig2);
        assertFalse(ok);
        assertEq(acct.nonce(), 2);
    }

    function test_zeroNextKeyRejected() public {
        bytes32[67] memory sig = Wots.sign(MASTER, 0, acct.messageHash(bob, 0, "", G, bytes32(0), 0));
        vm.expectRevert(QwardAccount.ZeroPublicKey.selector);
        acct.execute(bob, 0, "", G, bytes32(0), sig);
        vm.expectRevert(QwardAccount.ZeroPublicKey.selector);
        new QwardAccount(bytes32(0), bytes32(0));
    }

    function test_digitsMatchIndependentSigner() public view {
        bytes32 m = keccak256("digits");
        uint8[67] memory a = acct.digits(m);
        uint256[67] memory b = Wots.digitsOf(m);
        for (uint256 i; i < 67; i++) {
            assertEq(uint256(a[i]), b[i]);
        }
        // All-zero message: checksum = 64 * 15 = 960 = 0x3c0.
        a = acct.digits(bytes32(0));
        assertEq(a[64], 3);
        assertEq(a[65], 12);
        assertEq(a[66], 0);
    }

    function test_worksAsVaultDepositor() public {
        QwardVault vault = new QwardVault();
        bytes32 c = vault.computeCommitment(bytes32(uint256(7)), address(acct), bob, 1 ether, 0);
        bytes memory data = abi.encodeCall(QwardVault.depositAndCommit, (c));
        (bytes32 next, bytes32[67] memory sig) = _signed(0, address(vault), 1 ether, data);
        (bool ok,) = acct.execute(address(vault), 1 ether, data, G, next, sig);
        assertTrue(ok);
        assertEq(vault.balances(address(acct), address(0)), 1 ether);
        assertEq(vault.commitments(address(acct)), c);
    }

    function test_receiveEmits() public {
        vm.deal(bob, 1 ether);
        vm.prank(bob);
        (bool ok,) = address(acct).call{value: 1 ether}("");
        assertTrue(ok);
        assertEq(address(acct).balance, 11 ether);
    }

    // ---------------------------------------------------------------- guardian and allowances

    uint256 selfKey; // next key index used by _self()

    /// Signs and executes a call from the account to itself (the only way to change settings).
    function _self(bytes memory data) internal returns (bool ok) {
        (bytes32 next, bytes32[67] memory sig) = _signed(selfKey, address(acct), 0, data);
        (ok,) = acct.execute(address(acct), 0, data, G, next, sig);
        selfKey++;
    }

    function test_settingsOnlyThroughSignedExecute() public {
        vm.expectRevert(QwardAccount.OnlySelf.selector);
        acct.setGuardian(bob, bob);
        vm.expectRevert(QwardAccount.OnlySelf.selector);
        acct.setAllowance(bob, address(0), address(0), 1 ether, uint64(block.timestamp + 1 days));
        assertTrue(_self(abi.encodeCall(QwardAccount.setGuardian, (relayer, bob))));
        assertEq(acct.guardian(), relayer);
        assertEq(acct.home(), bob);
    }

    function test_guardianCanOnlyEvacuateHome() public {
        address cold = makeAddr("cold");
        _self(abi.encodeCall(QwardAccount.setGuardian, (relayer, cold)));
        vm.prank(bob);
        vm.expectRevert(QwardAccount.OnlyGuardian.selector);
        acct.evacuate(address(0));
        // The guardian cannot change settings either.
        vm.prank(relayer);
        vm.expectRevert(QwardAccount.OnlySelf.selector);
        acct.setGuardian(relayer, relayer);

        vm.prank(relayer);
        assertEq(acct.evacuate(address(0)), 10 ether);
        assertEq(cold.balance, 10 ether);
        assertEq(address(acct).balance, 0);

        Token t = new Token();
        t.mint(address(acct), 500);
        vm.prank(relayer);
        acct.evacuate(address(t));
        assertEq(t.balanceOf(cold), 500);
    }

    function test_guardianSettingsValidated() public {
        assertFalse(_self(abi.encodeCall(QwardAccount.setGuardian, (relayer, address(0))))); // inner reverts, key still used
        assertFalse(_self(abi.encodeCall(QwardAccount.setGuardian, (relayer, address(acct)))));
        assertEq(acct.guardian(), address(0));
        _self(abi.encodeCall(QwardAccount.setGuardian, (relayer, bob)));
        _self(abi.encodeCall(QwardAccount.setGuardian, (address(0), address(0))));
        vm.prank(relayer);
        vm.expectRevert(QwardAccount.OnlyGuardian.selector);
        acct.evacuate(address(0));
    }

    function test_allowanceDailyLimit() public {
        address agent = makeAddr("agent");
        _self(
            abi.encodeCall(
                QwardAccount.setAllowance, (agent, address(0), address(0), 1 ether, uint64(block.timestamp + 3 days))
            )
        );
        assertEq(acct.allowanceLeft(agent), 1 ether);
        vm.startPrank(agent);
        acct.spend(bob, 0.6 ether);
        vm.expectRevert(abi.encodeWithSelector(QwardAccount.OverDailyLimit.selector, 0.4 ether));
        acct.spend(bob, 0.5 ether);
        acct.spend(bob, 0.4 ether);
        assertEq(bob.balance, 1 ether);
        // Next UTC day resets the limit.
        vm.warp(block.timestamp + 1 days);
        acct.spend(bob, 1 ether);
        // Expiry ends it.
        vm.warp(block.timestamp + 2 days);
        vm.expectRevert(QwardAccount.AllowanceExpired.selector);
        acct.spend(bob, 1);
        vm.stopPrank();
        assertEq(acct.allowanceLeft(agent), 0);
    }

    function test_allowanceRecipientRevokeAndStrangers() public {
        address agent = makeAddr("agent");
        _self(
            abi.encodeCall(
                QwardAccount.setAllowance, (agent, address(0), bob, 1 ether, uint64(block.timestamp + 1 days))
            )
        );
        vm.prank(agent);
        vm.expectRevert(QwardAccount.WrongRecipient.selector);
        acct.spend(relayer, 1);
        vm.prank(relayer);
        vm.expectRevert(QwardAccount.NoAllowance.selector);
        acct.spend(relayer, 1);
        _self(abi.encodeCall(QwardAccount.setAllowance, (agent, address(0), bob, 0, 0)));
        vm.prank(agent);
        vm.expectRevert(QwardAccount.NoAllowance.selector);
        acct.spend(bob, 1);
    }

    function test_tokenAllowance() public {
        Token t = new Token();
        t.mint(address(acct), 1000);
        address agent = makeAddr("agent");
        _self(
            abi.encodeCall(
                QwardAccount.setAllowance, (agent, address(t), address(0), 300, uint64(block.timestamp + 1 days))
            )
        );
        vm.prank(agent);
        acct.spend(bob, 300);
        assertEq(t.balanceOf(bob), 300);
        assertEq(address(acct).balance, 10 ether); // ETH untouched
    }

    function test_spendCannotReenter() public {
        GreedySpender g = new GreedySpender();
        g.setAcct(acct);
        _self(
            abi.encodeCall(
                QwardAccount.setAllowance,
                (address(g), address(0), address(0), 1 ether, uint64(block.timestamp + 1 days))
            )
        );
        vm.expectRevert(QwardAccount.TransferFailed.selector); // the nested spend reverts, so the ETH transfer fails
        g.go(0.1 ether);
        assertEq(acct.allowanceLeft(address(g)), 1 ether);
    }

    function testFuzz_allowanceNeverExceedsDailyLimit(uint96[6] memory amounts) public {
        address agent = makeAddr("agent");
        _self(
            abi.encodeCall(
                QwardAccount.setAllowance, (agent, address(0), address(0), 1 ether, uint64(block.timestamp + 1 days))
            )
        );
        uint256 sent;
        for (uint256 i; i < amounts.length; i++) {
            uint256 v = uint256(amounts[i]) % 0.7 ether;
            vm.prank(agent);
            try acct.spend(bob, v) {
                sent += v;
            } catch {}
        }
        assertLe(sent, 1 ether);
        assertEq(bob.balance, sent);
    }

    // ---------------------------------------------------------------- audit fixes

    function test_lowGasSubmissionRevertsAndKeepsKey() public {
        bytes memory data = abi.encodeCall(Sink.take, (7));
        (bytes32 next, bytes32[67] memory sig) = _signed(0, address(sink), 0, data);
        // A relayer that sends too little gas cannot burn the key with a starved inner call (A-1).
        vm.expectRevert(QwardAccount.NotEnoughGas.selector);
        acct.execute{gas: 330_000}(address(sink), 0, data, G, next, sig);
        assertEq(acct.nonce(), 0);
        // The same signed message goes through with enough gas.
        (bool ok,) = acct.execute(address(sink), 0, data, G, next, sig);
        assertTrue(ok);
        assertEq(sink.got(), 7);
    }

    function test_largeCalldataCannotStarveCallee() public {
        Gauge g = new Gauge();
        bytes memory data = abi.encodeCall(Gauge.need, (G - 1000, new bytes(64 * 1024)));
        (bytes32 next, bytes32[67] memory sig) = _signed(0, address(g), 0, data);
        // Whatever gas the submitter picks: either the transaction reverts (key unspent) or the callee
        // receives its signed gas and succeeds. Never "key used, call starved" (review R-1).
        for (uint256 gasIn = 470_000; gasIn < 660_000; gasIn += 250) {
            try acct.execute{gas: gasIn}(address(g), 0, data, G, next, sig) returns (bool ok, bytes memory) {
                assertTrue(ok, "key used while the callee was starved");
                assertEq(g.hits(), 1);
                assertEq(acct.nonce(), 1);
                return;
            } catch {
                assertEq(acct.nonce(), 0);
            }
        }
        revert("never executed");
    }

    function test_smallCallsGetTheirSignedGas() public {
        Gauge g = new Gauge();
        bytes memory data = abi.encodeCall(Gauge.need, (G - 1000, ""));
        (bytes32 next, bytes32[67] memory sig) = _signed(0, address(g), 0, data);
        for (uint256 gasIn = 380_000; gasIn < 700_000; gasIn += 250) {
            try acct.execute{gas: gasIn}(address(g), 0, data, G, next, sig) returns (bool ok, bytes memory) {
                assertTrue(ok, "key used while the callee was starved");
                return;
            } catch {
                assertEq(acct.nonce(), 0);
            }
        }
        revert("never executed");
    }

    function test_gasBurnerCannotBlockOrStarve() public {
        // A callee that burns all its gas: once a submission lands, the key rotates and the message is used;
        // no higher gas ever reverts after a lower one landed (no way to make a signed message stuck).
        Burner b = new Burner();
        (bytes32 next, bytes32[67] memory sig) = _signed(0, address(b), 0, "");
        for (uint256 gasIn = 450_000; gasIn < 2_000_000; gasIn += 5_000) {
            try acct.execute{gas: gasIn}(address(b), 0, "", G, next, sig) returns (bool ok, bytes memory) {
                assertFalse(ok);
                assertEq(acct.nonce(), 1);
                return;
            } catch {
                assertEq(acct.nonce(), 0);
            }
        }
        revert("never landed");
    }

    function test_valueToFreshAddressAlwaysDelivered() public {
        // Worst-case CALL cost (cold account + value + new account): every landing submission delivers the ETH.
        address fresh = address(uint160(uint256(keccak256("never used before"))));
        (bytes32 next, bytes32[67] memory sig) = _signed(0, fresh, 1 ether, "");
        for (uint256 gasIn = 380_000; gasIn < 800_000; gasIn += 1_000) {
            try acct.execute{gas: gasIn}(fresh, 1 ether, "", G, next, sig) returns (bool ok, bytes memory) {
                assertTrue(ok);
                assertEq(fresh.balance, 1 ether);
                return;
            } catch {
                assertEq(acct.nonce(), 0);
            }
        }
        revert("never landed");
    }

    function test_returnBombCannotBlockRotation() public {
        Bomb b = new Bomb();
        (bytes32 next, bytes32[67] memory sig) = _signed(0, address(b), 0, "");
        (bool ok, bytes memory ret) = acct.execute{gas: 5_000_000}(address(b), 0, "", G, next, sig);
        assertFalse(ok);
        assertEq(ret.length, acct.MAX_RETURN());
        assertEq(acct.nonce(), 1);
    }

    function test_sameKeyRejected() public {
        bytes32 cur = acct.pkHash();
        bytes32[67] memory sig = Wots.sign(MASTER, 0, acct.messageHash(bob, 0, "", G, cur, 0));
        vm.expectRevert(QwardAccount.SameKey.selector);
        acct.execute(bob, 0, "", G, cur, sig);
    }

    function test_allowanceEditKeepsTodaysSpending() public {
        address agent = makeAddr("agent");
        uint64 exp = uint64(block.timestamp + 3 days);
        _self(abi.encodeCall(QwardAccount.setAllowance, (agent, address(0), address(0), 1 ether, exp)));
        vm.prank(agent);
        acct.spend(bob, 0.8 ether);
        // Changing only the recipient mid-day must not reset what was already spent (A-3).
        _self(abi.encodeCall(QwardAccount.setAllowance, (agent, address(0), bob, 1 ether, exp)));
        assertEq(acct.allowanceLeft(agent), 0.2 ether);
        // Lowering perDay below today's spending leaves nothing for today.
        _self(abi.encodeCall(QwardAccount.setAllowance, (agent, address(0), bob, 0.5 ether, exp)));
        assertEq(acct.allowanceLeft(agent), 0);
        vm.prank(agent);
        vm.expectRevert(abi.encodeWithSelector(QwardAccount.OverDailyLimit.selector, 0));
        acct.spend(bob, 1);
    }

    function test_gas_execute() public {
        (bytes32 next, bytes32[67] memory sig) = _signed(0, bob, 1 ether, "");
        uint256 g = gasleft();
        acct.execute(bob, 1 ether, "", G, next, sig);
        emit log_named_uint("execute gas (excl. calldata)", g - gasleft());
    }

    function testFuzz_signVerify(bytes32 m) public view {
        bytes32[67] memory sig = Wots.sign(MASTER, 0, m);
        assertEq(acct.recoverPkHash(m, sig), Wots.pkHash(MASTER, 0));
    }

    function testFuzz_tamperedSignatureRejected(bytes32 m, uint8 idx, bytes32 junk) public view {
        bytes32[67] memory sig = Wots.sign(MASTER, 0, m);
        uint256 i = idx % 67;
        vm.assume(junk != sig[i]);
        sig[i] = junk;
        assertTrue(acct.recoverPkHash(m, sig) != Wots.pkHash(MASTER, 0));
    }

    function testFuzz_signatureDoesNotCoverOtherMessage(bytes32 m, bytes32 other) public view {
        vm.assume(m != other);
        bytes32[67] memory sig = Wots.sign(MASTER, 0, m);
        assertTrue(acct.recoverPkHash(other, sig) != Wots.pkHash(MASTER, 0));
    }
}
