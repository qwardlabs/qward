// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Script, console2} from "forge-std/Script.sol";
import {QwardAccount} from "../src/QwardAccount.sol";

/// Usage (values from `qward account new`):
///   SEED=0x… PK_HASH=0x… forge script script/DeployAccount.s.sol --rpc-url robinhood --broadcast --account <keystore-name>
/// The deploying EOA only pays gas; it has no control over the account.
contract DeployAccount is Script {
    function run() external returns (QwardAccount account) {
        bytes32 seed = vm.envBytes32("SEED");
        bytes32 pkHash = vm.envBytes32("PK_HASH");
        vm.startBroadcast();
        account = new QwardAccount(seed, pkHash);
        vm.stopBroadcast();
        console2.log("QwardAccount deployed at", address(account));
        console2.log("chain id", block.chainid);
    }
}
