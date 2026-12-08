// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Script, console2} from "forge-std/Script.sol";
import {QwardVault} from "../src/QwardVault.sol";

/// Usage:
///   forge script script/Deploy.s.sol --rpc-url robinhood --broadcast --account <keystore-name>
contract Deploy is Script {
    function run() external returns (QwardVault vault) {
        vm.startBroadcast();
        vault = new QwardVault();
        vm.stopBroadcast();
        console2.log("QwardVault deployed at", address(vault));
        console2.log("chain id", block.chainid);
    }
}
