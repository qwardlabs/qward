// EVM networks scanned by default. Public RPCs: fine for a scanner, swap in your own keys for production.

export interface EvmChain {
  id: number;
  name: string;
  rpc: string;
  explorer: string;
  native: string;
}

export const EVM_CHAINS: EvmChain[] = [
  {
    id: 4663,
    name: "Robinhood Chain",
    rpc: "https://rpc.mainnet.chain.robinhood.com",
    explorer: "https://robinhoodchain.blockscout.com",
    native: "ETH",
  },
  { id: 1, name: "Ethereum", rpc: "https://ethereum-rpc.publicnode.com", explorer: "https://etherscan.io", native: "ETH" },
  { id: 42161, name: "Arbitrum One", rpc: "https://arb1.arbitrum.io/rpc", explorer: "https://arbiscan.io", native: "ETH" },
  { id: 8453, name: "Base", rpc: "https://mainnet.base.org", explorer: "https://basescan.org", native: "ETH" },
  { id: 10, name: "OP Mainnet", rpc: "https://mainnet.optimism.io", explorer: "https://optimistic.etherscan.io", native: "ETH" },
  { id: 56, name: "BNB Chain", rpc: "https://bsc-rpc.publicnode.com", explorer: "https://bscscan.com", native: "BNB" },
  {
    id: 137,
    name: "Polygon PoS",
    rpc: "https://polygon-bor-rpc.publicnode.com",
    explorer: "https://polygonscan.com",
    native: "POL",
  },
];

export const BTC_API = "https://mempool.space/api";
// The official endpoint rejects many browser requests (HTTP 403), so it is the fallback, not the default.
export const SOL_RPCS = ["https://solana-rpc.publicnode.com", "https://api.mainnet-beta.solana.com"];
