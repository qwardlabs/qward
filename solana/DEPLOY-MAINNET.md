# Deploy the Solana vault to mainnet

The program is deployed with your own wallet, which becomes its upgrade authority.

## Cost
Rent for a 27 KB program is about 0.2 SOL, locked in the program account (returned if the program is ever closed).
During the deploy a temporary buffer holds another ~0.2 SOL, refunded at the end, so have about 0.45 SOL available.

## Steps (Windows, PowerShell)
1. Install the Solana CLI from the official release: https://docs.anza.xyz/cli/install
2. Download `qwardlabs_sol_vault.so` from the latest successful `solana-devnet` run (Actions tab, artifact `qwardlabs_sol_vault`), and check its SHA-256 against the `.sha256` file.
3. Use a deployer keypair that only you control:
   - `solana-keygen new -o deployer.json` creates a new one. Fund it with ~0.45 SOL from your wallet.
4. Create a program id: `solana-keygen new -o program.json --no-bip39-passphrase` (keep this file; it is the program's address).
5. Deploy:
   ```powershell
   solana config set --url mainnet-beta --keypair deployer.json
   solana program deploy qwardlabs_sol_vault.so --program-id program.json --with-compute-unit-price 5000 --max-sign-attempts 50
   ```
6. Optional: move the upgrade authority to your main wallet:
   `solana program set-upgrade-authority <PROGRAM_ID> --new-upgrade-authority <YOUR_WALLET>`
7. Send the program id to be added to the site and README.

If a deploy is interrupted, `solana program show --buffers` lists leftover buffers and `solana program close --buffers` refunds them.
