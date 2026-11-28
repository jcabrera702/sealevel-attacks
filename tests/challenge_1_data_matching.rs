use litesvm::LiteSVM;
use solana_account::Account;
use solana_address::Address;
use solana_instruction::{AccountMeta, Instruction};
use solana_keypair::Keypair;
use solana_signer::Signer;
use solana_transaction::Transaction;
use std::str::FromStr;

#[test]
fn test_account_data_matching_exploit() {
    let mut svm = LiteSVM::new();

    let program_bytes = std::fs::read(
        "../sealevel-attacks/programs/1-account-data-matching/insecure/target/deploy/account_data_matching_insecure.so",
    )
    .expect("Failed to read .so file from disk");

    let proram_id = Address::from_str("Fg6PaFpoGXkYsidMpWTK6W2BeZ7FEfcYkg476zPFsLnS").unwrap();
    let bpf_loader_v2 = Address::from_str("BPFLoader2111111111111111111111111111111111").unwrap();

    svm.set_account(
        program_id,
        Account {
            lamports: 1_000_000_000,
            data: program_bytes,
            owner: bpf_loader_v2,
            executable: true,
            rent_epoch: 0,
        },
    )
    .expect("Failed to load program account into LiteSVM");
    
    // Generate keypairs and token mint as well as an address of 
    // where the victims token account will live on the ledger
    let attacker = Keypair::new();
    let victim = Keypair::new();
    let mint = Address::new_unique();
    let victim_token_account = Address::new_unique();

    svm.airdrop(&attacker.pubkey(), 1_000_000_000).unwrap();
}
