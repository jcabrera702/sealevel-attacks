use litesvm::LiteSVM;
use solana_account::Account;
use solana_address::Address;
use solana_instruction::{AccountMeta, Instruction};
use solana_keypair::Keypair;
use solana_signer::Signer;
use solana_transaction::Transaction;
use std::str::FromStr;

#[test]
fn test_owner_checks_exploit(){

    let mut svm = LiteSVM::new();
    let program_bytes = std::fs::read(
        "../programs/2-owner-checks/insecure/target/deploy/owner_checks_insecure.so",
    )
    .expect("Failed to read .so file from disk");

    let program_id = Address::from_str("Fg6PaFpoGXkYsidMpWTK6W2BeZ7FEfcYkg476zPFsLnS").unwrap();
    
    svm.add_program(program_id, &program_bytes)
        .expect("Failed to load program into LiteSVM");

    let attacker = Keypair:: new();
    let mint = Address::new_unique();
    let fake_token_account = Address::new_unique();

    svm.airdrop(&attacker.pubkey(), 1_000_000_000).unwrap();
}