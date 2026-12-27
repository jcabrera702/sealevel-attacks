# Sealevel Attacks — Modern Anchor & LiteSVM Exploit Lab

A modernized, standalone Solana smart contract security lab based on Coral's classic `sealevel-attacks`. Every vulnerability module is migrated from legacy `ProgramResult` syntax to modern **Anchor (`0.30.1`, `Result<()>`)** and verified with custom **LiteSVM (`0.11`)** Proof-of-Concept (PoC) exploits written in Rust—enabling sub-second local execution without spinning up `solana-test-validator`.

---

## Repository Structure

```text
sealevel-attacks/
├── programs/
│   ├── 0-signer-authorization/
│   │   ├── insecure/
│   │   │   ├── Cargo.toml        # Isolated SBF crate ([workspace] at bottom)
│   │   │   └── src/lib.rs        # Vulnerable program (modern Result<()> syntax)
│   │   └── secure/
│   └── 1-account-data-matching/
│       ├── insecure/
│       │   ├── Cargo.toml        # Isolated SBF crate ([workspace] at bottom)
│       │   └── src/lib.rs        # Vulnerable program (modern Result<()> syntax)
│       └── secure/
└── tests/
    ├── Cargo.toml                # Isolated native host crate for LiteSVM ([workspace] at bottom)
    └── challenge_1_data_matching.rs
```

---

## How the Settings & Components Work Together

This architecture solves the primary friction point in Solana exploit development: **separating on-chain SBF program compilation from native host test execution** while eliminating slow local validator boot times.

### 1. Isolated Cargo Workspaces (`[workspace]`)
* **Where:** At the bottom of both `tests/Cargo.toml` and each program's `Cargo.toml` (e.g., `programs/0-signer-authorization/insecure/Cargo.toml`).
* **Why it matters:** On-chain Anchor programs compile for the Solana BPF/SBF virtual machine (`cargo build-sbf`), whereas LiteSVM test harnesses compile for your host machine's CPU (`cargo test`). Adding an empty `[workspace]` table prevents Cargo from climbing up the directory tree and merging these crates into a single dependency graph—eliminating version and target collisions between `anchor-lang = "0.30.1"` and `litesvm = "0.11"` / `solana-account = "3.2"`.

### 2. Explicit Integration Test Targets (`[[test]]`)
* **Where:** `tests/Cargo.toml`:
  ```toml
  [[test]]
  name = "challenge_1_data_matching"
  path = "challenge_1_data_matching.rs"
  ```
* **Why it matters:** By default, Cargo only auto-discovers integration tests placed inside `tests/tests/*.rs`. Explicitly declaring `[[test]]` maps files placed directly inside `tests/` so each exploit runs cleanly in isolation via `cargo test --test <name>`.

### 3. Pre-Compiled `.so` Bytecode Injection (The Code)
* **How it works:**
  1. `cargo build-sbf` compiles the Rust smart contract into raw SBF machine code at `programs/<module>/insecure/target/deploy/<program_name>.so`.
  2. Inside the LiteSVM test (`challenge_1_data_matching.rs`), `std::fs::read(...)` loads those raw bytes from disk.
  3. `svm.set_account(program_id, Account { executable: true, owner: bpf_loader, data: program_bytes, ... })` mounts the executable directly at the program's `declare_id!()` address in LiteSVM's simulated ledger.
* **Why it matters:** Zero deployment transactions, zero RPC overhead, and deterministic execution in milliseconds.

### 4. Direct Ledger State Forgery (The State)
* **How it works:** Instead of deploying the SPL Token program and sending multiple setup transactions to initialize mints and fund accounts, the exploit test manually constructs the exact 165-byte binary layout of an `spl_token::state::Account`:
  * `bytes[0..32]`: `mint` address
  * `bytes[32..64]`: `owner` (`victim.pubkey()`)
  * `bytes[64..72]`: `amount` (`1_000_000u64.to_le_bytes()`)
  * `byte[108]`: `state` (`1` = `AccountState::Initialized`)
  * It then writes this raw byte buffer into LiteSVM at `victim_token_account` owned by `TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA`.
* **Why it matters:** When the vulnerable on-chain program calls `SplTokenAccount::unpack(...)`, it reads a valid, initialized token account owned by the victim without needing any setup transactions.

### 5. Raw Anchor Instruction Dispatch & Verification
* **How it works:**
  1. **Anchor Discriminator:** Anchor routes instructions using the first 8 bytes of `sha256("global:<function_name>")` (e.g., `[0x94, 0x04, 0x2c, 0x22, 0xca, 0x05, 0x53, 0x73]` for `global:log_message`).
  2. **Account Meta Injection:** The test passes `victim_token_account` (`is_signer: false`) and `attacker.pubkey()` (`is_signer: true`). Because the vulnerable program never verifies `token.owner == authority.key()`, the transaction succeeds.
  3. **Assertion:** `svm.send_transaction(tx)` executes the `.so` bytecode and asserts that the emitted `Program log:` prints the victim's token balance.

---

## Step-by-Step: How to Build & Run an Exploit

Because LiteSVM reads the compiled `.so` binary from disk, **always compile the target program first** before running the Rust test.

### Step 1: Compile the Target On-Chain Program
```bash
cargo build-sbf --manifest-path programs/1-account-data-matching/insecure/Cargo.toml
```
*(Note: If your local Solana/Agave toolchain requires SBPF v0 compatibility, append `--arch v0`.)*

### Step 2: Run the LiteSVM Exploit Test
```bash
cargo test --manifest-path tests/Cargo.toml --test challenge_1_data_matching -- --nocapture
```
* `--test <name>` runs only that specific PoC.
* `-- --nocapture` forces Rust's test runner to display `println!` output and on-chain `msg!()` logs in your terminal.

---
## Interactive Exploit Labs (Live Study Guides)

| Challenge | Vulnerability | Live Guide |
| :--- | :--- | :--- |
| **00** | Signer Authorization | [Launch Challenge 00 Lab](https://jcabrera702.github.io/sealevel-attacks/programs/0-signer-authorization/poc/challenge0.html) |
| **01** | Account Data Matching | [Launch Challenge 01 Lab](https://jcabrera702.github.io/sealevel-attacks/programs/1-account-data-matching/poc/challenge01.html) |
| **02** | Owner Checks | [Launch Challenge 02 Lab](https://jcabrera702.github.io/sealevel-attacks/programs/2-owner-checks/poc/challenge02.html) |

---

## Checklist: Porting the Next Legacy Exercise

Follow these 4 steps to migrate any remaining module (`2-owner-checks`, `3-type-cosplay`, etc.) into this harness:

1. **Configure the Program's `Cargo.toml`:**
   * Update `anchor-lang = "0.30.1"` (and `anchor-spl = "0.30.1"` if required).
   * Add `[workspace]` at the very bottom of the file so it compiles independently of `tests/`.
2. **Modernize `src/lib.rs`:**
   * Replace legacy `ProgramResult` return types with `Result<()>`.
   * Preserve the exact vulnerability in `insecure/src/lib.rs` (e.g., missing owner check, missing signer check, unchecked `AccountInfo`).
   * Build the `.so` binary using `cargo build-sbf --manifest-path <path-to-Cargo.toml>`.
3. **Register the Test Target in `tests/Cargo.toml`:**
   ```toml
   [[test]]
   name = "challenge_2_owner_checks"
   path = "challenge_2_owner_checks.rs"
   ```
4. **Write the LiteSVM Exploit (`tests/challenge_2_owner_checks.rs`):**
   * Load the compiled `.so` file at the program's `declare_id!`.
   * Use `svm.set_account(...)` to inject forged or victim state into the ledger.
   * Build the `Instruction` with the 8-byte Anchor discriminator + serialized arguments, sign with `attacker`, send via `svm.send_transaction(tx)`, and assert on the exploit outcome.

---

## Recommended Upgrades for Real-World Bug Bounty PoCs

When using this workflow to submit live Proof-of-Concepts to security platforms (**Immunefi, Sherlock, Code4rena, Cantina**), apply these 5 best practices so triage teams can verify your report cleanly:

### 1. Use `svm.add_program_from_file()` Instead of Manual `BPFLoader2`
Modern Anchor programs typically deploy under `BPFLoaderUpgradeable` rather than `BPFLoader2`. Using LiteSVM's built-in loader avoids loader-owner mismatches:
```rust
svm.add_program_from_file(
    program_id,
    "../programs/1-account-data-matching/insecure/target/deploy/account_data_matching_insecure.so",
)
.expect("Failed to load program");
```

### 2. Use Typed Helpers (`litesvm-token` / `spl_token::state::Account::pack`)
Manual 165-byte slice packing is ideal for learning raw memory layouts, but in multi-account exploits, packing via official structs or `litesvm-token` helpers prevents offset mistakes and makes your PoC easier for auditors to review:
```rust
use spl_token::solana_program::program_pack::Pack;
use spl_token::state::{Account as TokenAccount, AccountState};

let mut token_data = vec![0u8; TokenAccount::LEN];
let token_state = TokenAccount {
    mint,
    owner: victim.pubkey(),
    amount: 1_000_000,
    state: AccountState::Initialized,
    ..Default::default()
};
TokenAccount::pack(token_state, &mut token_data).unwrap();
```

### 3. Compute Anchor Discriminators Dynamically
Instead of hardcoding byte arrays, compute the 8-byte instruction selector dynamically so reviewers can immediately see which instruction is called:
```rust
use solana_sha256_hasher::hash;

fn anchor_discriminator(ix_name: &str) -> Vec<u8> {
    let preimage = format!("global:{}", ix_name);
    hash(preimage.as_bytes()).to_bytes()[..8].to_vec()
}
```

### 4. Assert on Concrete Economic or State Impact (Before vs. After)
Asserting on `Program log:` works when a demo program only calls `msg!()`, but real bug bounty triagers require proof of **unauthorized fund loss or state corruption**. Always capture state *before* the exploit and assert on the delta *after*:
```rust
let attacker_before = get_token_balance(&svm, &attacker_token_account);
svm.send_transaction(exploit_tx).unwrap();
let attacker_after = get_token_balance(&svm, &attacker_token_account);

assert_eq!(attacker_after, attacker_before + stolen_amount, "Exploit did not drain funds");
```

### 5. Always Provide a 2-Command Reproduction Block
Never assume a triager has pre-built your `.so` artifacts. Include the exact `cargo build-sbf` command followed by the exact `cargo test` command at the top of every submission so they can reproduce the exploit in seconds.
