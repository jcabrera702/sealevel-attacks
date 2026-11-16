////////////////////// The Code Breakdown /////////////////////////////////////////////////
use anchor_lang::prelude::*;
/*Imports all anchor macros, types and traits ([#program], #[derive(Accounts)])
Context, Result, AccountInfo, msg!, etc
*/
declare_id!("Fg6PaFpoGXkYsidMpWTK6W2BeZ7FEfcYkg476zPFsLnS");
/*Sets the on-chain public key (address) of this smart contract. 
Anchor uses this to verify that instructions are actually targeting this specific program.
*/

//Program Logic(#[program])
#[program]
pub mod signer_authorization_insecure {
    use super::*;
    
    pub fn log_message(ctx: Context<LogMessage>) -> Result<()>{
        msg("GM {}", ctx.accounts.authority.key().to_string());
        Ok(())
    }
}
/*
#[program]: An Anchor macro that turns a standard Rust module into the entry point for 
a Solana program, handling instruction deserialization and routing automatically.

pub fn log_message(ctx: Context<LogMessage>) -> Result<()>
: An instruction handler (similar to a public function in Solidity).

ctx: Context<LogMessage> gives the function access to the accounts validated in the 
LogMessage struct, as well as the program_id and remaining_accounts.

Result<()> returns Ok(()) on success or an Anchor/Solana ProgramError on failure.

msg!("GM {}", ctx.accounts.authority.key().to_string());: Prints a message to the Solana transaction 
logs containing the public key of the authority account passed into the transaction.
*/

#[derive(Accounts)]
pub struct LogMessage<'info> {
    authority: AccountInfo<'info>,
}
/*
#[derive(Accounts)]: Generates boilerplate code that deserializes and validates all accounts 
passed into the log_message instruction before the function body runs.

'info: A Rust lifetime parameter representing the lifetime of the Solana runtime account 
references during transaction execution.

authority: AccountInfo<'info>: Defines the single account required by this instruction. 
AccountInfo is the raw, lowest-level Solana account struct—Anchor performs 
zero automatic security checks on it.
*/
//////////////////////////////////////////// The Vulnerability ///////////////////////////////////////
/*
authority line 38 is typed as a raw AccountInfo<'info>
-Anchor checks that an acoount was passed in, and nothing else.
-Anchor does not verify whether authority actually signed the transaction(is_signer == true)

How an Attacker Exploits This:
-Suppose Bob wants to impersonate Alice (or a protocol admin):
-Bob constructs a transaction calling log_message.
-In the accounts list, Bob passes Alice's public key as authority.
-Bob signs the transaction with his own wallet (to pay the gas/lamports)
-The program executes and logs "GM <Alice's Public Key>"—falsely claiming Alice authorized the action.
-In the real world, Bob can drain Alice's account or take protocal by passing Alice's adress without her signature
-New versions of Anchor without a /// Check: doc comment above AccountInfo<'info> will actually trigger a compiler error
*/
//////////////////////////////////// The Fix ////////////////////////////////////////////////////////
use anchor_lang::prelude::*;

declare_id!("Fg6PaFpoGXkYsidMpWTK6W2BeZ7FEfcYkg476zPFsLnS");

#[program]
pub mod signer_authorization_secure {
    use super::*;

    pub fn log_message(ctx: Context<LogMessage>) -> Result<()> {
        msg!("GM {}", ctx.accounts.authority.key().to_string());
        Ok(())
    }
}

#[derive(Accounts)]
pub struct LogMessage<'info> {
    pub authority: Signer<'info>, // Enforces authority.is_signer == true
}

/*
To enforce that authority actually signed the transaction, replace AccountInfo<'info> with Anchor's Signer<'info>

What Signer<'info> Does Under the Hood
When you use Signer<'info>, Anchor automatically injects the equivalent of:

if !authority.is_signer {
    return Err(ProgramError::MissingRequiredSignature.into());
}

If an attacker passes Alice's public key without Alice's cryptographic signature, 
the Solana runtime and Anchor reject the transaction before log_message ever runs.
*/
////////////////////////////////////// Key Takeaways ////////////////////////////////////////////
/*
-Never trust raw AccountInfo<'info> for authorization. 
Only use it when you truly do not care about the account's owner, 
data layout, or signature status (and always document why with /// CHECK:).

-Use Signer<'info> whenever an account must authorize an action.

-Combine with has_one or PDA seeds in production: A Signer<'info> check proves someone signed with that key, 
while constraints like #[account(mut, has_one = authority)] prove that the signer is the specific authorized 
owner stored inside a data account.
*/