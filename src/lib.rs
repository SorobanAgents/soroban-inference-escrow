#![no_std]
use soroban_sdk::{
    contract, contracterror, contractimpl, contractmeta, contracttype, symbol_short, token,
    Address, Bytes, BytesN, Env, Symbol,
};

contractmeta!(
    key = "source",
    val = "https://github.com/SorobanAgents/soroban-inference-escrow"
);
contractmeta!(key = "author", val = "SparkyPunk <sparkysolutions10@gmail.com>");

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
#[repr(u32)]
pub enum Error {
    EscrowAlreadyExists = 1,
    EscrowNotFound = 2,
    EscrowAlreadySettled = 3,
    EscrowExpired = 4,
    EscrowNotExpired = 5,
    InvalidAmount = 6,
    InvalidDeadline = 7,
    InvalidMilestoneSeq = 8,
    PayoutExceedsRemaining = 9,
}

#[contracttype]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum EscrowStatus {
    Locked = 0,
    Settled = 1,
    Refunded = 2,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InferenceEscrow {
    pub client: Address,
    pub provider: Address,
    pub provider_ed25519_pk: BytesN<32>,
    pub token: Address,
    pub amount_stroops: i128,
    pub settled_stroops: i128,
    pub milestone_seq: u32,
    pub prompt_hash: BytesN<32>,
    pub delivered_digest: Option<BytesN<32>>,
    pub deadline: u64,
    pub status: EscrowStatus,
}

#[contracttype]
pub enum DataKey {
    Escrow(Symbol),
}

const INF_EVENT: Symbol = symbol_short!("inf_esc");

#[contract]
pub struct InferenceEscrowContract;

#[contractimpl]
impl InferenceEscrowContract {
    /// Lock SEP-41 tokens into trustless escrow bound to a prompt hash and the AI node's Ed25519 public key.
    pub fn lock_inference(
        env: Env,
        client: Address,
        task_id: Symbol,
        provider: Address,
        provider_ed25519_pk: BytesN<32>,
        token: Address,
        amount: i128,
        prompt_hash: BytesN<32>,
        deadline: u64,
    ) -> Result<(), Error> {
        client.require_auth();

        if amount <= 0 {
            return Err(Error::InvalidAmount);
        }
        if deadline <= env.ledger().timestamp() {
            return Err(Error::InvalidDeadline);
        }

        let key = DataKey::Escrow(task_id.clone());
        if env.storage().persistent().has(&key) {
            return Err(Error::EscrowAlreadyExists);
        }

        let escrow = InferenceEscrow {
            client: client.clone(),
            provider: provider.clone(),
            provider_ed25519_pk,
            token: token.clone(),
            amount_stroops: amount,
            settled_stroops: 0,
            milestone_seq: 0,
            prompt_hash,
            delivered_digest: None,
            deadline,
            status: EscrowStatus::Locked,
        };
        env.storage().persistent().set(&key, &escrow);

        let vault = env.current_contract_address();
        token::Client::new(&env, &token).transfer(&client, &vault, &amount);

        env.events()
            .publish((INF_EVENT, symbol_short!("lock")), (task_id, client, provider, amount));
        Ok(())
    }

    /// Settle a streaming chunked milestone against a cumulative provider Ed25519 signature:
    /// `prompt_hash (32B) || milestone_seq_be (4B) || cumulative_settled_be (16B) || ciphertext_digest (32B)`.
    /// When `is_final` is true (or `cumulative_settled == amount_stroops`), marks the escrow settled
    /// and automatically refunds any remaining unspent balance to `client`.
    pub fn settle_milestone(
        env: Env,
        task_id: Symbol,
        milestone_seq: u32,
        payout_stroops: i128,
        ciphertext_digest: BytesN<32>,
        signature: BytesN<64>,
        is_final: bool,
    ) -> Result<(), Error> {
        let key = DataKey::Escrow(task_id.clone());
        let mut escrow: InferenceEscrow = env
            .storage()
            .persistent()
            .get(&key)
            .ok_or(Error::EscrowNotFound)?;

        escrow.provider.require_auth();

        if escrow.status != EscrowStatus::Locked {
            return Err(Error::EscrowAlreadySettled);
        }
        if env.ledger().timestamp() > escrow.deadline {
            return Err(Error::EscrowExpired);
        }

        let expected_seq = escrow
            .milestone_seq
            .checked_add(1)
            .ok_or(Error::InvalidMilestoneSeq)?;
        if milestone_seq != expected_seq {
            return Err(Error::InvalidMilestoneSeq);
        }
        if payout_stroops <= 0 {
            return Err(Error::InvalidAmount);
        }

        let remaining_before = escrow.amount_stroops - escrow.settled_stroops;
        if payout_stroops > remaining_before {
            return Err(Error::PayoutExceedsRemaining);
        }

        let cumulative_settled = escrow
            .settled_stroops
            .checked_add(payout_stroops)
            .ok_or(Error::PayoutExceedsRemaining)?;

        // Canonical 84-byte cumulative attestation payload:
        // prompt_hash (32B) || milestone_seq (4B BE) || cumulative_settled (16B BE) || ciphertext_digest (32B)
        let mut msg = Bytes::new(&env);
        msg.append(&Bytes::from_array(&env, &escrow.prompt_hash.to_array()));
        msg.append(&Bytes::from_array(&env, &milestone_seq.to_be_bytes()));
        msg.append(&Bytes::from_array(&env, &cumulative_settled.to_be_bytes()));
        msg.append(&Bytes::from_array(&env, &ciphertext_digest.to_array()));

        env.crypto()
            .ed25519_verify(&escrow.provider_ed25519_pk, &msg, &signature);

        let unspent_after = escrow.amount_stroops - cumulative_settled;
        let finalized = is_final || unspent_after == 0;

        // Checks-Effects-Interactions: persist state before transfers.
        escrow.milestone_seq = milestone_seq;
        escrow.settled_stroops = cumulative_settled;
        escrow.delivered_digest = Some(ciphertext_digest.clone());
        if finalized {
            escrow.status = EscrowStatus::Settled;
        }
        env.storage().persistent().set(&key, &escrow);

        let vault = env.current_contract_address();
        let token_client = token::Client::new(&env, &escrow.token);
        token_client.transfer(&vault, &escrow.provider, &payout_stroops);

        if finalized && unspent_after > 0 {
            token_client.transfer(&vault, &escrow.client, &unspent_after);
        }

        env.events().publish(
            (INF_EVENT, symbol_short!("mstone")),
            (task_id, milestone_seq, payout_stroops, cumulative_settled, finalized),
        );
        Ok(())
    }

    /// Settle escrow without exposing raw AI output on-chain:
    /// verifies `ed25519_verify(provider_pk, prompt_hash || ciphertext_digest, signature)` natively.
    pub fn settle_inference(
        env: Env,
        task_id: Symbol,
        ciphertext_digest: BytesN<32>,
        signature: BytesN<64>,
    ) -> Result<(), Error> {
        let key = DataKey::Escrow(task_id.clone());
        let mut escrow: InferenceEscrow = env
            .storage()
            .persistent()
            .get(&key)
            .ok_or(Error::EscrowNotFound)?;

        escrow.provider.require_auth();

        if escrow.status != EscrowStatus::Locked {
            return Err(Error::EscrowAlreadySettled);
        }
        if env.ledger().timestamp() > escrow.deadline {
            return Err(Error::EscrowExpired);
        }

        // Build canonical 64-byte attestation payload: prompt_hash (32B) || ciphertext_digest (32B).
        // Raw inference output remains encrypted off-chain and is NEVER written to the ledger.
        let mut msg = Bytes::new(&env);
        msg.append(&Bytes::from_array(&env, &escrow.prompt_hash.to_array()));
        msg.append(&Bytes::from_array(&env, &ciphertext_digest.to_array()));

        env.crypto()
            .ed25519_verify(&escrow.provider_ed25519_pk, &msg, &signature);

        let remaining = escrow.amount_stroops - escrow.settled_stroops;

        // Checks-Effects-Interactions: persist settlement prior to token transfer.
        escrow.status = EscrowStatus::Settled;
        escrow.settled_stroops = escrow.amount_stroops;
        escrow.delivered_digest = Some(ciphertext_digest.clone());
        env.storage().persistent().set(&key, &escrow);

        let vault = env.current_contract_address();
        if remaining > 0 {
            token::Client::new(&env, &escrow.token).transfer(
                &vault,
                &escrow.provider,
                &remaining,
            );
        }

        env.events().publish(
            (INF_EVENT, symbol_short!("settle")),
            (task_id, escrow.provider, ciphertext_digest),
        );
        Ok(())
    }

    /// Refund remaining unsettled tokens to client if deadline expires without final attestation.
    pub fn refund_inference(env: Env, task_id: Symbol) -> Result<(), Error> {
        let key = DataKey::Escrow(task_id.clone());
        let mut escrow: InferenceEscrow = env
            .storage()
            .persistent()
            .get(&key)
            .ok_or(Error::EscrowNotFound)?;

        if escrow.status != EscrowStatus::Locked {
            return Err(Error::EscrowAlreadySettled);
        }
        if env.ledger().timestamp() <= escrow.deadline {
            return Err(Error::EscrowNotExpired);
        }

        escrow.client.require_auth();

        let remaining = escrow.amount_stroops - escrow.settled_stroops;
        escrow.status = EscrowStatus::Refunded;
        env.storage().persistent().set(&key, &escrow);

        let vault = env.current_contract_address();
        if remaining > 0 {
            token::Client::new(&env, &escrow.token).transfer(
                &vault,
                &escrow.client,
                &remaining,
            );
        }

        env.events().publish(
            (INF_EVENT, symbol_short!("refund")),
            (task_id, escrow.client, remaining),
        );
        Ok(())
    }

    /// Fetch current escrow details.
    pub fn get_inference(env: Env, task_id: Symbol) -> Option<InferenceEscrow> {
        env.storage().persistent().get(&DataKey::Escrow(task_id))
    }
}

#[cfg(test)]
mod test;
