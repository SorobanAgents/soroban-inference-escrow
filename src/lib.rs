#![no_std]
use soroban_sdk::{
    contract, contracterror, contractevent, contractimpl, contractmeta, contracttype, token,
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
    pub prompt_hash: BytesN<32>,
    pub delivered_digest: Option<BytesN<32>>,
    pub deadline: u64,
    pub status: EscrowStatus,
}

#[contracttype]
pub enum DataKey {
    Escrow(Symbol),
}

#[contractevent(topics = ["inf_esc", "lock"])]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InferenceLocked {
    pub task_id: Symbol,
    pub client: Address,
    pub provider: Address,
    pub amount: i128,
}

#[contractevent(topics = ["inf_esc", "settle"])]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InferenceSettled {
    pub task_id: Symbol,
    pub provider: Address,
    pub ciphertext_digest: BytesN<32>,
}

#[contractevent(topics = ["inf_esc", "refund"])]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InferenceRefunded {
    pub task_id: Symbol,
    pub client: Address,
    pub amount: i128,
}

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
            prompt_hash,
            delivered_digest: None,
            deadline,
            status: EscrowStatus::Locked,
        };
        env.storage().persistent().set(&key, &escrow);

        let vault = env.current_contract_address();
        token::Client::new(&env, &token).transfer(&client, &vault, &amount);

        InferenceLocked {
            task_id,
            client,
            provider,
            amount,
        }
        .publish(&env);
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

        // Checks-Effects-Interactions: persist settlement prior to token transfer.
        escrow.status = EscrowStatus::Settled;
        escrow.delivered_digest = Some(ciphertext_digest.clone());
        env.storage().persistent().set(&key, &escrow);

        let vault = env.current_contract_address();
        token::Client::new(&env, &escrow.token).transfer(
            &vault,
            &escrow.provider,
            &escrow.amount_stroops,
        );

        InferenceSettled {
            task_id,
            provider: escrow.provider,
            ciphertext_digest,
        }
        .publish(&env);
        Ok(())
    }

    /// Refund 100% of locked tokens to client if deadline expires without valid Ed25519 attestation.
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

        escrow.status = EscrowStatus::Refunded;
        env.storage().persistent().set(&key, &escrow);

        let vault = env.current_contract_address();
        token::Client::new(&env, &escrow.token).transfer(
            &vault,
            &escrow.client,
            &escrow.amount_stroops,
        );

        InferenceRefunded {
            task_id,
            client: escrow.client,
            amount: escrow.amount_stroops,
        }
        .publish(&env);
        Ok(())
    }

    /// Fetch current escrow details.
    pub fn get_inference(env: Env, task_id: Symbol) -> Option<InferenceEscrow> {
        env.storage().persistent().get(&DataKey::Escrow(task_id))
    }
}

#[cfg(test)]
mod test;
