#![cfg(test)]

use super::*;
use soroban_sdk::{
    testutils::{Address as _, Ledger},
    token, Address, BytesN, Env,
};

const PK_BYTES: [u8; 32] = [
    67, 164, 103, 107, 244, 181, 212, 114, 74, 124, 125, 148, 75, 144, 221, 7, 142, 250, 155, 21,
    44, 234, 173, 38, 202, 162, 190, 137, 71, 93, 174, 240,
];
const PROMPT_BYTES: [u8; 32] = [
    1, 239, 32, 140, 178, 148, 31, 113, 58, 160, 146, 235, 208, 187, 26, 215, 164, 26, 242, 159,
    36, 38, 27, 210, 135, 75, 245, 54, 228, 61, 188, 251,
];
const CIPHER_BYTES: [u8; 32] = [
    241, 7, 160, 216, 46, 217, 208, 77, 37, 131, 29, 202, 211, 42, 33, 18, 101, 90, 114, 58, 168,
    173, 198, 166, 37, 211, 188, 230, 89, 56, 156, 91,
];
const SIG_BYTES: [u8; 64] = [
    18, 18, 248, 218, 235, 173, 178, 166, 40, 208, 195, 228, 6, 185, 72, 222, 163, 82, 198, 108,
    64, 134, 136, 153, 177, 217, 201, 32, 142, 189, 17, 129, 144, 84, 69, 29, 21, 1, 211, 232, 91,
    9, 40, 54, 174, 14, 157, 87, 231, 125, 58, 64, 8, 90, 242, 86, 8, 51, 7, 85, 164, 198, 80, 13,
];

fn setup_escrow(
    env: &Env,
) -> (
    InferenceEscrowContractClient<'static>,
    Address,
    Address,
    Address,
) {
    env.mock_all_auths();
    let contract_id = env.register(InferenceEscrowContract, ());
    let client = InferenceEscrowContractClient::new(env, &contract_id);

    let token_admin = Address::generate(env);
    let token_addr = env.register_stellar_asset_contract_v2(token_admin).address();

    let requester = Address::generate(env);
    let provider = Address::generate(env);

    token::StellarAssetClient::new(env, &token_addr).mint(&requester, &500_000_000);
    (client, token_addr, requester, provider)
}

#[test]
fn test_lock_and_settle_with_valid_ed25519_attestation() {
    let env = Env::default();
    let (contract, token_addr, requester, provider) = setup_escrow(&env);
    let token_client = token::Client::new(&env, &token_addr);

    let pk = BytesN::from_array(&env, &PK_BYTES);
    let prompt_hash = BytesN::from_array(&env, &PROMPT_BYTES);
    let cipher_digest = BytesN::from_array(&env, &CIPHER_BYTES);
    let sig = BytesN::from_array(&env, &SIG_BYTES);
    let task_id = symbol_short!("inf_001");

    contract.lock_inference(
        &requester,
        &task_id,
        &provider,
        &pk,
        &token_addr,
        &100_000_000,
        &prompt_hash,
        &5_000,
    );

    assert_eq!(token_client.balance(&contract.address), 100_000_000);
    assert_eq!(token_client.balance(&requester), 400_000_000);

    contract.settle_inference(&task_id, &cipher_digest, &sig);

    assert_eq!(token_client.balance(&provider), 100_000_000);
    assert_eq!(token_client.balance(&contract.address), 0);

    let record = contract.get_inference(&task_id).unwrap();
    assert_eq!(record.status, EscrowStatus::Settled);
    assert_eq!(record.delivered_digest, Some(cipher_digest));
}

#[test]
#[should_panic]
fn test_settle_rejects_forged_signature() {
    let env = Env::default();
    let (contract, token_addr, requester, provider) = setup_escrow(&env);

    let pk = BytesN::from_array(&env, &PK_BYTES);
    let prompt_hash = BytesN::from_array(&env, &PROMPT_BYTES);
    let cipher_digest = BytesN::from_array(&env, &CIPHER_BYTES);
    let mut forged = SIG_BYTES;
    forged[0] ^= 0xff;
    let task_id = symbol_short!("inf_002");

    contract.lock_inference(
        &requester,
        &task_id,
        &provider,
        &pk,
        &token_addr,
        &50_000_000,
        &prompt_hash,
        &5_000,
    );

    contract.settle_inference(&task_id, &cipher_digest, &BytesN::from_array(&env, &forged));
}

#[test]
#[should_panic]
fn test_settle_rejects_tampered_ciphertext_digest() {
    let env = Env::default();
    let (contract, token_addr, requester, provider) = setup_escrow(&env);

    let pk = BytesN::from_array(&env, &PK_BYTES);
    let prompt_hash = BytesN::from_array(&env, &PROMPT_BYTES);
    let mut tampered = CIPHER_BYTES;
    tampered[5] ^= 0x01;
    let sig = BytesN::from_array(&env, &SIG_BYTES);
    let task_id = symbol_short!("inf_003");

    contract.lock_inference(
        &requester,
        &task_id,
        &provider,
        &pk,
        &token_addr,
        &50_000_000,
        &prompt_hash,
        &5_000,
    );

    contract.settle_inference(&task_id, &BytesN::from_array(&env, &tampered), &sig);
}

#[test]
#[should_panic(expected = "Error(Contract, #3)")]
fn test_double_settle_blocked() {
    let env = Env::default();
    let (contract, token_addr, requester, provider) = setup_escrow(&env);

    let pk = BytesN::from_array(&env, &PK_BYTES);
    let prompt_hash = BytesN::from_array(&env, &PROMPT_BYTES);
    let cipher_digest = BytesN::from_array(&env, &CIPHER_BYTES);
    let sig = BytesN::from_array(&env, &SIG_BYTES);
    let task_id = symbol_short!("inf_004");

    contract.lock_inference(
        &requester,
        &task_id,
        &provider,
        &pk,
        &token_addr,
        &50_000_000,
        &prompt_hash,
        &5_000,
    );

    contract.settle_inference(&task_id, &cipher_digest, &sig);
    contract.settle_inference(&task_id, &cipher_digest, &sig);
}

#[test]
fn test_refund_after_deadline_returns_100pct_to_client() {
    let env = Env::default();
    let (contract, token_addr, requester, provider) = setup_escrow(&env);
    let token_client = token::Client::new(&env, &token_addr);

    let pk = BytesN::from_array(&env, &PK_BYTES);
    let prompt_hash = BytesN::from_array(&env, &PROMPT_BYTES);
    let task_id = symbol_short!("inf_005");

    contract.lock_inference(
        &requester,
        &task_id,
        &provider,
        &pk,
        &token_addr,
        &75_000_000,
        &prompt_hash,
        &1_000,
    );

    env.ledger().set_timestamp(1_001);
    contract.refund_inference(&task_id);

    assert_eq!(token_client.balance(&requester), 500_000_000);
    assert_eq!(token_client.balance(&contract.address), 0);
    assert_eq!(contract.get_inference(&task_id).unwrap().status, EscrowStatus::Refunded);
}

#[test]
#[should_panic(expected = "Error(Contract, #5)")]
fn test_refund_before_deadline_fails() {
    let env = Env::default();
    let (contract, token_addr, requester, provider) = setup_escrow(&env);

    let pk = BytesN::from_array(&env, &PK_BYTES);
    let prompt_hash = BytesN::from_array(&env, &PROMPT_BYTES);
    let task_id = symbol_short!("inf_006");

    contract.lock_inference(
        &requester,
        &task_id,
        &provider,
        &pk,
        &token_addr,
        &75_000_000,
        &prompt_hash,
        &1_000,
    );

    contract.refund_inference(&task_id);
}

#[test]
fn test_get_escrow_status_and_batch_helper_cover_all_states() {
    let env = Env::default();
    let (contract, token_addr, requester, provider) = setup_escrow(&env);

    let pk = BytesN::from_array(&env, &PK_BYTES);
    let prompt_hash = BytesN::from_array(&env, &PROMPT_BYTES);
    let cipher_digest = BytesN::from_array(&env, &CIPHER_BYTES);
    let sig = BytesN::from_array(&env, &SIG_BYTES);

    let t_locked = symbol_short!("st_lock");
    let t_settled = symbol_short!("st_setl");
    let t_refunded = symbol_short!("st_ref");
    let t_missing = symbol_short!("st_none");

    contract.lock_inference(&requester, &t_locked, &provider, &pk, &token_addr, &20_000_000, &prompt_hash, &5_000);
    contract.lock_inference(&requester, &t_settled, &provider, &pk, &token_addr, &20_000_000, &prompt_hash, &5_000);
    contract.lock_inference(&requester, &t_refunded, &provider, &pk, &token_addr, &20_000_000, &prompt_hash, &1_000);

    contract.settle_inference(&t_settled, &cipher_digest, &sig);
    env.ledger().set_timestamp(1_001);
    contract.refund_inference(&t_refunded);

    // Single status checks
    assert_eq!(contract.get_escrow_status(&t_locked), Some(EscrowStatus::Locked));
    assert_eq!(contract.get_escrow_status(&t_settled), Some(EscrowStatus::Settled));
    assert_eq!(contract.get_escrow_status(&t_refunded), Some(EscrowStatus::Refunded));
    assert_eq!(contract.get_escrow_status(&t_missing), None);

    // Batch status check preserves order
    let mut ids = Vec::new(&env);
    ids.push_back(t_locked);
    ids.push_back(t_settled);
    ids.push_back(t_refunded);
    ids.push_back(t_missing);

    let batch = contract.get_escrows_status(&ids);
    assert_eq!(batch.len(), 4);
    assert_eq!(batch.get(0).unwrap(), Some(EscrowStatus::Locked));
    assert_eq!(batch.get(1).unwrap(), Some(EscrowStatus::Settled));
    assert_eq!(batch.get(2).unwrap(), Some(EscrowStatus::Refunded));
    assert_eq!(batch.get(3).unwrap(), None);

    // Empty batch returns empty Vec
    let empty: Vec<Symbol> = Vec::new(&env);
    assert_eq!(contract.get_escrows_status(&empty).len(), 0);
}
