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
fn test_refund_boundary_before_at_and_after_deadline() {
    let env = Env::default();
    let (contract, token_addr, requester, provider) = setup_escrow(&env);
    let token_client = token::Client::new(&env, &token_addr);

    let pk = BytesN::from_array(&env, &PK_BYTES);
    let prompt_hash = BytesN::from_array(&env, &PROMPT_BYTES);
    let task_id = symbol_short!("bnd_001");

    contract.lock_inference(
        &requester,
        &task_id,
        &provider,
        &pk,
        &token_addr,
        &60_000_000,
        &prompt_hash,
        &2_000,
    );

    // 1 second before deadline -> EscrowNotExpired (#5)
    env.ledger().set_timestamp(1_999);
    assert!(contract.try_refund_inference(&task_id).is_err());

    // Exact deadline timestamp -> still not expired (condition is timestamp <= deadline)
    env.ledger().set_timestamp(2_000);
    assert!(contract.try_refund_inference(&task_id).is_err());

    // 1 second past deadline -> refund succeeds and returns 100% to client
    env.ledger().set_timestamp(2_001);
    contract.refund_inference(&task_id);
    assert_eq!(token_client.balance(&requester), 500_000_000);
    assert_eq!(token_client.balance(&contract.address), 0);
    assert_eq!(contract.get_inference(&task_id).unwrap().status, EscrowStatus::Refunded);
}

#[test]
#[should_panic(expected = "Error(Contract, #1)")]
fn test_duplicate_task_id_lock_rejected() {
    let env = Env::default();
    let (contract, token_addr, requester, provider) = setup_escrow(&env);

    let pk = BytesN::from_array(&env, &PK_BYTES);
    let prompt_hash = BytesN::from_array(&env, &PROMPT_BYTES);
    let task_id = symbol_short!("dup_001");

    contract.lock_inference(
        &requester,
        &task_id,
        &provider,
        &pk,
        &token_addr,
        &25_000_000,
        &prompt_hash,
        &5_000,
    );
    // Second lock with identical task_id must fail with Error::EscrowAlreadyExists (#1)
    contract.lock_inference(
        &requester,
        &task_id,
        &provider,
        &pk,
        &token_addr,
        &25_000_000,
        &prompt_hash,
        &5_000,
    );
}

#[test]
fn test_settle_at_exact_deadline_succeeds_and_after_deadline_fails() {
    let env = Env::default();
    let (contract, token_addr, requester, provider) = setup_escrow(&env);

    let pk = BytesN::from_array(&env, &PK_BYTES);
    let prompt_hash = BytesN::from_array(&env, &PROMPT_BYTES);
    let cipher_digest = BytesN::from_array(&env, &CIPHER_BYTES);
    let sig = BytesN::from_array(&env, &SIG_BYTES);

    let t_exact = symbol_short!("dl_exact");
    contract.lock_inference(&requester, &t_exact, &provider, &pk, &token_addr, &30_000_000, &prompt_hash, &3_000);
    env.ledger().set_timestamp(3_000);
    contract.settle_inference(&t_exact, &cipher_digest, &sig);
    assert_eq!(contract.get_inference(&t_exact).unwrap().status, EscrowStatus::Settled);

    let t_late = symbol_short!("dl_late");
    contract.lock_inference(&requester, &t_late, &provider, &pk, &token_addr, &30_000_000, &prompt_hash, &4_000);
    env.ledger().set_timestamp(4_001);
    assert!(contract.try_settle_inference(&t_late, &cipher_digest, &sig).is_err());
}

#[test]
#[should_panic(expected = "Error(Contract, #3)")]
fn test_refund_after_settlement_blocked() {
    let env = Env::default();
    let (contract, token_addr, requester, provider) = setup_escrow(&env);

    let pk = BytesN::from_array(&env, &PK_BYTES);
    let prompt_hash = BytesN::from_array(&env, &PROMPT_BYTES);
    let cipher_digest = BytesN::from_array(&env, &CIPHER_BYTES);
    let sig = BytesN::from_array(&env, &SIG_BYTES);
    let task_id = symbol_short!("set_ref");

    contract.lock_inference(&requester, &task_id, &provider, &pk, &token_addr, &40_000_000, &prompt_hash, &2_000);
    contract.settle_inference(&task_id, &cipher_digest, &sig);

    env.ledger().set_timestamp(2_500);
    // Must fail with Error::EscrowAlreadySettled (#3)
    contract.refund_inference(&task_id);
}
