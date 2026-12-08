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

const MSTONE_PK_BYTES: [u8; 32] = [33, 82, 248, 209, 155, 121, 29, 36, 69, 50, 66, 225, 95, 46, 171, 108, 183, 207, 250, 123, 106, 94, 211, 0, 151, 150, 14, 6, 152, 129, 219, 18];
const MSTONE_PROMPT_BYTES: [u8; 32] = [17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17];
const MSTONE_DIGEST_1: [u8; 32] = [33, 33, 33, 33, 33, 33, 33, 33, 33, 33, 33, 33, 33, 33, 33, 33, 33, 33, 33, 33, 33, 33, 33, 33, 33, 33, 33, 33, 33, 33, 33, 33];
const MSTONE_DIGEST_2: [u8; 32] = [34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34];
const MSTONE_SIG_1: [u8; 64] = [174, 214, 116, 118, 86, 1, 16, 74, 64, 195, 21, 137, 47, 212, 91, 218, 22, 23, 67, 45, 57, 5, 202, 188, 106, 60, 72, 30, 226, 230, 83, 251, 74, 35, 203, 185, 168, 193, 167, 78, 21, 99, 198, 27, 210, 114, 94, 21, 141, 204, 192, 42, 142, 148, 104, 30, 45, 213, 161, 224, 149, 123, 89, 4];
const MSTONE_SIG_2: [u8; 64] = [220, 42, 83, 104, 201, 72, 210, 27, 153, 138, 156, 71, 43, 243, 28, 65, 157, 221, 217, 225, 229, 105, 81, 46, 230, 138, 137, 98, 110, 170, 149, 84, 186, 40, 199, 44, 19, 86, 157, 8, 110, 253, 124, 199, 61, 125, 254, 77, 29, 191, 141, 208, 200, 8, 44, 69, 191, 45, 152, 15, 30, 179, 241, 3];

#[test]
fn test_streaming_milestone_partial_release_and_final_settlement_with_refund() {
    let env = Env::default();
    let (contract, token_addr, requester, provider) = setup_escrow(&env);
    let token_client = token::Client::new(&env, &token_addr);

    let pk = BytesN::from_array(&env, &MSTONE_PK_BYTES);
    let prompt_hash = BytesN::from_array(&env, &MSTONE_PROMPT_BYTES);
    let task_id = symbol_short!("strm_001");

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

    // Milestone 1: partial payout 30_000_000 (not final)
    let d1 = BytesN::from_array(&env, &MSTONE_DIGEST_1);
    let s1 = BytesN::from_array(&env, &MSTONE_SIG_1);
    contract.settle_milestone(&task_id, &1, &30_000_000, &d1, &s1, &false);

    assert_eq!(token_client.balance(&provider), 30_000_000);
    assert_eq!(token_client.balance(&contract.address), 70_000_000);
    let mid = contract.get_inference(&task_id).unwrap();
    assert_eq!(mid.status, EscrowStatus::Locked);
    assert_eq!(mid.milestone_seq, 1);
    assert_eq!(mid.settled_stroops, 30_000_000);

    // Milestone 2: final payout 40_000_000 (cumulative 70_000_000), 30_000_000 refunded to requester
    let d2 = BytesN::from_array(&env, &MSTONE_DIGEST_2);
    let s2 = BytesN::from_array(&env, &MSTONE_SIG_2);
    contract.settle_milestone(&task_id, &2, &40_000_000, &d2, &s2, &true);

    assert_eq!(token_client.balance(&provider), 70_000_000);
    assert_eq!(token_client.balance(&requester), 430_000_000);
    assert_eq!(token_client.balance(&contract.address), 0);

    let final_rec = contract.get_inference(&task_id).unwrap();
    assert_eq!(final_rec.status, EscrowStatus::Settled);
    assert_eq!(final_rec.milestone_seq, 2);
    assert_eq!(final_rec.settled_stroops, 70_000_000);
    assert_eq!(final_rec.delivered_digest, Some(d2));
}

#[test]
fn test_partial_milestone_then_deadline_refund_returns_remaining_only() {
    let env = Env::default();
    let (contract, token_addr, requester, provider) = setup_escrow(&env);
    let token_client = token::Client::new(&env, &token_addr);

    let pk = BytesN::from_array(&env, &MSTONE_PK_BYTES);
    let prompt_hash = BytesN::from_array(&env, &MSTONE_PROMPT_BYTES);
    let task_id = symbol_short!("strm_002");

    contract.lock_inference(
        &requester,
        &task_id,
        &provider,
        &pk,
        &token_addr,
        &100_000_000,
        &prompt_hash,
        &1_000,
    );

    let d1 = BytesN::from_array(&env, &MSTONE_DIGEST_1);
    let s1 = BytesN::from_array(&env, &MSTONE_SIG_1);
    contract.settle_milestone(&task_id, &1, &30_000_000, &d1, &s1, &false);

    // Deadline expires before milestone 2 -> client reclaims remaining 70_000_000
    env.ledger().set_timestamp(1_001);
    contract.refund_inference(&task_id);

    assert_eq!(token_client.balance(&provider), 30_000_000);
    assert_eq!(token_client.balance(&requester), 470_000_000);
    assert_eq!(token_client.balance(&contract.address), 0);
    assert_eq!(contract.get_inference(&task_id).unwrap().status, EscrowStatus::Refunded);
}

#[test]
fn test_milestone_rejects_out_of_order_seq_and_excess_payout() {
    let env = Env::default();
    let (contract, token_addr, requester, provider) = setup_escrow(&env);

    let pk = BytesN::from_array(&env, &MSTONE_PK_BYTES);
    let prompt_hash = BytesN::from_array(&env, &MSTONE_PROMPT_BYTES);
    let d1 = BytesN::from_array(&env, &MSTONE_DIGEST_1);
    let s1 = BytesN::from_array(&env, &MSTONE_SIG_1);
    let task_id = symbol_short!("strm_003");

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

    // Out-of-order sequence (seq=2 when seq=1 expected) -> InvalidMilestoneSeq (#8)
    let bad_seq = contract.try_settle_milestone(&task_id, &2, &10_000_000, &d1, &s1, &false);
    assert_eq!(bad_seq, Err(Ok(Error::InvalidMilestoneSeq)));

    // Payout exceeding remaining balance -> PayoutExceedsRemaining (#9)
    let over = contract.try_settle_milestone(&task_id, &1, &60_000_000, &d1, &s1, &false);
    assert_eq!(over, Err(Ok(Error::PayoutExceedsRemaining)));
}
