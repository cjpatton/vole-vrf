// Copyright (c) 2026 The vole-vrf Authors
// SPDX-License-Identifier: BSD-3-Clause

#[cfg(not(feature = "rijndael256"))]
mod interop;

use super::*;

fn filled<const N: usize>(start: u8) -> [u8; N] {
    core::array::from_fn(|i| start.wrapping_add(i as u8))
}

fn evaluate_one(sk: &SecretKey, input: &[u8], rho: &[u8; PROVE_SEED_BYTES]) -> ([u8; BLOCK_BYTES], Vec<u8>) {
    let (mut outputs, proof) = sk.evaluate_with_seed(&[input], b"", rho);
    (outputs.remove(0), proof)
}

fn verify_one(pk: &PublicKey, input: &[u8], output: &[u8; BLOCK_BYTES], proof: &[u8]) -> bool {
    pk.verify(&[input], b"", core::slice::from_ref(output), proof)
}

const FIPS_KEY: [u8; 16] =
    [0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6, 0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c];
#[test]
fn faest_key_space() {
    let mut bytes = [0xff; SECRET_KEY_BYTES];
    for i in 0..=255 {
        bytes[BLOCK_BYTES] = i;
        assert_eq!(SecretKey::from_bytes(&bytes).is_some(), i & 3 != 3);
    }
}

#[cfg(feature = "rijndael256")]
#[test]
fn rijndael_256_known_answer() {
    // Bouncy Castle RijndaelTest, vector 17 (Nb=8, Nk=4).
    let pt = [
        0x32, 0x43, 0xf6, 0xa8, 0x88, 0x5a, 0x30, 0x8d, 0x31, 0x31, 0x98, 0xa2, 0xe0, 0x37, 0x07, 0x34, 0x4a, 0x40,
        0x93, 0x82, 0x22, 0x99, 0xf3, 0x1d, 0x00, 0x82, 0xef, 0xa9, 0x8e, 0xc4, 0xe6, 0xc8,
    ];
    let expected = [
        0x7d, 0x15, 0x47, 0x90, 0x76, 0xb6, 0x9a, 0x46, 0xff, 0xb3, 0xb3, 0xbe, 0xae, 0x97, 0xad, 0x83, 0x13, 0xf6,
        0x22, 0xf6, 0x7f, 0xed, 0xb4, 0x87, 0xde, 0x9f, 0x06, 0xb9, 0xed, 0x9c, 0x8f, 0x19,
    ];
    let (states, ct) = encrypt_with_middle_states(&expand_key(&FIPS_KEY), &pt);
    assert_eq!(states.len(), 6);
    assert_eq!(ct, expected);
}

#[cfg(feature = "rijndael256")]
#[test]
fn proof_sizes() {
    assert_eq!(proof_bytes(0), 8638);
    assert_eq!(proof_bytes(1), 11902);
    assert_eq!(proof_bytes(16), 60862);
}

#[cfg(feature = "rijndael256")]
#[test]
fn empty_batch_binds_aad() {
    let sk = SecretKey::from_bytes(&filled(0x42)).unwrap();
    let pk = sk.public_key();
    let (outputs, proof) = sk.evaluate_with_seed(&[], b"msg", &filled(0));
    assert!(outputs.is_empty());
    assert!(pk.verify(&[], b"msg", &[], &proof));
    assert!(!pk.verify(&[], b"other", &[], &proof));
}

#[cfg(not(feature = "rijndael256"))]
mod aes {
    use super::*;
    fn encrypt_reference(key: &[u8; 16], block: &[u8; 16]) -> [u8; 16] {
        use ::aes::Aes128;
        use ::aes::cipher::{Array, BlockCipherEncrypt, KeyInit};
        let cipher = Aes128::new(&Array::from(*key));
        let mut b = Array::from(*block);
        cipher.encrypt_block(&mut b);
        b.0
    }
    const FIPS_PT: [u8; 16] =
        [0x32, 0x43, 0xf6, 0xa8, 0x88, 0x5a, 0x30, 0x8d, 0x31, 0x31, 0x98, 0xa2, 0xe0, 0x37, 0x07, 0x34];
    const FIPS_CT: [u8; 16] =
        [0x39, 0x25, 0x84, 0x1d, 0x02, 0xdc, 0x09, 0xfb, 0xdc, 0x11, 0x85, 0x97, 0x19, 0x6a, 0x0b, 0x32];

    // FAEST v3 test vector `faest_tvs<faest::v3::faest_128_s>` from
    // <https://github.com/faest-sign/faest-arch-opt> at commit 1d8330979. `pk` is the AES input
    // followed by the output, and `witness` is the AES key, key-schedule first words, and four
    // committed middle states.
    const FAEST_V3_PK: [u8; 32] = [
        0xc1, 0xa3, 0xc0, 0x22, 0xe7, 0x18, 0x93, 0x5f, 0x46, 0x63, 0x03, 0x86, 0xaf, 0xa3, 0xd3, 0xf2, 0xe1, 0x57,
        0x09, 0xfe, 0x67, 0xa8, 0xb5, 0x37, 0xb5, 0x35, 0x89, 0x15, 0x52, 0x4e, 0xb6, 0xf0,
    ];
    const FAEST_V3_WITNESS: [u8; 120] = [
        0xc0, 0x72, 0x0b, 0x10, 0xbf, 0x26, 0x6c, 0x19, 0x24, 0x18, 0x87, 0x72, 0xc5, 0x1f, 0xbe, 0x52, 0x01, 0xdc,
        0x0b, 0xb6, 0x57, 0x84, 0x78, 0x79, 0xbc, 0xb6, 0x27, 0x08, 0x22, 0x85, 0xf6, 0x6f, 0x43, 0x2d, 0x60, 0x56,
        0x9f, 0xc5, 0x2e, 0xe4, 0x78, 0x1a, 0x2b, 0x68, 0x7f, 0xe1, 0xea, 0x3d, 0x6a, 0x05, 0x3a, 0x77, 0x94, 0xa8,
        0x8a, 0x86, 0x3d, 0xd5, 0x16, 0x1c, 0x47, 0x99, 0x22, 0xf2, 0x75, 0x6f, 0x09, 0xd6, 0xe7, 0x1d, 0xc7, 0x42,
        0xaa, 0x32, 0x99, 0xc3, 0x3f, 0x42, 0x84, 0x1c, 0xfd, 0x5b, 0xdf, 0xba, 0x0c, 0x93, 0x83, 0xe8, 0x15, 0x5a,
        0x7e, 0x0c, 0x7a, 0x29, 0xd6, 0xa0, 0x2a, 0x93, 0xb7, 0xf2, 0xeb, 0x6d, 0xad, 0x50, 0x5d, 0x90, 0x10, 0x0f,
        0x9a, 0x45, 0x54, 0xee, 0x84, 0x1a, 0xed, 0x05, 0x02, 0x96, 0x78, 0x82,
    ];

    #[test]
    fn empty_batch_matches_faest_v3() {
        let mut bytes = [0; SECRET_KEY_BYTES];
        bytes[..16].copy_from_slice(&FAEST_V3_PK[..16]);
        bytes[16..].copy_from_slice(&FAEST_V3_WITNESS[..16]);
        let sk = SecretKey::from_bytes(&bytes).unwrap();
        let pk = sk.public_key();
        assert_eq!(pk.as_bytes(), &FAEST_V3_PK);

        // Generated and verified by faest-arch-opt 1d8330979:
        // faest_sign<v3::faest_128_f>(sig, msg, 0, bytes, rho, 16), rho = 00..0f.
        let signature = include_bytes!("../testdata/faest-128f-empty.sig");
        let (outputs, proof) = sk.evaluate_with_seed(&[], b"", &filled(0));
        assert!(outputs.is_empty());
        assert_eq!(proof.len(), signature.len());
        assert_eq!(proof.iter().zip(signature).position(|(a, b)| a != b), None, "first differing byte");
        assert!(pk.verify(&[], b"", &[], signature));
        let mut tampered = *signature;
        tampered[0] ^= 1;
        assert!(!pk.verify(&[], b"", &[], &tampered));
        assert!(!pk.verify(&[b""], b"", &[[0; BLOCK_BYTES]], signature));
    }

    #[test]
    fn encoded_witness_matches_faest_v3() {
        let key = FAEST_V3_WITNESS.first_chunk::<KEY_BYTES>().unwrap();
        let pk = PublicKey::new(&FAEST_V3_PK);
        // With no evaluation blocks, the witness is exactly the FAEST key commitment.
        let mut sk = [0; SECRET_KEY_BYTES];
        sk[..BLOCK_BYTES].copy_from_slice(pk.plaintext());
        sk[BLOCK_BYTES..].copy_from_slice(key);
        assert_eq!(SecretKey::from_bytes(&sk).unwrap().encode_witness(&[]).2, FAEST_V3_WITNESS);
    }

    #[test]
    fn aes_constraints_match_faest_v3() {
        use super::voleith::{block::Block, qs::Verifier};

        // faest-arch-opt 1d8330979, v3::faest_128_s: run key_sched_constraints
        // then enc_constraints_v3 (witness bit offset 448) on a degree-7 verifier
        // with 160 constraints. Exclude FAEST's separate bit and key-space checks.
        // Fixed verifier keys make the check sensitive to the constraint polynomials
        // and their order, even when the underlying AES witness is valid.
        let keys: Vec<_> = (1..=960u64).map(|i| Block::from_u64(i, i.wrapping_mul(0x9e3779b97f4a7c15))).collect();
        let delta = Block::from_bytes(&[0x42; 16]);
        let challenge = filled::<56>(1);
        let mut q = Verifier::new(&keys, delta, &challenge, QS_DEGREE);
        let pk = PublicKey::new(&FAEST_V3_PK);
        let (bits, bytes) = add_key_schedule_constraints(&mut q, 0, 16);
        add_encryption_constraints(&mut q, &bits, &bytes, 56, pk.plaintext(), pk.ciphertext());
        let check = q.verify(&[Block::ZERO; 6], &[0; 96]);
        let expected = [0x76, 0x48, 0xc7, 0xca, 0x29, 0x4d, 0x6c, 0xa4, 0xbb, 0x77, 0xb9, 0x63, 0xea, 0x0c, 0xdd, 0x14];
        assert_eq!(check, expected);
    }

    #[test]
    fn proof_sizes() {
        assert_eq!(proof_bytes(0), 5170);
        assert_eq!(proof_bytes(1), 6258);
        assert_eq!(proof_bytes(16), 22578);
    }

    #[test]
    fn aes_matches_fips_197() {
        let rks = expand_key(&FIPS_KEY);
        let (states, ct) = encrypt_with_middle_states(&rks, &FIPS_PT);
        assert_eq!(ct, FIPS_CT);
        assert_eq!(states.len(), 4);
        assert_eq!(encrypt_reference(&FIPS_KEY, &FIPS_PT), FIPS_CT);

        let key = filled::<16>(0x71);
        let block = filled::<16>(0x23);
        let rks = expand_key(&key);
        let (_, ct) = encrypt_with_middle_states(&rks, &block);
        assert_eq!(ct, encrypt_reference(&key, &block));
    }

    #[test]
    fn aes_matches_faest_v3_reference_vector() {
        let input: [u8; 16] = FAEST_V3_PK[..16].try_into().unwrap();
        let output: [u8; 16] = FAEST_V3_PK[16..].try_into().unwrap();
        let key: [u8; 16] = FAEST_V3_WITNESS[..16].try_into().unwrap();

        let rks = expand_key(&key);
        for (i, rk) in rks.chunks_exact(KEY_BYTES).skip(1).enumerate() {
            assert_eq!(&rk[..4], &FAEST_V3_WITNESS[16 + 4 * i..20 + 4 * i], "key schedule word {i}");
        }

        let (states, ct) = encrypt_with_middle_states(&rks, &input);
        assert_eq!(ct, output);
        for (i, state) in states.iter().enumerate() {
            assert_eq!(&state[..], &FAEST_V3_WITNESS[56 + 16 * i..72 + 16 * i], "middle state {i}");
        }
    }
}

#[test]
fn evaluate_and_verify() {
    let sk = SecretKey::from_bytes(&filled(0x42)).unwrap();
    let pk = sk.public_key();
    let input = b"a key transparency label";
    let (out, proof) = evaluate_one(&sk, input, &[7; PROVE_SEED_BYTES]);
    assert_eq!(proof.len(), proof_bytes(1));
    assert!(verify_one(&pk, input, &out, &proof));

    // Wrong input, output, or key.
    assert!(!verify_one(&pk, b"another label", &out, &proof));
    let mut bad_out = out;
    bad_out[BLOCK_BYTES - 1] ^= 1;
    assert!(!verify_one(&pk, input, &bad_out, &proof));
    let other = SecretKey::from_bytes(&filled(0x44)).unwrap().public_key();
    assert!(!verify_one(&other, input, &out, &proof));
}

#[test]
fn output_is_deterministic_and_proof_is_randomized() {
    let sk = SecretKey::from_bytes(&filled(0x11)).unwrap();
    let pk = sk.public_key();
    let input = b"input";
    let (out1, proof1) = evaluate_one(&sk, input, &[1; 16]);
    let (out2, proof2) = evaluate_one(&sk, input, &[2; 16]);
    assert_eq!(out1, out2);
    assert_ne!(proof1, proof2);
    assert!(verify_one(&pk, input, &out1, &proof1));
    assert!(verify_one(&pk, input, &out2, &proof2));
    assert_eq!(out1, encrypt_with_middle_states(&expand_key(sk.cipher_key()), &eval_block(input)).1);
}

#[test]
fn different_inputs_have_different_outputs() {
    let sk = SecretKey::from_bytes(&filled(0x22)).unwrap();
    let (a, _) = evaluate_one(&sk, b"a", &[1; 16]);
    let (b, _) = evaluate_one(&sk, b"b", &[1; 16]);
    assert_ne!(a, b);
}

/// Regression test for the pseudorandomness attack from the mailing list thread: the old
/// evaluation `AES(K, X ^ Y0)` was predictable at `X = X0 ^ Y0`. Here evaluation hashes `X` with
/// domain separation and never XORs a public-key value into the AES input.
#[test]
fn known_input_attack_does_not_apply() {
    let sk = SecretKey::from_bytes(&filled(0x34)).unwrap();
    let pk = sk.public_key();
    let attack_input: Vec<u8> = pk.plaintext().iter().zip(pk.ciphertext()).map(|(a, b)| a ^ b).collect();
    let (out, proof) = evaluate_one(&sk, &attack_input, &[5; 16]);
    assert_ne!(out, *pk.ciphertext());
    assert!(verify_one(&pk, &attack_input, &out, &proof));
}

#[test]
fn rejects_tampered_proof() {
    let sk = SecretKey::from_bytes(&filled(0x55)).unwrap();
    let pk = sk.public_key();
    let (out, proof) = evaluate_one(&sk, b"input", &[9; 16]);
    for off in [0, proof_bytes(1) / 2, proof_bytes(1) - 1] {
        let mut bad = proof.clone();
        bad[off] ^= 1;
        assert!(!verify_one(&pk, b"input", &out, &bad), "offset {off}");
    }
}

#[test]
fn random_key_and_rng() {
    let mut rng = rand::rng();
    let sk = SecretKey::generate(&mut rng);
    let pk = sk.public_key();
    let inputs: [&[u8]; 1] = [b"input"];
    let (outputs, proof) = sk.evaluate(&inputs, b"", &mut rng);
    assert_eq!(SecretKey::from_bytes(sk.to_bytes()).unwrap().public_key(), pk);
    assert!(PublicKey::new(pk.as_bytes()).verify(&inputs, b"", &outputs, &proof));
    for offset in [0, BLOCK_BYTES] {
        let mut bytes = *pk.as_bytes();
        bytes[offset] ^= 1;
        assert!(!PublicKey::new(&bytes).verify(&inputs, b"", &outputs, &proof));
    }
}

#[test]
fn zero_key_is_supported() {
    let sk = SecretKey::from_bytes(&[0; SECRET_KEY_BYTES]).unwrap();
    let pk = sk.public_key();
    let (out, proof) = evaluate_one(&sk, b"input", &[1; PROVE_SEED_BYTES]);
    assert!(verify_one(&pk, b"input", &out, &proof));
}

#[test]
fn aad_binds_the_proof_but_not_the_outputs() {
    let mut rng = rand::rng();
    let sk = SecretKey::generate(&mut rng);
    let pk = sk.public_key();
    let inputs: [&[u8]; 2] = [b"first", b"second"];
    let aad = b"round\0\xff";
    let (outputs, proof) = sk.evaluate(&inputs, aad, &mut rng);
    let (without_aad, _) = sk.evaluate(&inputs, b"", &mut rng);
    assert_eq!(outputs, without_aad);
    assert!(pk.verify(&inputs, aad, &outputs, &proof));
    assert!(!pk.verify(&inputs, b"round\0\xfe", &outputs, &proof));
    assert!(!pk.verify(&inputs, b"", &outputs, &proof));
}

#[test]
fn batch_matches_individual_evaluations() {
    let sk = SecretKey::from_bytes(&filled(0x78)).unwrap();
    let pk = sk.public_key();
    let inputs: [&[u8]; 4] = [b"label 0", b"label 1", b"label 2", b"label 3"];
    let (outputs, proof) = sk.evaluate_with_seed(&inputs, b"", &[3; PROVE_SEED_BYTES]);
    assert_eq!(outputs.len(), inputs.len());
    assert_eq!(proof.len(), proof_bytes(inputs.len()));
    for (input, output) in inputs.iter().zip(&outputs) {
        let (single, _) = evaluate_one(&sk, input, &[4; PROVE_SEED_BYTES]);
        assert_eq!(*output, single);
    }
    assert!(pk.verify(&inputs, b"", &outputs, &proof));

    // The batch is order-sensitive and binds every output and input.
    let reordered: [&[u8]; 4] = [inputs[1], inputs[0], inputs[2], inputs[3]];
    assert!(!pk.verify(&reordered, b"", &outputs, &proof));
    let mut wrong_outputs = outputs.clone();
    wrong_outputs[2][0] ^= 1;
    assert!(!pk.verify(&inputs, b"", &wrong_outputs, &proof));
    let mut wrong_inputs = inputs;
    wrong_inputs[3] = b"different label";
    assert!(!pk.verify(&wrong_inputs, b"", &outputs, &proof));
}

#[test]
fn batch_rejects_tampered_proof() {
    let sk = SecretKey::from_bytes(&filled(0x88)).unwrap();
    let pk = sk.public_key();
    let inputs: [&[u8]; 2] = [b"a", b"b"];
    let (outputs, proof) = sk.evaluate_with_seed(&inputs, b"", &[8; PROVE_SEED_BYTES]);
    for off in [0, proof.len() / 2, proof.len() - 1] {
        let mut bad = proof.clone();
        bad[off] ^= 1;
        assert!(!pk.verify(&inputs, b"", &outputs, &bad), "offset {off}");
    }
    assert!(!pk.verify(&inputs, b"", &outputs, &proof[..proof.len() - 1]));
}

#[test]
fn single_input_batch() {
    let sk = SecretKey::from_bytes(&filled(0x99)).unwrap();
    let pk = sk.public_key();
    let input: &[u8] = b"input";
    let (outputs, proof) = sk.evaluate_with_seed(&[input], b"", &[6; PROVE_SEED_BYTES]);
    assert_eq!(outputs.len(), 1);
    assert_eq!(proof.len(), proof_bytes(1));
    assert!(pk.verify(&[input], b"", &outputs, &proof));
}
