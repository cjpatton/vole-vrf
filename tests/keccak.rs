// Copyright (c) 2026 The vole-vrf Authors
// SPDX-License-Identifier: BSD-3-Clause

use vole_vrf::keccak::{SecretKey, fast_proof_bytes, proof_bytes};

#[test]
fn fast_matches_small_outputs() {
    let mut rng = rand::rng();
    let sk = SecretKey::generate(&mut rng);
    let pk = sk.public_key();
    let inputs = [[1; 32], [2; 32]];
    let (outputs, small) = sk.evaluate(&inputs, b"aad", &mut rng);
    let (mut fast_outputs, fast) = sk.evaluate_fast(&inputs, b"aad", &mut rng);
    assert_eq!(fast_outputs, outputs);
    assert_eq!(fast.len(), fast_proof_bytes(inputs.len()));
    assert!(pk.verify_fast(&inputs, b"aad", &outputs, &fast));
    assert!(!pk.verify_fast(&inputs, b"aad", &outputs, &small));
    assert!(!pk.verify(&inputs, b"aad", &outputs, &fast));
    assert!(!pk.verify_fast(&inputs, b"", &outputs, &fast));
    fast_outputs[1][31] ^= 1;
    assert!(!pk.verify_fast(&inputs, b"aad", &fast_outputs, &fast));
}

#[test]
fn known_answers_and_batch_binding() {
    let mut rng = rand::rng();
    let sk = SecretKey::from_bytes(&core::array::from_fn(|i| i as u8));
    let pk = sk.public_key();
    let x = core::array::from_fn(|i| i as u8);
    let inputs = [x, [0; 32], x];
    let (mut outputs, mut proof) = sk.evaluate(&inputs, b"aad", &mut rng);
    // Generated with vole-mole's tools/keccak_ref.py, keccak_p(state, 800, 12)[:32].
    assert_eq!(
        pk.as_bytes(),
        &[
            56, 182, 85, 255, 133, 117, 241, 118, 59, 182, 48, 62, 45, 234, 150, 111, 238, 62, 130, 245, 103, 195, 137,
            15, 152, 224, 59, 122, 141, 48, 248, 31
        ]
    );
    assert_eq!(
        outputs[0],
        [
            142, 57, 83, 232, 53, 7, 250, 14, 150, 90, 167, 225, 60, 51, 90, 37, 89, 187, 87, 139, 213, 145, 25, 121,
            197, 61, 167, 10, 237, 155, 249, 140
        ]
    );
    assert_ne!(&outputs[1], pk.as_bytes());
    assert_eq!(outputs[0], outputs[2]);
    assert_eq!(proof.len(), proof_bytes(inputs.len()));
    assert!(pk.verify(&inputs, b"aad", &outputs, &proof));
    assert!(!pk.verify(&inputs, b"", &outputs, &proof));
    assert!(!pk.verify(&inputs, b"aad", &outputs[..2], &proof));
    let mut changed = inputs;
    changed[1][31] ^= 1;
    assert!(!pk.verify(&changed, b"aad", &outputs, &proof));
    outputs[2][31] ^= 1;
    assert!(!pk.verify(&inputs, b"aad", &outputs, &proof));
    outputs[2][31] ^= 1;
    proof[0] ^= 1;
    assert!(!pk.verify(&inputs, b"aad", &outputs, &proof));
}

#[test]
fn empty_batch() {
    let mut rng = rand::rng();
    let sk = SecretKey::generate(&mut rng);
    let (outputs, proof) = sk.evaluate(&[], b"message", &mut rng);
    assert!(outputs.is_empty());
    assert_eq!(proof.len(), proof_bytes(0));
    assert!(sk.public_key().verify(&[], b"message", &[], &proof));
}
