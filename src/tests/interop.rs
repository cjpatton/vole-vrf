// Copyright (c) 2026 The vole-vrf Authors
// SPDX-License-Identifier: BSD-3-Clause

use crate::{PublicKey, SecretKey};
use voleith::{L128, faest};

#[test]
fn faest_verifies_empty_batch() {
    let mut rng = rand::rng();
    let sk = SecretKey::generate(&mut rng);
    let pk = faest::PublicKey::<L128>::from_bytes(sk.public_key().as_bytes()).unwrap();
    for message in [b"".as_slice(), b"hello\0\xff", &[0x42; 512]] {
        let (outputs, proof) = sk.evaluate(&[], message, &mut rng);
        assert!(outputs.is_empty());
        faest::verify(&faest::ParameterSet::<L128>::FAST, &pk, message, &proof).unwrap();
    }
}

#[test]
fn vrf_verifies_faest_signature() {
    let mut rng = rand::rng();
    let (sk, pk) = faest::keygen::<L128, _>(&mut rng);
    let vrf_pk = PublicKey::new(pk.as_bytes().try_into().unwrap());
    let vrf_sk = SecretKey::from_bytes(sk.as_bytes().try_into().unwrap()).unwrap();
    assert_eq!(vrf_sk.public_key(), vrf_pk);

    let set = faest::ParameterSet::<L128>::FAST;
    let signature = faest::sign(&set, &sk, b"", &mut rng).unwrap();
    assert!(vrf_pk.verify(&[], b"", &[], &signature));
    let other = faest::sign(&set, &sk, b"not empty", &mut rng).unwrap();
    assert!(vrf_pk.verify(&[], b"not empty", &[], &other));
    assert!(!vrf_pk.verify(&[], b"", &[], &other));
}
