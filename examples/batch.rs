// Copyright (c) 2026 The vole-vrf Authors
// SPDX-License-Identifier: BSD-3-Clause

fn main() {
    let mut rng = rand::rng();
    let sk = vole_vrf::SecretKey::generate(&mut rng);
    let pk = sk.public_key();
    let hash_sk = vole_vrf::keccak::SecretKey::generate(&mut rng);
    let hash_pk = hash_sk.public_key();
    let labels: Vec<_> = (0..64).map(|i| [i; 32]).collect();
    let inputs: Vec<_> = labels.iter().map(|label| label.as_slice()).collect();
    println!("Batch size  AES proof bytes  Keccak Small bytes  Keccak Fast bytes");
    for n in [1, 2, 4, 8, 16, 32, 64] {
        let batch = &inputs[..n];
        let (outputs, proof) = sk.evaluate(batch, b"", &mut rng);
        assert!(pk.verify(batch, b"", &outputs, &proof));
        let (hash_outputs, hash_proof) = hash_sk.evaluate(&labels[..n], b"", &mut rng);
        assert!(hash_pk.verify(&labels[..n], b"", &hash_outputs, &hash_proof));
        let (fast_outputs, fast_proof) = hash_sk.evaluate_fast(&labels[..n], b"", &mut rng);
        assert_eq!(fast_outputs, hash_outputs);
        assert!(hash_pk.verify_fast(&labels[..n], b"", &fast_outputs, &fast_proof));
        println!("{n:>10}  {:>15}  {:>18}  {:>17}", proof.len(), hash_proof.len(), fast_proof.len());
    }
}
