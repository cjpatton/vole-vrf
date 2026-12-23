// Copyright (c) 2026 The vole-vrf Authors
// SPDX-License-Identifier: BSD-3-Clause

use vole_vrf::SecretKey;

fn main() {
    let mut rng = rand::rng();
    let sk = SecretKey::generate(&mut rng);
    let pk = sk.public_key();
    let inputs: [&[u8]; _] = [b"do", b"good", b"be", b"good"];
    let (outputs, proof) = sk.evaluate_batch(&inputs, &mut rng);
    pk.verify_batch(&inputs, &outputs, &proof).expect("proof is invalid");

    println!("Proof length: {}", proof.len());
    for (x, y) in inputs.iter().zip(outputs) {
        println!("{} {}", hex::encode(y), std::str::from_utf8(x).unwrap());
    }
}
