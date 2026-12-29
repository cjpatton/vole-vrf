// Copyright (c) 2026 The vole-vrf Authors
// SPDX-License-Identifier: BSD-3-Clause

fn main() {
    let mut rng = rand::rng();
    let sk = vole_vrf::SecretKey::generate(&mut rng);
    let pk = sk.public_key();
    let labels: Vec<_> = (0..64).map(|i| format!("label {i}")).collect();
    let inputs: Vec<_> = labels.iter().map(|label| label.as_bytes()).collect();
    println!("Batch size  Proof bytes  Bytes per input");
    for n in [1, 2, 4, 8, 16, 32, 64] {
        let batch = &inputs[..n];
        let (outputs, proof) = sk.evaluate(batch, b"", &mut rng);
        assert!(pk.verify(batch, b"", &outputs, &proof));
        let bytes = proof.len();
        println!("{n:>10}  {bytes:>11}  {:>15.2}", bytes as f64 / n as f64);
    }
}
