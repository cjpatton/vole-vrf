// Copyright (c) 2026 The vole-vrf Authors
// SPDX-License-Identifier: BSD-3-Clause

//! VRF batch evaluation and verification benchmarks.

use criterion::{BenchmarkId, Criterion, criterion_group, criterion_main};
use std::hint::black_box;
use std::time::Duration;
use vole_vrf as vrf;

fn filled<const N: usize>(start: u8) -> [u8; N] {
    core::array::from_fn(|i| start.wrapping_add(i as u8))
}

fn bench_vrf(c: &mut Criterion) {
    let sk = vrf::SecretKey::from_bytes(&filled(0x60)).unwrap();
    let pk = sk.public_key();
    let hash_sk = vrf::keccak::SecretKey::from_bytes(&filled(0x70));
    let hash_pk = hash_sk.public_key();
    let mut rng = rand::rng();

    let mut g = c.benchmark_group("vrf");
    g.sample_size(30).measurement_time(Duration::from_secs(2));

    for n in [1, 4, 8, 16] {
        let inputs: Vec<[u8; 32]> = (0..n).map(|i| filled(i as u8)).collect();
        let input_refs: Vec<&[u8]> = inputs.iter().map(|x| x.as_slice()).collect();
        g.bench_with_input(BenchmarkId::new("aes/evaluate", n), &n, |b, _| {
            b.iter(|| black_box(sk.evaluate(&input_refs, b"", &mut rng)))
        });
        let (outputs, proof) = sk.evaluate(&input_refs, b"", &mut rng);
        g.bench_with_input(BenchmarkId::new("aes/verify", n), &n, |b, _| {
            b.iter(|| black_box(pk.verify(&input_refs, b"", &outputs, &proof)))
        });
        g.bench_with_input(BenchmarkId::new("keccak/evaluate", n), &n, |b, _| {
            b.iter(|| black_box(hash_sk.evaluate(&inputs, b"", &mut rng)))
        });
        let (outputs, proof) = hash_sk.evaluate(&inputs, b"", &mut rng);
        assert!(hash_pk.verify(&inputs, b"", &outputs, &proof));
        g.bench_with_input(BenchmarkId::new("keccak/verify", n), &n, |b, _| {
            b.iter(|| black_box(hash_pk.verify(&inputs, b"", &outputs, &proof)))
        });
        g.bench_with_input(BenchmarkId::new("keccak-fast/evaluate", n), &n, |b, _| {
            b.iter(|| black_box(hash_sk.evaluate_fast(&inputs, b"", &mut rng)))
        });
        let (fast_outputs, fast_proof) = hash_sk.evaluate_fast(&inputs, b"", &mut rng);
        assert_eq!(outputs, fast_outputs);
        assert!(hash_pk.verify_fast(&inputs, b"", &outputs, &fast_proof));
        g.bench_with_input(BenchmarkId::new("keccak-fast/verify", n), &n, |b, _| {
            b.iter(|| black_box(hash_pk.verify_fast(&inputs, b"", &outputs, &fast_proof)))
        });
    }
    g.finish();
}

criterion_group!(benches, bench_vrf);
criterion_main!(benches);
