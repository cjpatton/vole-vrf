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
    let mut rng = rand::rng();

    let mut g = c.benchmark_group("vrf");
    g.sample_size(30).measurement_time(Duration::from_secs(2));

    for n in [1, 4, 8, 16] {
        let inputs: Vec<Vec<u8>> = (0..n).map(|i| format!("key transparency label {i}").into_bytes()).collect();
        let input_refs: Vec<&[u8]> = inputs.iter().map(Vec::as_slice).collect();
        g.bench_with_input(BenchmarkId::new("evaluate", n), &n, |b, _| {
            b.iter(|| black_box(sk.evaluate(&input_refs, b"", &mut rng)))
        });
        let (outputs, proof) = sk.evaluate(&input_refs, b"", &mut rng);
        g.bench_with_input(BenchmarkId::new("verify", n), &n, |b, _| {
            b.iter(|| black_box(pk.verify(&input_refs, b"", &outputs, &proof)))
        });
    }
    g.finish();
}

criterion_group!(benches, bench_vrf);
criterion_main!(benches);
