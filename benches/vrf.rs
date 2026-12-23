// Copyright 2026 The vole-vrf Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! VRF batch evaluation and verification benchmarks.

use criterion::{BenchmarkId, Criterion, criterion_group, criterion_main};
use getrandom::{SysRng, rand_core::UnwrapErr};
use std::hint::black_box;
use std::time::Duration;
use vole_vrf as vrf;

fn filled<const N: usize>(start: u8) -> [u8; N] {
    core::array::from_fn(|i| start.wrapping_add(i as u8))
}

fn bench_vrf(c: &mut Criterion) {
    let sk = vrf::SecretKey::new(&filled(0x60));
    let pk = sk.public_key();
    let mut rng = UnwrapErr(SysRng);

    let mut g = c.benchmark_group("vrf");
    g.sample_size(30).measurement_time(Duration::from_secs(2));

    for n in [1, 4, 8, 16] {
        let inputs: Vec<Vec<u8>> = (0..n).map(|i| format!("key transparency label {i}").into_bytes()).collect();
        let input_refs: Vec<&[u8]> = inputs.iter().map(Vec::as_slice).collect();
        g.bench_with_input(BenchmarkId::new("evaluate_batch", n), &n, |b, _| {
            b.iter(|| black_box(vrf::evaluate_batch(&sk, &input_refs, &mut rng)))
        });
        let (outputs, proof) = vrf::evaluate_batch(&sk, &input_refs, &mut rng);
        g.bench_with_input(BenchmarkId::new("verify_batch", n), &n, |b, _| {
            b.iter(|| black_box(vrf::verify_batch(&pk, &input_refs, &outputs, &proof).unwrap()))
        });
    }
    g.finish();
}

criterion_group!(benches, bench_vrf);
criterion_main!(benches);
