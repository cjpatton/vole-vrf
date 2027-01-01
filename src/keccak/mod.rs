// Copyright (c) 2026 The vole-vrf Authors
// SPDX-License-Identifier: BSD-3-Clause

//! Experimental fixed-width VRF using vole-mole's Small and Fast Keccak-p[800,12] circuits.

mod keccak800;

use super::{ALGORITHM_ID, Dst, PROVE_SEED_BYTES, Qs, Relation, Shake128, VERSION, add_bit_constraints, voleith};
use keccak800::{Fast, Params, Small};
use rand::CryptoRng;

pub const SECRET_KEY_BYTES: usize = 16;
pub const INPUT_BYTES: usize = 32;
pub const OUTPUT_BYTES: usize = 32;
pub const PUBLIC_KEY_BYTES: usize = OUTPUT_BYTES;
type Input = [u8; INPUT_BYTES];
type Output = [u8; OUTPUT_BYTES];

const PK_DST: Dst = [ALGORITHM_ID[0], ALGORITHM_ID[1], VERSION, 3];
const EVAL_DST: Dst = [ALGORITHM_ID[0], ALGORITHM_ID[1], VERSION, 4];
const PROOF_DST: Dst = [ALGORITHM_ID[0], ALGORITHM_ID[1], VERSION, 5];

// The public key is the first call, with a distinct tag even for an all-zero input.
fn states(inputs: &[Input]) -> impl Iterator<Item = keccak800::State> + '_ {
    let pk = keccak800::init_state::<SECRET_KEY_BYTES>(&PK_DST);
    core::iter::once(pk).chain(inputs.iter().map(|input| {
        const END: usize = SECRET_KEY_BYTES + INPUT_BYTES;
        let mut state = keccak800::init_state::<END>(&EVAL_DST);
        state[SECRET_KEY_BYTES..END].copy_from_slice(input);
        state
    }))
}

// Each call commits s7 (Small) or s5 and s9 (Fast) after the shared key.
fn witness_offset<const D: usize, P: Params<D>>(index: usize) -> usize {
    SECRET_KEY_BYTES + index * P::COMMITTED_STATES_BYTES
}

/// Proof length in bytes for a batch of `num_inputs` inputs.
pub fn proof_bytes(num_inputs: usize) -> usize {
    Small::proof_bytes(num_inputs)
}

/// Proof length in bytes with the Fast circuit.
pub fn fast_proof_bytes(num_inputs: usize) -> usize {
    Fast::proof_bytes(num_inputs)
}

trait Circuit<const D: usize>: Params<D> + Sized {
    const PROOF_TAG: Dst;

    fn proof_bytes(n: usize) -> usize {
        voleith::layout::<Batch<'static, Self, D>>(witness_offset::<D, Self>(1 + n)).proof_bytes
    }
}

impl Circuit<32> for Small {
    const PROOF_TAG: Dst = PROOF_DST;
}

impl Circuit<8> for Fast {
    const PROOF_TAG: Dst = [ALGORITHM_ID[0], ALGORITHM_ID[1], VERSION, 6];
}

#[derive(Clone)]
pub struct SecretKey([u8; SECRET_KEY_BYTES]);

impl SecretKey {
    /// Sample a uniform 128-bit key.
    pub fn generate(rng: &mut (impl CryptoRng + ?Sized)) -> Self {
        let mut key = [0; SECRET_KEY_BYTES];
        rng.fill_bytes(&mut key);
        Self(key)
    }

    pub fn from_bytes(bytes: &[u8; SECRET_KEY_BYTES]) -> Self {
        Self(*bytes)
    }

    pub fn to_bytes(&self) -> &[u8; SECRET_KEY_BYTES] {
        &self.0
    }

    fn permute(&self, mut state: keccak800::State, splits: &[usize], committed: &mut [u8]) -> Output {
        state[..SECRET_KEY_BYTES].copy_from_slice(&self.0);
        *keccak800::keccak_p800(state, splits, committed).first_chunk().unwrap()
    }

    pub fn public_key(&self) -> PublicKey {
        PublicKey(self.permute(keccak800::init_state::<SECRET_KEY_BYTES>(&PK_DST), &[], &mut []))
    }

    /// Produce ordered outputs and one randomized proof binding the batch and AAD.
    pub fn evaluate(
        &self,
        inputs: &[Input],
        aad: &[u8],
        rng: &mut (impl CryptoRng + ?Sized),
    ) -> (Vec<Output>, Vec<u8>) {
        self.evaluate_with(Small, inputs, aad, rng)
    }

    /// Produce the same outputs with a larger, lower-degree proof.
    pub fn evaluate_fast(
        &self,
        inputs: &[Input],
        aad: &[u8],
        rng: &mut (impl CryptoRng + ?Sized),
    ) -> (Vec<Output>, Vec<u8>) {
        self.evaluate_with(Fast, inputs, aad, rng)
    }

    fn evaluate_with<const D: usize, P: Circuit<D>>(
        &self,
        circuit: P,
        inputs: &[Input],
        aad: &[u8],
        rng: &mut (impl CryptoRng + ?Sized),
    ) -> (Vec<Output>, Vec<u8>) {
        let mut witness = vec![0; witness_offset::<D, P>(1 + inputs.len())];
        witness[..SECRET_KEY_BYTES].copy_from_slice(&self.0);
        let mut calls = states(inputs)
            .zip(witness[SECRET_KEY_BYTES..].chunks_exact_mut(P::COMMITTED_STATES_BYTES))
            .map(|(state, chunk)| self.permute(state, P::COMMITTED_STATES, chunk));
        let pk = PublicKey(calls.next().unwrap());
        let outputs: Vec<_> = calls.collect();
        let mut rho = [0; PROVE_SEED_BYTES];
        rng.fill_bytes(&mut rho);
        let proof =
            voleith::prove(&Batch::<P, D> { _circuit: circuit, pk, inputs, outputs: &outputs, aad }, &witness, &rho);
        (outputs, proof)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PublicKey(Output);

impl PublicKey {
    pub fn new(bytes: &[u8; PUBLIC_KEY_BYTES]) -> Self {
        Self(*bytes)
    }

    pub fn as_bytes(&self) -> &[u8; PUBLIC_KEY_BYTES] {
        &self.0
    }

    pub fn verify(&self, inputs: &[Input], aad: &[u8], outputs: &[Output], proof: &[u8]) -> bool {
        inputs.len() == outputs.len()
            && proof.len() == proof_bytes(inputs.len())
            && voleith::verify(&Batch { _circuit: Small, pk: *self, inputs, outputs, aad }, proof)
    }

    /// Verify a proof produced by [`SecretKey::evaluate_fast`].
    pub fn verify_fast(&self, inputs: &[Input], aad: &[u8], outputs: &[Output], proof: &[u8]) -> bool {
        inputs.len() == outputs.len()
            && proof.len() == fast_proof_bytes(inputs.len())
            && voleith::verify(&Batch { _circuit: Fast, pk: *self, inputs, outputs, aad }, proof)
    }
}

struct Batch<'a, P, const D: usize> {
    _circuit: P,
    pk: PublicKey,
    inputs: &'a [Input],
    outputs: &'a [Output],
    aad: &'a [u8],
}

impl<const D: usize, P: Circuit<D>> Relation for Batch<'_, P, D> {
    type Params = voleith::Faest128f;
    const DST: Option<Dst> = Some(P::PROOF_TAG);
    const QS_DEGREE: usize = P::QS_DEGREE;
    // The witness starts with the uniform secret key.
    const REUSE_CRT_WITNESS: bool = true;

    fn witness_bytes(&self) -> usize {
        witness_offset::<D, P>(1 + self.inputs.len())
    }

    fn hash_instance(&self, h: &mut Shake128) {
        h.update(self.pk.as_bytes()).update(&(self.inputs.len() as u64).to_le_bytes());
        for (input, output) in self.inputs.iter().zip(self.outputs) {
            h.update(input).update(output);
        }
        h.update(self.aad);
    }

    fn constraints<Q: Qs>(&self, q: &mut Q, _chal2: &[u8; voleith::params::QS_CHALLENGE_BYTES]) {
        const MAP: keccak800::InputMap = keccak800::input_map(&[(0, 0, SECRET_KEY_BYTES)]);
        add_bit_constraints(q, 8 * self.witness_bytes());
        let expected = core::iter::once(self.pk.as_bytes()).chain(self.outputs);
        for (i, (state, output)) in states(self.inputs).zip(expected).enumerate() {
            let initial = keccak800::qs_input(q, &state, &MAP);
            let bits = P::qs_keccak(q, &initial, witness_offset::<D, P>(i), 8 * OUTPUT_BYTES);
            for (j, bit) in bits.iter().enumerate() {
                let want = q.bit_const((output[j / 8] >> (j % 8)) & 1 == 1);
                q.add_constraint(&q.bit_to_val(&q.bit_add(bit, &want)));
            }
        }
    }
}
