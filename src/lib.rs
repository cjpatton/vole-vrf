// Copyright (c) 2026 The vole-vrf Authors
// SPDX-License-Identifier: BSD-3-Clause

//! A VRF ("Verifiable Random Function") inspired by [FAEST].
//!
//! The secret key is an AES-128 key `K` and the public key is `pub = AES(K, C)` where `C` is a
//! public constant. To evaluate the VRF at `input`, the evaluator computes `output = AES(K,
//! Hash(input))` and produces a proof of knowledge of `K` for which `output = AES(K, Hash(input))`
//! and `pub = AES(K, C)`. Evaluation is also batchable, meaning the evaluates the function on
//! multiple inputs and produces a single proof that covers all of them. This allows amortizing the
//! cost of AES evaluation over multiple blocks.
//!
//! [FAEST]: https://faest.info

mod aes_circuit;
#[cfg(test)]
mod tests;

use rand::CryptoRng;
use vole_mole::voleith;
use voleith::hash::Shake128;
use voleith::qs::Qs;
use voleith::{PROVE_SEED_BYTES, Relation};

use aes_circuit::{
    MIDDLE_STATES_BYTES, add_aes_constraints, add_key_schedule_constraints, encrypt_with_middle_states, expand_key,
};

type Dst = [u8; 4];

const VERSION: u8 = 0;
const PROOF_DST: Dst = [0x05, 0x00, VERSION, 0x01];
const EVAL_DST: Dst = [0x05, 0x00, VERSION, 0x02];
const HASH_SUFFIX: u8 = 0x80;
const KEY_COMMIT_BLOCK: [u8; BLOCK_BYTES] = {
    const { assert!(VERSION < 100) };
    let prefix = b"vole-vrf-";
    let mut block = [0u8; BLOCK_BYTES];
    let mut i = 0;
    while i < prefix.len() {
        block[i] = prefix[i];
        i += 1;
    }
    block[prefix.len()] = b'0' + VERSION / 10;
    block[prefix.len() + 1] = b'0' + VERSION % 10;
    block
};

/// A SHAKE128 query framed as `DST || fields || HASH_SUFFIX`.
struct Hash(Shake128);

impl Hash {
    fn new(dst: &Dst) -> Self {
        let mut h = Shake128::new();
        h.update(dst);
        Self(h)
    }

    fn update_var(&mut self, data: &[u8]) -> &mut Self {
        let len = u32::try_from(data.len()).expect("field longer than u32::MAX bytes");
        self.0.update(&len.to_le_bytes()).update(data);
        self
    }

    fn finalize<const N: usize>(self) -> [u8; N] {
        let mut h = self.0;
        h.update_byte(HASH_SUFFIX);
        h.finalize()
    }
}

fn add_bit_constraints<Q: Qs>(q: &mut Q, n: usize) {
    for i in 0..n {
        let b = q.witness_bit(i);
        q.add_bit_constraint(&b);
    }
}

pub const KEY_BYTES: usize = 16;
pub const BLOCK_BYTES: usize = 16;

// Witness layout: K || key-schedule words || middle states (key commitment) || middle states (input 0) || ...
const WIT_OFF_KEY: usize = 0;
const WIT_OFF_KEY_SCHED: usize = WIT_OFF_KEY + KEY_BYTES;
const KEY_SCHED_WITNESS_BYTES: usize = 10 * 4;
const WIT_OFF_BLOCKS: usize = WIT_OFF_KEY_SCHED + KEY_SCHED_WITNESS_BYTES;

const QS_DEGREE: usize = 7;

const fn witness_bytes_for(num_inputs: usize) -> usize {
    WIT_OFF_BLOCKS + MIDDLE_STATES_BYTES * (1 + num_inputs)
}

fn block_witness_offset(eval_index: usize) -> usize {
    WIT_OFF_BLOCKS + MIDDLE_STATES_BYTES * eval_index
}

/// The length of a proof for a batch of `num_inputs` VRF inputs.
pub fn proof_bytes(num_inputs: usize) -> usize {
    voleith::layout::<VrfRelation<'static>>(witness_bytes_for(num_inputs)).proof_bytes
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    InvalidProof,
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Error::InvalidProof => "VRF: invalid proof",
        })
    }
}

impl std::error::Error for Error {}

/// The VRF secret key: a uniformly random AES-128 key.
#[derive(Clone)]
pub struct SecretKey([u8; KEY_BYTES]);

impl core::fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SecretKey").finish_non_exhaustive()
    }
}

impl SecretKey {
    pub fn new(bytes: &[u8; KEY_BYTES]) -> Self {
        Self(*bytes)
    }

    pub fn generate(rng: &mut (impl CryptoRng + ?Sized)) -> Self {
        let mut bytes = [0u8; KEY_BYTES];
        rng.fill_bytes(&mut bytes);
        Self(bytes)
    }

    pub fn to_bytes(&self) -> &[u8; KEY_BYTES] {
        &self.0
    }

    pub fn public_key(&self) -> PublicKey {
        PublicKey(encrypt_block(&self.0, &KEY_COMMIT_BLOCK))
    }

    /// Evaluate the VRF at a batch of inputs with one randomized proof.
    ///
    /// The AES key schedule is shared across all inputs. Returns the outputs in the same order as
    /// `inputs`, and a proof of length [`proof_bytes`]`(inputs.len())`.
    pub fn evaluate(&self, inputs: &[&[u8]], rng: &mut (impl CryptoRng + ?Sized)) -> (Vec<[u8; BLOCK_BYTES]>, Vec<u8>) {
        let mut rho = [0u8; PROVE_SEED_BYTES];
        rng.fill_bytes(&mut rho);
        self.evaluate_with_seed(inputs, &rho)
    }

    /// Internal helper with a fixed prover seed.
    pub(crate) fn evaluate_with_seed(
        &self,
        inputs: &[&[u8]],
        rho: &[u8; PROVE_SEED_BYTES],
    ) -> (Vec<[u8; BLOCK_BYTES]>, Vec<u8>) {
        let pk = self.public_key();
        let blocks: Vec<[u8; BLOCK_BYTES]> = inputs.iter().map(|input| eval_block(input)).collect();
        let outputs: Vec<[u8; BLOCK_BYTES]> = blocks.iter().map(|block| encrypt_block(&self.0, block)).collect();
        let w = encode_witness(self, pk.as_bytes(), &blocks, &outputs);
        let rel = VrfRelation { pk: *pk.as_bytes(), blocks: &blocks, inputs, outputs: &outputs };
        let proof = voleith::prove(&rel, &w, rho);
        (outputs, proof)
    }
}

/// The VRF public key: `AES(K, KEY_COMMIT_BLOCK)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PublicKey([u8; BLOCK_BYTES]);

impl PublicKey {
    pub fn new(bytes: &[u8; BLOCK_BYTES]) -> Self {
        Self(*bytes)
    }

    pub fn as_bytes(&self) -> &[u8; BLOCK_BYTES] {
        &self.0
    }

    /// Verify a batched VRF proof, checking that it proves each `outputs[i]` for `inputs[i]`.
    pub fn verify(&self, inputs: &[&[u8]], outputs: &[[u8; BLOCK_BYTES]], proof: &[u8]) -> Result<(), Error> {
        if inputs.len() != outputs.len() || proof.len() != proof_bytes(inputs.len()) {
            return Err(Error::InvalidProof);
        }
        if inputs.iter().any(|input| u32::try_from(input.len()).is_err()) {
            return Err(Error::InvalidProof);
        }
        let blocks: Vec<[u8; BLOCK_BYTES]> = inputs.iter().map(|input| eval_block(input)).collect();
        let rel = VrfRelation { pk: self.0, blocks: &blocks, inputs, outputs };
        if !voleith::verify(&rel, proof) {
            return Err(Error::InvalidProof);
        }
        Ok(())
    }
}

/// The AES evaluation input `x = H_eval(input)`.
fn eval_block(input: &[u8]) -> [u8; BLOCK_BYTES] {
    let mut h = Hash::new(&EVAL_DST);
    h.update_var(input);
    h.finalize()
}

/// AES-128 encryption of one block.
fn encrypt_block(key: &[u8; KEY_BYTES], block: &[u8; BLOCK_BYTES]) -> [u8; BLOCK_BYTES] {
    use aes::Aes128;
    use aes::cipher::{Array, BlockCipherEncrypt, KeyInit};
    let cipher = Aes128::new(&Array::from(*key));
    let mut b = Array::from(*block);
    cipher.encrypt_block(&mut b);
    b.0
}

struct VrfRelation<'a> {
    pk: [u8; BLOCK_BYTES],
    blocks: &'a [[u8; BLOCK_BYTES]],
    inputs: &'a [&'a [u8]],
    outputs: &'a [[u8; BLOCK_BYTES]],
}

impl Relation for VrfRelation<'_> {
    type Params = voleith::Em128f;
    const DST: Dst = PROOF_DST;
    const QS_DEGREE: usize = QS_DEGREE;
    // The first 16 witness bytes are the uniform secret AES key.
    const REUSE_CRT_WITNESS: bool = true;

    fn witness_bytes(&self) -> usize {
        witness_bytes_for(self.blocks.len())
    }

    fn hash_instance(&self, h: &mut Shake128) {
        let num_inputs = u32::try_from(self.blocks.len()).expect("VRF batch longer than u32::MAX inputs");
        h.update(&self.pk).update(&num_inputs.to_le_bytes());
        for (block, output) in self.blocks.iter().zip(self.outputs) {
            h.update(block).update(output);
        }
        for input in self.inputs {
            let len = u32::try_from(input.len()).expect("VRF input longer than u32::MAX bytes");
            h.update(&len.to_le_bytes()).update(input);
        }
    }

    fn constraints<Q: Qs>(&self, q: &mut Q, _chal2: &[u8; voleith::params::QS_CHALLENGE_BYTES]) {
        add_bit_constraints(q, 8 * self.witness_bytes());
        let (key_bits, round_key_bytes) = add_key_schedule_constraints(q, WIT_OFF_KEY, WIT_OFF_KEY_SCHED);
        add_aes_constraints(q, &key_bits, &round_key_bytes, block_witness_offset(0), &KEY_COMMIT_BLOCK, &self.pk);
        for (i, (block, output)) in self.blocks.iter().zip(self.outputs).enumerate() {
            // The key commitment uses block witness offset 0; input `i` uses offset `i + 1`.
            add_aes_constraints(q, &key_bits, &round_key_bytes, block_witness_offset(i + 1), block, output);
        }
    }
}

fn encode_witness(
    sk: &SecretKey,
    pk: &[u8; BLOCK_BYTES],
    blocks: &[[u8; BLOCK_BYTES]],
    outputs: &[[u8; BLOCK_BYTES]],
) -> Vec<u8> {
    let mut w = vec![0u8; witness_bytes_for(blocks.len())];
    w[WIT_OFF_KEY..WIT_OFF_KEY + KEY_BYTES].copy_from_slice(&sk.0);
    let rks = expand_key(&sk.0);
    // The key-schedule witness holds the first word of each expanded round key.
    for (r, rk) in rks.iter().enumerate() {
        w[WIT_OFF_KEY_SCHED + 4 * r..WIT_OFF_KEY_SCHED + 4 * (r + 1)].copy_from_slice(&rk[..4]);
    }

    let (pk_states, pk_ct) = encrypt_with_middle_states(&sk.0, &KEY_COMMIT_BLOCK, &rks);
    assert_eq!(&pk_ct[..], pk, "internal error: public key mismatch");
    let off = block_witness_offset(0);
    for (r, state) in pk_states.iter().enumerate() {
        w[off + r * BLOCK_BYTES..off + (r + 1) * BLOCK_BYTES].copy_from_slice(state);
    }

    for (i, (block, output)) in blocks.iter().zip(outputs).enumerate() {
        let (states, ct) = encrypt_with_middle_states(&sk.0, block, &rks);
        assert_eq!(&ct[..], &output[..], "internal error: output mismatch");
        let off = block_witness_offset(i + 1);
        for (r, state) in states.iter().enumerate() {
            w[off + r * BLOCK_BYTES..off + (r + 1) * BLOCK_BYTES].copy_from_slice(state);
        }
    }
    w
}
