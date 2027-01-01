// Copyright (c) 2026 The vole-vrf Authors
// SPDX-License-Identifier: BSD-3-Clause

//! A VRF ("Verifiable Random Function") inspired by [FAEST].
//!
//! Each evaluator samples a 128-bit Rijndael key `K` and an independent random block `X`, then publishes
//! `(X, Rijndael(K, X))`. For each input, the evaluator computes `Rijndael(K, H(input))`. A single proof
//! shows knowledge of the same `K` for the public key and every input/output pair in a batch.
//!
//! [FAEST]: https://faest.info

mod rijndael;
#[cfg(test)]
mod tests;

use rand::CryptoRng;
use vole_mole::voleith;
use voleith::hash::Shake128;
use voleith::qs::Qs;
use voleith::{PROVE_SEED_BYTES, Relation};

use rijndael::{
    KEY_SCHED_WITNESS_BYTES, MIDDLE_STATES_BYTES, add_encryption_constraints, add_key_schedule_constraints,
    encrypt_with_middle_states, expand_key,
};

// Domain separation tags follow [vole-mole]'s convention: a randomly chosen, fixed
// algorithm identifier (little-endian), a version byte, and a purpose byte.
//
// [vole-mole]: <https://github.com/Moderation-of-unLinkable-Endorsements/vole-mole-rs>
type Dst = [u8; 4];
const ALGORITHM_ID: [u8; 2] = 0x59fb_u16.to_le_bytes();
const VERSION: u8 = cfg!(feature = "rijndael256") as u8;
const PROOF_DST: Dst = [ALGORITHM_ID[0], ALGORITHM_ID[1], VERSION, 0x01];
const EVAL_DST: Dst = [ALGORITHM_ID[0], ALGORITHM_ID[1], VERSION, 0x02];

/// A SHAKE128 query framed as `DST || fields || HASH_SUFFIX`.
struct Hash(Shake128);

impl Hash {
    const HASH_SUFFIX: u8 = 0x80;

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
        h.update_byte(Self::HASH_SUFFIX);
        h.finalize()
    }
}

fn add_bit_constraints<Q: Qs>(q: &mut Q, n: usize) {
    for i in 0..n {
        let b = q.witness_bit(i);
        q.add_bit_constraint(&b);
    }
}

const KEY_BYTES: usize = 16;
pub const BLOCK_BYTES: usize = if cfg!(feature = "rijndael256") { 32 } else { 16 };
pub const SECRET_KEY_BYTES: usize = KEY_BYTES + BLOCK_BYTES;
pub const PUBLIC_KEY_BYTES: usize = 2 * BLOCK_BYTES;

// Witness layout: K || key-schedule words || middle states (key commitment) || middle states (input 0) || ...
const WIT_OFF_KEY: usize = 0;
const WIT_OFF_KEY_SCHED: usize = WIT_OFF_KEY + KEY_BYTES;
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

/// VRF secret key, encoded as `X || K`.
#[derive(Clone)]
pub struct SecretKey([u8; SECRET_KEY_BYTES]);

impl core::fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SecretKey").finish_non_exhaustive()
    }
}

impl SecretKey {
    /// Decode a VRF key. The two low bits of the first Rijndael key byte cannot both be set.
    pub fn from_bytes(bytes: &[u8; SECRET_KEY_BYTES]) -> Option<Self> {
        (bytes[BLOCK_BYTES] & 3 != 3).then_some(Self(*bytes))
    }

    pub fn generate(rng: &mut (impl CryptoRng + ?Sized)) -> Self {
        let mut bytes = [0u8; SECRET_KEY_BYTES];
        // FAEST samples K until valid, then draws X once.
        loop {
            rng.fill_bytes(&mut bytes[BLOCK_BYTES..]);
            if let Some(mut sk) = Self::from_bytes(&bytes) {
                rng.fill_bytes(&mut sk.0[..BLOCK_BYTES]);
                return sk;
            }
        }
    }

    pub fn to_bytes(&self) -> &[u8; SECRET_KEY_BYTES] {
        &self.0
    }

    fn cipher_key(&self) -> &[u8; KEY_BYTES] {
        self.0.last_chunk().unwrap()
    }

    pub fn public_key(&self) -> PublicKey {
        let block = self.0.first_chunk().unwrap();
        let mut bytes = [0; PUBLIC_KEY_BYTES];
        bytes[..BLOCK_BYTES].copy_from_slice(block);
        bytes[BLOCK_BYTES..].copy_from_slice(&encrypt_with_middle_states(&expand_key(self.cipher_key()), block).1);
        PublicKey(bytes)
    }

    /// Evaluate the VRF at a batch of inputs with one randomized proof.
    ///
    /// The Rijndael key schedule is shared across all inputs. Returns the outputs in the same order as
    /// `inputs`, and a proof of length [`proof_bytes`]`(inputs.len())`. Additional authenticated
    /// data (`aad`) is bound to the proof but does not affect the outputs.
    pub fn evaluate(
        &self,
        inputs: &[&[u8]],
        aad: &[u8],
        rng: &mut (impl CryptoRng + ?Sized),
    ) -> (Vec<[u8; BLOCK_BYTES]>, Vec<u8>) {
        let mut rho = [0u8; PROVE_SEED_BYTES];
        rng.fill_bytes(&mut rho);
        self.evaluate_with_seed(inputs, aad, &rho)
    }

    /// Internal helper with a fixed prover seed.
    pub(crate) fn evaluate_with_seed(
        &self,
        inputs: &[&[u8]],
        aad: &[u8],
        rho: &[u8; PROVE_SEED_BYTES],
    ) -> (Vec<[u8; BLOCK_BYTES]>, Vec<u8>) {
        let blocks: Vec<_> = inputs.iter().map(|input| eval_block(input)).collect();
        let (pk, outputs, w) = self.encode_witness(&blocks);
        let rel = VrfRelation { pk, blocks: &blocks, inputs, aad, outputs: &outputs };
        let proof = voleith::prove(&rel, &w, rho);
        (outputs, proof)
    }
}

/// The VRF public key, encoded as `X || Rijndael(K, X)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PublicKey([u8; PUBLIC_KEY_BYTES]);

impl PublicKey {
    pub fn new(bytes: &[u8; PUBLIC_KEY_BYTES]) -> Self {
        Self(*bytes)
    }

    pub fn as_bytes(&self) -> &[u8; PUBLIC_KEY_BYTES] {
        &self.0
    }

    fn plaintext(&self) -> &[u8; BLOCK_BYTES] {
        self.0.first_chunk().unwrap()
    }

    fn ciphertext(&self) -> &[u8; BLOCK_BYTES] {
        self.0.last_chunk().unwrap()
    }

    /// Verify a batched VRF proof, checking that it proves each `outputs[i]` for `inputs[i]`.
    /// Supply the same `aad` used by [`SecretKey::evaluate`].
    pub fn verify(&self, inputs: &[&[u8]], aad: &[u8], outputs: &[[u8; BLOCK_BYTES]], proof: &[u8]) -> bool {
        if inputs.len() != outputs.len() || proof.len() != proof_bytes(inputs.len()) {
            return false;
        }
        if inputs.iter().any(|input| u32::try_from(input.len()).is_err()) {
            return false;
        }
        let blocks: Vec<[u8; BLOCK_BYTES]> = inputs.iter().map(|input| eval_block(input)).collect();
        let rel = VrfRelation { pk: *self, blocks: &blocks, inputs, aad, outputs };
        voleith::verify(&rel, proof)
    }
}

/// The Rijndael evaluation input `x = H_eval(input)`.
fn eval_block(input: &[u8]) -> [u8; BLOCK_BYTES] {
    let mut h = Hash::new(&EVAL_DST);
    h.update_var(input);
    h.finalize()
}

struct VrfRelation<'a> {
    pk: PublicKey,
    blocks: &'a [[u8; BLOCK_BYTES]],
    inputs: &'a [&'a [u8]],
    aad: &'a [u8],
    outputs: &'a [[u8; BLOCK_BYTES]],
}

impl Relation for VrfRelation<'_> {
    type Params = voleith::Faest128f;
    // hash_instance appends PROOF_DST except in FAEST compatibility mode.
    const DST: Option<Dst> = None;
    const QS_DEGREE: usize = QS_DEGREE;
    // FAEST v3 uses the Rijndael key as the first 128 CRT label rows.
    const REUSE_CRT_WITNESS: bool = true;

    fn witness_prefix_bytes(&self) -> usize {
        // FAEST derives the prover seed from K, mu and rho.
        if self.blocks.is_empty() { KEY_BYTES } else { self.witness_bytes() }
    }

    fn witness_bytes(&self) -> usize {
        witness_bytes_for(self.blocks.len())
    }

    fn hash_instance(&self, h: &mut Shake128) {
        h.update(self.pk.as_bytes());
        if !cfg!(feature = "rijndael256") && self.blocks.is_empty() {
            // FAEST hashes the public key followed by the unframed message.
            h.update(self.aad);
            return;
        }
        let num_inputs = u32::try_from(self.blocks.len()).expect("VRF batch longer than u32::MAX inputs");
        h.update(&num_inputs.to_le_bytes());
        for (block, output) in self.blocks.iter().zip(self.outputs) {
            h.update(block).update(output);
        }
        for input in self.inputs {
            let len = u32::try_from(input.len()).expect("VRF input longer than u32::MAX bytes");
            h.update(&len.to_le_bytes()).update(input);
        }
        // The input count and lengths delimit the batch; only the fixed tag follows AAD.
        h.update(self.aad).update(&PROOF_DST);
    }

    fn constraints<Q: Qs>(&self, q: &mut Q, _chal2: &[u8; voleith::params::QS_CHALLENGE_BYTES]) {
        add_bit_constraints(q, 8 * self.witness_bytes());
        // FAEST's key-space restriction, in the reference constraint order.
        let k0 = q.bit_to_val(&q.witness_bit(0));
        let k1 = q.bit_to_val(&q.witness_bit(1));
        q.add_constraint(&q.val_mul::<1, 1, 2>(&k0, &k1));
        let (key_bits, round_key_bytes) = add_key_schedule_constraints(q, WIT_OFF_KEY, WIT_OFF_KEY_SCHED);
        add_encryption_constraints(
            q,
            &key_bits,
            &round_key_bytes,
            block_witness_offset(0),
            self.pk.plaintext(),
            self.pk.ciphertext(),
        );
        for (i, (block, output)) in self.blocks.iter().zip(self.outputs).enumerate() {
            // The key commitment uses block witness offset 0; input `i` uses offset `i + 1`.
            add_encryption_constraints(q, &key_bits, &round_key_bytes, block_witness_offset(i + 1), block, output);
        }
    }
}

impl SecretKey {
    fn encode_witness(&self, blocks: &[[u8; BLOCK_BYTES]]) -> (PublicKey, Vec<[u8; BLOCK_BYTES]>, Vec<u8>) {
        let key = self.cipher_key();
        let keys = expand_key(key);
        let mut w = Vec::with_capacity(witness_bytes_for(blocks.len()));
        w.extend_from_slice(key);
        for chunk in keys[KEY_BYTES..].chunks_exact(KEY_BYTES) {
            w.extend_from_slice(&chunk[..4]);
        }
        let mut encrypt = |block| {
            let (states, ct) = encrypt_with_middle_states(&keys, block);
            w.extend_from_slice(states.as_flattened());
            ct
        };
        let x = self.0.first_chunk().unwrap();
        let mut pk = [0; PUBLIC_KEY_BYTES];
        pk[..BLOCK_BYTES].copy_from_slice(x);
        pk[BLOCK_BYTES..].copy_from_slice(&encrypt(x));
        let outputs = blocks.iter().map(encrypt).collect();
        (PublicKey(pk), outputs, w)
    }
}
