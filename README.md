# vole-vrf

A prototype post-quantum verifiable random function (VRF) from AES-128 and
VOLE-in-the-Head, built on the [vole-mole] proof system.

The secret key is a uniform AES-128 key `K`. The public key commits to it as
`Y0 = AES(K, c)`. To evaluate at an input `X`, hash `X` with domain separation
to a block `x = H_eval(X)` and set `Y = AES(K, x)`. A proof proves knowledge of
`K` such that both `Y0 = AES(K, c)` and `Y = AES(K, x)`.

Unlike the VRF sketch in the Key Transparency mailing list thread "Post-Quantum
Updates" (December 2026), evaluation does not XOR a public-key value into the
AES input. That sketch evaluated `Y = AES(K, X ^ Y0)`, which lets anyone predict
`Y(X0 ^ Y0) = Y0`. Hashing with domain separation also keeps evaluation inputs
disjoint from the key-commitment block.

The AES circuit follows the FAEST v3 arithmetization (`faest-arch-opt`), with
one key schedule shared across a batch of AES evaluations.

## Example

```rust
use getrandom::{SysRng, rand_core::UnwrapErr};
use vole_vrf;

let mut rng = UnwrapErr(SysRng);
let sk = vole_vrf::SecretKey::generate(&mut rng);
let pk = sk.public_key();

let (output, proof) = vole_vrf::evaluate(&sk, b"a label", &mut rng);
vole_vrf::verify(&pk, b"a label", &output, &proof).unwrap();
```

## Benchmarks

```sh
cargo bench
```

With the `Em128f` parameters, a single proof is 5,938 bytes and a 16-input batched
proof is 22,258 bytes.

## License

Apache-2.0. See [LICENSE](LICENSE).

[vole-mole]: https://github.com/Moderation-of-unLinkable-Endorsements/vole-mole-rs
