# vole-vrf

A VRF ("Verifiable Random Function") based on FAEST (<https://faest.info/>).

Each evaluator samples an AES key `K` and an input block `X` once at key
generation. As in FAEST v3-128f, the secret key is encoded as `X || K` and the
public key as `X || AES(K, X)`.

For each input, the evaluator computes `output = AES(K, H(input))`. A single
proof shows knowledge of the same `K` for the public key and every output in a
batch of input/output pairs, amortizing the cost of proving the AES key
schedule over multiple inputs. Each input adds 1088 bytes to the proof
(`cargo run --example batch --release`).

> [!WARNING]
> This software is experimental and a work in progress. Neither the code nor
> the construction itself has undergone security analysis.

## Keccak comparison

`vole_vrf::keccak` uses a uniform 16-byte secret key, 32-byte inputs and
32-byte outputs. Let `P` denote Keccak-p[800,12]. Each call returns the
first 32 bytes of `P(K || input || zeroes(48) || tag)`. The public key uses
an all-zero input and a separate tag. One proof binds the public key, ordered
input/output pairs and AAD. The default `Small` circuit commits the 100-byte
state after round 7 for each call. `SecretKey::evaluate_fast` and
`PublicKey::verify_fast` use `Fast`, which commits the states after rounds
5 and 9 to lower the maximum constraint degree from 32 to 9. Both circuits
use the same keys and produce identical VRF outputs, with distinct proof formats.

| Variant | Output bytes | Proof bytes for n inputs |
| --- | ---: | ---: |
| AES | 16 | 5,170 + 1,088 n |
| Keccak Small | 32 | 6,477 + 1,700 n |
| Keccak Fast | 32 | 6,912 + 3,400 n |

Run `cargo run --release --example batch` for proof sizes and
`cargo bench --bench vrf` for evaluation (including proving) and verification
on identical 32-byte inputs.

## Examples

Basic usage:

```rust
let mut rng = rand::rng();
let sk = vole_vrf::SecretKey::generate(&mut rng);
let pk = sk.public_key();

let inputs: [&[u8]; _] = [b"do", b"good", b"be", b"good"];
let (outputs, proof) = sk.evaluate(&inputs, b"aad", &mut rng);
assert!(pk.verify(&inputs, b"aad", &outputs, &proof));
```

Evaluating an empty batch produces a FAEST signature:

```rust
use voleith::{L128, faest};

let mut rng = rand::rng();
let (pk, sk) = {
    let (sk, pk) = faest::keygen::<L128, _>(&mut rng);
    let sk =
        vole_vrf::SecretKey::from_bytes(sk.as_bytes().try_into().unwrap())
            .unwrap();
    (pk, sk)
};

let msg = b"hello, FAEST!";
let (_outputs, signature) = sk.evaluate(&[], msg, &mut rng);
faest::verify(&faest::ParameterSet::<L128>::FAST, &pk, msg, &signature)
    .unwrap();
```

## License

BSD-3-Clause. See [LICENSE](LICENSE). The Keccak circuit in
`src/keccak/keccak800.rs` and `src/keccak/keccak800/` is adapted from
[vole-mole](https://github.com/Moderation-of-unLinkable-Endorsements/vole-mole-rs/tree/b76350079942b66b4bbba976305fe51236b50e5b/src/circuit)
under [Apache-2.0](src/keccak/LICENSE).
