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

BSD-3-Clause. See [LICENSE](LICENSE).
