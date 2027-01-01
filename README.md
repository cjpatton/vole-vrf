# vole-vrf

A VRF ("Verifiable Random Function") based on FAEST (<https://faest.info/>).

Each evaluator samples a 128-bit key `K` and a 256-bit block `X` once at key
generation. The secret key is encoded as `X || K` (48 bytes) and the
public key as `X || Rijndael(K, X)` (64 bytes).

For each input, the evaluator computes `output = Rijndael(K, H(input))`.
Both the domain-separated SHAKE128 digest and the output are 256 bits.
For a fixed key, Rijndael is a permutation, so distinct inputs collide
exactly when their digests collide. The generic classical birthday bound
is about 2^128 inputs. The proof still uses `voleith::Faest128f`.

A single
proof shows knowledge of the same `K` for the public key and every output in a
batch of input/output pairs, amortizing the cost of proving the key
schedule over multiple inputs. Proofs start at 8638 bytes for an empty
batch and grow by 3264 bytes per input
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

### AES compatibility

Build with `--no-default-features` to use the original AES-128 circuit
and 16-byte outputs. Only this mode produces interoperable FAEST signatures
for empty batches. Keys and proofs are incompatible between modes.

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
