# vole-vrf


A VRF ("Verifiable Random Function") inspired by FAEST (<https://faest.info/>).

Each evaluator samples an AES-128 key `K` and an independent random 16-byte
block `X` once at key generation. The secret key is encoded as `K || X` and
the public key as `X || AES(K, X)`.

For each input, the evaluator computes `output = AES(K, H(input))`. A single
proof shows knowledge of the same `K` for the public key and every output in a
batch of input/output pairs, amortizing the cost of proving the AES key
schedule over multiple inputs. Each input adds 1088 bytes to the proof
(`cargo run --example batch --release`).

> [!WARNING]
> This software is experimental and a work in progress. Neither the code nor
> the construction itself has undergone security analysis.

## Example

```rust
let mut rng = rand::rng();
let sk = vole_vrf::SecretKey::generate(&mut rng);
let pk = sk.public_key();
let inputs: [&[u8]; _] = [b"do", b"good", b"be", b"good"];
let (outputs, proof) = sk.evaluate(&inputs, &mut rng);
assert!(pk.verify(&inputs, &outputs, &proof));
```

## License

BSD-3-Clause. See [LICENSE](LICENSE).
