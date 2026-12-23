# vole-vrf

A VRF ("Verifiable Random Function") inspired by FAEST <https://faest.info/>.

The secret key is an AES-128 key `K` and the public key is `pub = AES(K, C)`
where `C` is a public constant. To evaluate the VRF at `input`, the evaluator
computes `output = AES(K, Hash(input))` and produces a proof of knowledge of
`K` for which `output = AES(K, Hash(input))` and `pub = AES(K, C)`. Evaluation
is also batchable, meaning the evaluates the function on multiple inputs and
produces a single proof that covers all of them. This allows amortizing the
cost of AES evaluation over multiple blocks.

> [!WARNING]
> This software is experimental and a work in progress. Neither the code nor
> the construction itself has undergone security analysis.

## Example

```rust
use vole_vrf::SecretKey;

let mut rng = rand::rng();
let sk = SecretKey::generate(&mut rng);
let pk = sk.public_key();

let inputs: [&[u8]; _] = [b"do", b"good", b"be", b"good"];
let (outputs, proof) = sk.evaluate_batch(&inputs, &mut rng);
pk.verify_batch(&inputs, &outputs, &proof).expect("proof is invalid");
```

## License

BSD-3-Clause. See [LICENSE](LICENSE).
