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
> This software is experimental. Neither the code nor the construction itself
> has undergone security analysis.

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

## License

Apache-2.0. See [LICENSE](LICENSE).
