# FAEST empty-message signature

`faest-128f-empty.sig` is a raw, 5,170-byte FAEST v3-128f signature on the
empty message. The `empty_batch_matches_faest_v3` test in
[`src/tests.rs`](../src/tests.rs) verifies it and compares it byte for byte
with the proof produced by evaluating the VRF on zero inputs.

## Regeneration

Install Git, `shasum`, and the [FAEST build prerequisites](https://github.com/faest-sign/faest-arch-opt/tree/1d8330979cb467c54edac43ffe695da249fa3417#compilation)
(C23 and C++23 compilers, Meson, and Ninja). From the `vole-vrf` repository
root, run:

```sh
CC=cc CXX=c++ sh testdata/regenerate.sh
cargo test --locked empty_batch_matches_faest_v3
```

[`regenerate.sh`](regenerate.sh) caches the FAEST reference checkout, its
dependencies, and the build in `testdata/.cache/` by upstream commit. After
the first build, you can rerun it offline. Delete `testdata/.cache/` to
start fresh or switch compilers.

The script builds and runs [`sign-empty.cpp`](sign-empty.cpp), which signs
the empty message and verifies the signature. It replaces the fixture only
after its SHA-256 checksum matches the expected value.

The hardcoded key comes from the upstream **128s** test vector (`FAEST_V3_PK`
and `FAEST_V3_WITNESS` in `src/tests.rs`). The 128s and 128f variants share
the same AES key format. The generator uses **128f** and fixed signing
randomness `rho = 00 01 … 0f` so the result is reproducible.
