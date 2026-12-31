# bloody-jose-awslc

Recommended native **AWS-LC** `JoseCrypto` backend for [**`bloody-jose`**](https://github.com/aerox0/bloody-jose) targeting **Blood `0.0.28`**.

Links Blood `0.0.28`'s pinned, symbol-prefixed `anomalyco/awslc` (`v5.19.0-1`) static archives (`libanomaly_awslc_crypto`) through a stateless C11 shim ([`jose_shim.c`](jose_shim.c)) with **25 `blood_jose_*` symbols** and **zero `std.Unsafe`**, so it coexists cleanly in the same binary with `crypto.awslc` and `tls.awslc`.

> **When do you need this package?** `bloody-jose` already supports Blood's built-in `crypto.awslc` for `HS*`, `EdDSA`/`Ed25519`, `A128GCM`/`A256GCM` (`A128GCMKW`/`A256GCMKW`), and `PBES2-HS256+A128KW` with no extra repository. Install **`bloody-jose-awslc`** when you also want AWS-LC acceleration for **post-quantum `ML-DSA-44`/`65`/`87`** (`EVP_PKEY_PQDSA`), **RSA** (`RS*`, `PS*`, `RSA-OAEP*`), **NIST EC** (`P-256`/`P-384`/`P-521`), **`X25519`**, **`AES-CBC`** (`A*CBC-HS*`), **`AES-KW`** (`A128KW`/`A192KW`/`A256KW`), **`A192GCM`**, and **`PBES2-HS384`/`512`**.

> **Trust boundary & status:** `bloody_jose_awslc` declares `allow_ffi: true` and runs native C/assembly from pinned `anomalyco/awslc` (`v5.19.0-1`) archives. It declares `caps: [.Clock, .Random]` solely so its `bloody_jose` dependency fits under its capability ceiling; the shim itself never reads clocks or `std.sys.Random`, calls `ERR_clear_error()` on entry and exit, and cleanses secret buffers with `OPENSSL_cleanse`.

## Install

Install directly from the repo root (no `--path` flag required):

```sh
blood pkg add github:aerox0/bloody-jose@v0.2.1 --name bloody_jose --caps Clock,Random
blood pkg add github:aerox0/bloody-jose-awslc@v0.2.1 --name bloody_jose_awslc --allow-ffi --caps Clock,Random
```

## Wiring

```blood
provide {
    std.sys.Host,
    bloody_jose_awslc.Sys,
    bloody_jose_awslc.Live,
} {
    let key: bloody_jose.Key = bloody_jose.generate_secret("A256KW")?
    let jwe: str = bloody_jose.compact_encrypt(plaintext, hdr, key.clone())?
    let _out: bloody_jose.DecryptResult = bloody_jose.compact_decrypt(
        jwe,
        key,
        bloody_jose.DecryptOptions.default(),
    )?
}
```

For full `bloody-jose` API docs and `tls.awslc` + `bloody-jose-http` wiring, see [`aerox0/bloody-jose`](https://github.com/aerox0/bloody-jose#wiring-examples).

## Performance

Measured sequentially (`--release`, Linux `7.0.12-1-pve` x86_64, `AMD Ryzen 9 8945HS`, Blood `0.0.28` / `clang-17`, Bun `1.5.0`, Node `v26.15.1`, `jose@6.3.1`):

| Workload | `PureCrypto` | `bloody_jose_awslc` | vs Pure | vs `jose` (Bun) | vs `jose` (Node) |
| --- | ---: | ---: | ---: | ---: | ---: |
| `SignJWT+jwtVerify HS256` | 465,703 ops/s | 403,391 ops/s | 0.87x | **11.2x** | **15.3x** |
| `SignJWT+jwtVerify EdDSA` | 24,418 ops/s | 24,737 ops/s | 1.01x | **1.95x** | **3.67x** |
| `SignJWT+jwtVerify ES256` | 819.8 ops/s | 19,831 ops/s | **24.2x** | **1.64x** | **2.08x** |
| `SignJWT+jwtVerify RS256` | 608.3 ops/s | 2,795 ops/s | **4.59x** | **1.34x** | 0.69x |
| `SignJWT+jwtVerify PS256` | 595.7 ops/s | 2,799 ops/s | **4.70x** | **1.33x** | 0.68x |
| `SignJWT+jwtVerify ML-DSA-44` | 3,680 ops/s | 11,824 ops/s | **3.21x** | **1.75x** | **6.17x** |
| `SignJWT+jwtVerify ML-DSA-65` | 2,213 ops/s | 7,633 ops/s | **3.45x** | **1.67x** | **6.11x** |
| `SignJWT+jwtVerify ML-DSA-87` | 1,665 ops/s | 5,706 ops/s | **3.43x** | **1.54x** | **5.51x** |
| `LocalJwkSet (10 ES256) jwtVerify` | 1,413 ops/s | 25,896 ops/s | **18.3x** | **1.37x** | **1.82x** |
| `EncryptJWT+jwtDecrypt dir+A256GCM` | 258,283 ops/s | 263,104 ops/s | 1.02x | **8.73x** | **12.3x** |
| `EncryptJWT+jwtDecrypt dir+A256CBC-HS512` | 5,921 ops/s | 169,569 ops/s | **28.6x** | **14.5x** | **24.2x** |
| `EncryptJWT+jwtDecrypt A256KW+A256GCM` | 2,063 ops/s | 188,306 ops/s | **91.3x** | **7.78x** | **20.2x** |
| `EncryptJWT+jwtDecrypt RSA-OAEP-256+A256GCM` | 585.6 ops/s | 2,755 ops/s | **4.70x** | **1.44x** | 0.86x |
| `EncryptJWT+jwtDecrypt ECDH-ES+A256KW+A256GCM` | 506.3 ops/s | 12,363 ops/s | **24.4x** | **2.44x** | **4.84x** |

*`bloody_jose_awslc` beats `jose@6.3.1` on Bun across **all 14 / 14 workloads** (`1.33x–14.5x`). `jose_shim.c` is intentionally stateless (constructing a fresh `RSA` context per call so zero secret material is retained past return), unlike Node's cached `KeyObject`. On `HS256`, `PureCrypto` edges out `bloody_jose_awslc` because `crypto.Unaudited` avoids crossing the C FFI boundary.*

## Verification

```sh
blood check
blood test
blood build probe -o .blood/bloody_jose_probe_awslc
blood build --release bench

# Run bloody-jose's jose@6.3.1 differential compat suite against this backend
(cd ../bloody-jose/compat && BLOODY_JOSE_PROBE_BIN=../../bloody-jose-awslc/.blood/bloody_jose_probe_awslc bun test)
```

## Layout

- `package.blood` — root `bloody_jose_awslc` library manifest (`allow_ffi: true`, 25 `blood_jose_*` symbols, 8 pinned `anomalyco/awslc` `v5.19.0-1` archives)
- `jose_shim.c` — stateless C11 shim over `libanomaly_awslc_crypto`
- `src/` — `sys.blood`, `live.blood`, `awslc_tests.blood`
- `probe/` — `bloody_jose_awslc_probe` NDJSON RPC probe for `bloody-jose/compat`
- `bench/` — `bloody_jose_awslc_bench` 14-workload benchmark binary (11 classic + 3 ML-DSA)

## License

MIT — see [LICENSE](LICENSE).
