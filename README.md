# bloody-jose-awslc

Optional native **AWS-LC** `JoseCrypto` backend for [**`bloody-jose`**](https://github.com/aerox0/bloody-jose) targeting **Blood `0.0.28`**.

Links Blood `0.0.28`'s pinned, symbol-prefixed `anomalyco/awslc` (`v5.19.0-1`) static archives (`libanomaly_awslc_crypto`) through a stateless C11 shim ([`jose_shim.c`](jose_shim.c)) with **25 `blood_jose_*` symbols** and **zero `std.Unsafe`**, so it coexists cleanly in the same binary with `crypto.awslc` and `tls.awslc`.

> **When do you need this package?** `bloody-jose` already supports Blood's built-in `crypto.awslc` for `HS*`, `EdDSA`/`Ed25519`, `A128GCM`/`A256GCM` (`A128GCMKW`/`A256GCMKW`), and `PBES2-HS256+A128KW` with no extra repository. Install **`bloody-jose-awslc`** when you also want AWS-LC acceleration for **post-quantum `ML-DSA-44`/`65`/`87`** (`EVP_PKEY_PQDSA`), **RSA** (`RS*`, `PS*`, `RSA-OAEP*`), **NIST EC** (`P-256`/`P-384`/`P-521`), **`X25519`**, **`AES-CBC`** (`A*CBC-HS*`), **`AES-KW`** (`A128KW`/`A192KW`/`A256KW`), **`A192GCM`**, and **`PBES2-HS384`/`512`**.

> **Trust boundary & status:** `bloody_jose_awslc` declares `allow_ffi: true` and runs native C/assembly from pinned `anomalyco/awslc` (`v5.19.0-1`) archives. It declares `caps: [.Clock, .Random]` solely so its `bloody_jose` dependency fits under its capability ceiling; the shim itself never reads clocks or `std.sys.Random`, calls `ERR_clear_error()` on entry and exit, and cleanses secret buffers with `OPENSSL_cleanse`.

## Install

Install directly from the repo root (no `--path` flag required):

```sh
blood pkg add github:aerox0/bloody-jose@v0.2.0 --name bloody_jose --caps Clock,Random
blood pkg add github:aerox0/bloody-jose-awslc@v0.2.0 --name bloody_jose_awslc --allow-ffi --caps Clock,Random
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
| `SignJWT+jwtVerify HS256` | 462,843 ops/s | 397,949 ops/s | 0.86x | **13.1x** | **17.7x** |
| `SignJWT+jwtVerify EdDSA` | 23,875 ops/s | 24,163 ops/s | 1.01x | **2.14x** | **3.93x** |
| `SignJWT+jwtVerify ES256` | 798.3 ops/s | 19,128 ops/s | **24.0x** | **1.71x** | **2.52x** |
| `SignJWT+jwtVerify RS256` | 593.0 ops/s | 1,797 ops/s | **3.03x** | **1.00x** | 0.48x |
| `SignJWT+jwtVerify PS256` | 612.8 ops/s | 1,766 ops/s | **2.88x** | 0.91x | 0.46x |
| `SignJWT+jwtVerify ML-DSA-44` | 2,207 ops/s | 11,660 ops/s | **5.28x** | **1.91x** | **6.29x** |
| `SignJWT+jwtVerify ML-DSA-65` | 1,352 ops/s | 7,297 ops/s | **5.40x** | **1.85x** | **6.53x** |
| `SignJWT+jwtVerify ML-DSA-87` | 992.9 ops/s | 5,530 ops/s | **5.57x** | **1.60x** | **5.71x** |
| `LocalJwkSet (10 ES256) jwtVerify` | 1,356 ops/s | 25,260 ops/s | **18.6x** | **1.39x** | **2.22x** |
| `EncryptJWT+jwtDecrypt dir+A256GCM` | 247,107 ops/s | 255,788 ops/s | 1.04x | **9.63x** | **16.5x** |
| `EncryptJWT+jwtDecrypt dir+A256CBC-HS512` | 5,780 ops/s | 164,571 ops/s | **28.5x** | **15.5x** | **26.5x** |
| `EncryptJWT+jwtDecrypt A256KW+A256GCM` | 2,031 ops/s | 184,569 ops/s | **90.9x** | **8.16x** | **22.8x** |
| `EncryptJWT+jwtDecrypt RSA-OAEP-256+A256GCM` | 562.7 ops/s | 1,776 ops/s | **3.16x** | 0.96x | 0.61x |
| `EncryptJWT+jwtDecrypt ECDH-ES+A256KW+A256GCM` | 494.8 ops/s | 11,820 ops/s | **23.9x** | **2.58x** | **4.86x** |

*`jose_shim.c` is intentionally stateless: it reconstructs `RSA_new_private_key(...)` and runs `RSA_check_key` on every RSA private-key call, unlike Node's cached `KeyObject`. On `HS256`, `PureCrypto` edges out `bloody_jose_awslc` because `crypto.Unaudited` avoids crossing the C FFI boundary.*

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
