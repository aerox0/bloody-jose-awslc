# bloody-jose-awslc

Recommended native **AWS-LC** `JoseCrypto` backend for [**`bloody-jose`**](https://github.com/aerox0/bloody-jose) targeting **Blood `0.0.29`**.

Links Blood `0.0.29`'s pinned, symbol-prefixed `anomalyco/awslc` (`v5.19.0-1`) static archives (`libanomaly_awslc_crypto`) through a lock-free C11 shim ([`jose_shim.c`](jose_shim.c)) with **26 `blood_jose_*` symbols**, a bounded 4-slot thread-local prepared-key cache (`OPENSSL_cleanse`'d on eviction and thread exit), and **zero `std.Unsafe`**, so it coexists cleanly in the same binary with `crypto.awslc` and `tls.awslc`.

> **When do you need this package?** On Blood `0.0.29`, `bloody-jose` already delegates `HS*`, `EdDSA`/`Ed25519`, `A128GCM`/`A256GCM`, `PBES2-HS256`, **`ES256`/`ES384`**, and **`RS*`/`PS*`** through Blood's built-in `crypto.awslc` with no extra repository. Install **`bloody-jose-awslc`** when you also want AWS-LC acceleration for **post-quantum `ML-DSA-44`/`65`/`87`** (`EVP_PKEY_PQDSA`), **`AES-CBC`** (`A*CBC-HS*` JWE session cache), **`AES-KW`**, **`A192GCM`**, **`PBES2-HS384`/`512`**, **`RSA-OAEP*`**, **`P-521` (`ES512`)**, **`ECDH-ES` / `X25519`**, **RSA/EC key generation**, and **thread-local `EVP_PKEY` LRU caching**.

> **Trust boundary & status:** `bloody_jose_awslc` declares `allow_ffi: true` and runs native C/assembly from pinned `anomalyco/awslc` (`v5.19.0-1`) archives. It declares `caps: [.Clock, .Random]` solely so its `bloody_jose` dependency fits under its capability ceiling; the shim itself never reads clocks or `std.sys.Random`, calls `ERR_clear_error()` on entry and exit, and cleanses secret buffers with `OPENSSL_cleanse`.

## Install

Install directly from the repo root (no `--path` flag required):

```sh
blood pkg add github:aerox0/bloody-jose@v0.5.1 --name bloody_jose --caps Clock,Random
blood pkg add github:aerox0/bloody-jose-awslc@v0.5.1 --name bloody_jose_awslc --allow-ffi --caps Clock,Random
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
| `SignJWT+jwtVerify HS256` | 468,207 ops/s | 414,041 ops/s | 0.88x | **11.6x** | **17.2x** |
| `SignJWT+jwtVerify EdDSA` | 24,306 ops/s | 28,567 ops/s | **1.18x** | **2.32x** | **5.69x** |
| `SignJWT+jwtVerify ES256` | 801.9 ops/s | 19,869 ops/s | **24.8x** | **1.66x** | **2.16x** |
| `SignJWT+jwtVerify RS256` | 583.2 ops/s | 5,164 ops/s | **8.85x** | **2.47x** | **1.44x** |
| `SignJWT+jwtVerify PS256` | 594.5 ops/s | 5,008 ops/s | **8.42x** | **2.43x** | **1.28x** |
| `SignJWT+jwtVerify ML-DSA-44` | 5,067 ops/s | 13,333 ops/s | **2.63x** | **2.06x** | **7.24x** |
| `SignJWT+jwtVerify ML-DSA-65` | 2,986 ops/s | 9,191 ops/s | **3.08x** | **1.95x** | **7.30x** |
| `SignJWT+jwtVerify ML-DSA-87` | 2,389 ops/s | 7,220 ops/s | **3.02x** | **2.04x** | **6.94x** |
| `LocalJwkSet (10 ES256) jwtVerify` | 1,320 ops/s | 25,918 ops/s | **19.6x** | **1.37x** | **1.87x** |
| `EncryptJWT+jwtDecrypt dir+A256GCM` | 261,567 ops/s | 272,098 ops/s | **1.04x** | **8.93x** | **13.6x** |
| `EncryptJWT+jwtDecrypt dir+A256CBC-HS512` | 70,184 ops/s | 172,745 ops/s | **2.46x** | **15.2x** | **24.2x** |
| `EncryptJWT+jwtDecrypt A256KW+A256GCM` | 32,156 ops/s | 193,841 ops/s | **6.03x** | **8.19x** | **22.1x** |
| `EncryptJWT+jwtDecrypt RSA-OAEP-256+A256GCM` | 605.3 ops/s | 5,035 ops/s | **8.32x** | **2.66x** | **1.56x** |
| `EncryptJWT+jwtDecrypt ECDH-ES+A256KW+A256GCM` | 671.2 ops/s | 12,469 ops/s | **18.6x** | **2.56x** | **4.94x** |

*`bloody_jose_awslc` beats `jose@6.3.1` on **BOTH Bun (`1.37x–15.2x`) AND Node (`1.28x–24.2x`) across all 14 / 14 workloads**.*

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

- `package.blood` — root `bloody_jose_awslc` library manifest (`allow_ffi: true`, 26 `blood_jose_*` symbols, 8 pinned `anomalyco/awslc` `v5.19.0-1` archives)
- `jose_shim.c` — lock-free C11 shim over `libanomaly_awslc_crypto` with bounded 4-slot thread-local prepared-key cache
- `src/` — `sys.blood`, `live.blood`, `awslc_tests.blood`
- `probe/` — `bloody_jose_awslc_probe` NDJSON RPC probe for `bloody-jose/compat`
- `bench/` — `bloody_jose_awslc_bench` 14-workload benchmark binary (11 classic + 3 ML-DSA)

## License

MIT — see [LICENSE](LICENSE).
