/*
 * Stateless C11 shim bridging `bloody_jose_awslc` to symbol-prefixed AWS-LC
 * (`libanomaly_awslc_crypto`).
 *
 * - Exports strictly the 25 `blood_jose_*` entry points; all internal helpers are `static`.
 * - Completely stateless: zero global mutable state, no handle table, no locks, no config loading.
 * - Clears the thread-local AWS-LC error queue (`ERR_clear_error()`) on every entry and exit path.
 * - Zeroizes temporary secret buffers, BIGNUMs, and partial output buffers via `OPENSSL_cleanse`
 *   / `BN_clear_free` before returning errors.
 * - Never prints, aborts, or retains caller slice pointers past return.
 */

#include <limits.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <openssl/aead.h>
#include <openssl/aes.h>
#include <openssl/base.h>
#include <openssl/bn.h>
#include <openssl/cipher.h>
#include <openssl/crypto.h>
#include <openssl/curve25519.h>
#include <openssl/digest.h>
#include <openssl/ec.h>
#include <openssl/ec_key.h>
#include <openssl/ecdh.h>
#include <openssl/ecdsa.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/mem.h>
#include <openssl/nid.h>
#include <openssl/rsa.h>

#ifndef OPENSSL_IS_AWSLC
#error "bloody_jose_awslc requires AWS-LC headers"
#endif
#ifdef OPENSSL_NO_THREADS
#error "bloody_jose_awslc requires AWS-LC built with thread support"
#endif

#define BJ_OK                0
#define BJ_ERR_BACKEND       (-1)
#define BJ_ERR_AUTH_FAILED   (-2)
#define BJ_ERR_INVALID_INPUT (-3)

#define BJ_HASH_SHA1   1u
#define BJ_HASH_SHA256 2u
#define BJ_HASH_SHA384 3u
#define BJ_HASH_SHA512 4u

#define BJ_CURVE_P256 1u
#define BJ_CURVE_P384 2u
#define BJ_CURVE_P521 3u

#define BJ_RSA_PKCS1_V15 1u
#define BJ_RSA_PSS       2u

#define BJ_MLDSA_44 1u
#define BJ_MLDSA_65 2u
#define BJ_MLDSA_87 3u

#define BJ_MLDSA_SEED_LEN  32u
#define BJ_MLDSA44_PUB_LEN 1312u
#define BJ_MLDSA65_PUB_LEN 1952u
#define BJ_MLDSA87_PUB_LEN 2592u
#define BJ_MLDSA44_SIG_LEN 2420u
#define BJ_MLDSA65_SIG_LEN 3309u
#define BJ_MLDSA87_SIG_LEN 4627u

#define BJ_AES_BLOCK_LEN     16u
#define BJ_AES_GCM_NONCE_LEN 12u
#define BJ_AES_GCM_TAG_LEN   16u
#define BJ_MIN_RSA_BITS      2048u
#define BJ_MAX_RSA_BITS      8192u
#define BJ_RSA_MAX_BYTES     1024u

_Static_assert(INT_MAX == 2147483647, "bloody_jose_awslc expects 32-bit INT_MAX");
_Static_assert(AES_BLOCK_SIZE == 16u, "unexpected AES_BLOCK_SIZE");
_Static_assert(EVP_MAX_MD_SIZE == 64u, "unexpected EVP_MAX_MD_SIZE");
_Static_assert(ED25519_SEED_LEN == 32u, "unexpected ED25519_SEED_LEN");
_Static_assert(ED25519_PUBLIC_KEY_LEN == 32u, "unexpected ED25519_PUBLIC_KEY_LEN");
_Static_assert(ED25519_PRIVATE_KEY_LEN == 64u, "unexpected ED25519_PRIVATE_KEY_LEN");
_Static_assert(ED25519_SIGNATURE_LEN == 64u, "unexpected ED25519_SIGNATURE_LEN");
_Static_assert(X25519_PRIVATE_KEY_LEN == 32u, "unexpected X25519_PRIVATE_KEY_LEN");
_Static_assert(X25519_PUBLIC_VALUE_LEN == 32u, "unexpected X25519_PUBLIC_VALUE_LEN");
_Static_assert(X25519_SHARED_KEY_LEN == 32u, "unexpected X25519_SHARED_KEY_LEN");

typedef struct {
    uint64_t n_len;
    uint64_t e_len;
    uint64_t d_len;
    uint64_t p_len;
    uint64_t q_len;
    uint64_t dp_len;
    uint64_t dq_len;
    uint64_t qi_len;
} bj_rsa_key_lens;

static const uint8_t EMPTY = 0;

static int valid_buf(const uint8_t *p, size_t n) {
    return n == 0u || p != NULL;
}

static const uint8_t *nonnull_ptr(const uint8_t *p, size_t n) {
    return n == 0u ? &EMPTY : p;
}

static void cleanse_opt(uint8_t *ptr, size_t len) {
    if (ptr != NULL && len > 0u) {
        OPENSSL_cleanse(ptr, len);
    }
}

static int is_all_zero_ct(const uint8_t *buf, size_t len) {
    uint8_t acc = 0u;
    for (size_t i = 0u; i < len; i++) {
        acc |= buf[i];
    }
    return acc == 0u;
}

/* Constant-time byte helpers returning 0 or 1. */
static uint8_t ct_is_zero_u8(uint8_t x) {
    uint32_t v = (uint32_t)x;
    return (uint8_t)(((v - 1u) >> 8u) & 1u);
}

static uint8_t ct_lt_u8(uint8_t a, uint8_t b) {
    return (uint8_t)((((uint32_t)a - (uint32_t)b) >> 8u) & 1u);
}

static uint8_t ct_gt_u8(uint8_t a, uint8_t b) {
    return ct_lt_u8(b, a);
}

/* Branchless PKCS#7 padding validation over the final 16-byte block. */
static int pkcs7_unpad_len_ct(const uint8_t *padded, size_t len, size_t *out_len) {
    if (padded == NULL || len < BJ_AES_BLOCK_LEN || (len % BJ_AES_BLOCK_LEN) != 0u) {
        return 0;
    }
    uint8_t pad = padded[len - 1u];
    uint8_t bad = (uint8_t)(ct_is_zero_u8(pad) | ct_gt_u8(pad, (uint8_t)BJ_AES_BLOCK_LEN));
    for (size_t i = 0u; i < BJ_AES_BLOCK_LEN; i++) {
        uint8_t b = padded[len - 1u - i];
        uint8_t in_pad = ct_lt_u8((uint8_t)i, pad);
        uint8_t mismatch = (uint8_t)(1u ^ ct_is_zero_u8((uint8_t)(b ^ pad)));
        bad = (uint8_t)(bad | (in_pad & mismatch));
    }
    if (bad != 0u) {
        return 0;
    }
    *out_len = len - (size_t)pad;
    return 1;
}

static const EVP_MD *select_md(uint32_t hash_alg, int allow_sha1, size_t *out_len, int *out_nid) {
    switch (hash_alg) {
        case BJ_HASH_SHA1:
            if (!allow_sha1) {
                return NULL;
            }
            if (out_len != NULL) *out_len = 20u;
            if (out_nid != NULL) *out_nid = NID_sha1;
            return EVP_sha1();
        case BJ_HASH_SHA256:
            if (out_len != NULL) *out_len = 32u;
            if (out_nid != NULL) *out_nid = NID_sha256;
            return EVP_sha256();
        case BJ_HASH_SHA384:
            if (out_len != NULL) *out_len = 48u;
            if (out_nid != NULL) *out_nid = NID_sha384;
            return EVP_sha384();
        case BJ_HASH_SHA512:
            if (out_len != NULL) *out_len = 64u;
            if (out_nid != NULL) *out_nid = NID_sha512;
            return EVP_sha512();
        default:
            return NULL;
    }
}

static const EVP_AEAD *select_aes_gcm(size_t key_len) {
    switch (key_len) {
        case 16u: return EVP_aead_aes_128_gcm();
        case 24u: return EVP_aead_aes_192_gcm();
        case 32u: return EVP_aead_aes_256_gcm();
        default: return NULL;
    }
}

static const EVP_CIPHER *select_aes_cbc(size_t key_len) {
    switch (key_len) {
        case 16u: return EVP_aes_128_cbc();
        case 24u: return EVP_aes_192_cbc();
        case 32u: return EVP_aes_256_cbc();
        default: return NULL;
    }
}

static int select_ec_curve(uint32_t curve, int *out_nid, size_t *out_coord_len) {
    switch (curve) {
        case BJ_CURVE_P256:
            *out_nid = NID_X9_62_prime256v1;
            *out_coord_len = 32u;
            return 1;
        case BJ_CURVE_P384:
            *out_nid = NID_secp384r1;
            *out_coord_len = 48u;
            return 1;
        case BJ_CURVE_P521:
            *out_nid = NID_secp521r1;
            *out_coord_len = 66u;
            return 1;
        default:
            return 0;
    }
}

static int digest_message(
    const EVP_MD *md,
    const uint8_t *msg, size_t msg_len,
    uint8_t out[EVP_MAX_MD_SIZE],
    size_t expect_len
) {
    unsigned int written = 0u;
    if (EVP_Digest(nonnull_ptr(msg, msg_len), msg_len, out, &written, md, NULL) != 1 ||
        (size_t)written != expect_len) {
        OPENSSL_cleanse(out, EVP_MAX_MD_SIZE);
        return 0;
    }
    return 1;
}

static EC_KEY *build_ec_public(
    uint32_t curve,
    const uint8_t *pub_x, size_t pub_x_len,
    const uint8_t *pub_y, size_t pub_y_len,
    size_t *out_coord_len
) {
    int nid = 0;
    size_t coord_len = 0u;
    if (!select_ec_curve(curve, &nid, &coord_len)) {
        return NULL;
    }
    if (pub_x == NULL || pub_y == NULL ||
        pub_x_len != coord_len || pub_y_len != coord_len) {
        return NULL;
    }
    EC_KEY *key = EC_KEY_new_by_curve_name(nid);
    BIGNUM *bx = BN_bin2bn(pub_x, pub_x_len, NULL);
    BIGNUM *by = BN_bin2bn(pub_y, pub_y_len, NULL);
    if (key == NULL || bx == NULL || by == NULL ||
        EC_KEY_set_public_key_affine_coordinates(key, bx, by) != 1 ||
        EC_KEY_check_key(key) != 1) {
        BN_clear_free(bx);
        BN_clear_free(by);
        EC_KEY_free(key);
        return NULL;
    }
    BN_clear_free(bx);
    BN_clear_free(by);
    if (out_coord_len != NULL) {
        *out_coord_len = coord_len;
    }
    return key;
}

static EC_KEY *build_ec_private(
    uint32_t curve,
    const uint8_t *priv_d, size_t priv_d_len,
    size_t *out_coord_len
) {
    int nid = 0;
    size_t coord_len = 0u;
    if (!select_ec_curve(curve, &nid, &coord_len)) {
        return NULL;
    }
    if (priv_d == NULL || priv_d_len != coord_len) {
        return NULL;
    }
    EC_KEY *key = EC_KEY_new_by_curve_name(nid);
    BIGNUM *bd = BN_bin2bn(priv_d, priv_d_len, NULL);
    const EC_GROUP *group = key != NULL ? EC_KEY_get0_group(key) : NULL;
    const BIGNUM *order = group != NULL ? EC_GROUP_get0_order(group) : NULL;
    if (key == NULL || bd == NULL || order == NULL ||
        BN_is_zero(bd) || BN_cmp(bd, order) >= 0 ||
        EC_KEY_set_private_key(key, bd) != 1) {
        BN_clear_free(bd);
        EC_KEY_free(key);
        return NULL;
    }
    BN_clear_free(bd);
    if (out_coord_len != NULL) {
        *out_coord_len = coord_len;
    }
    return key;
}

static RSA *build_rsa_public(
    const uint8_t *n, size_t n_len,
    const uint8_t *e, size_t e_len
) {
    if (n == NULL || n_len == 0u || e == NULL || e_len == 0u) {
        return NULL;
    }
    BIGNUM *bn_n = BN_bin2bn(n, n_len, NULL);
    BIGNUM *bn_e = BN_bin2bn(e, e_len, NULL);
    RSA *rsa = NULL;
    if (bn_n == NULL || bn_e == NULL) {
        goto fail;
    }
    unsigned bits = BN_num_bits(bn_n);
    if (bits < BJ_MIN_RSA_BITS || bits > BJ_MAX_RSA_BITS ||
        !BN_is_odd(bn_n) || !BN_is_odd(bn_e) ||
        BN_cmp(bn_e, BN_value_one()) <= 0 || BN_cmp(bn_e, bn_n) >= 0) {
        goto fail;
    }
    rsa = RSA_new_public_key(bn_n, bn_e);
    if (rsa == NULL || RSA_bits(rsa) < BJ_MIN_RSA_BITS || RSA_bits(rsa) > BJ_MAX_RSA_BITS) {
        RSA_free(rsa);
        rsa = NULL;
    }

fail:
    BN_clear_free(bn_n);
    BN_clear_free(bn_e);
    return rsa;
}

static RSA *build_rsa_private(
    const uint8_t *n, size_t n_len,
    const uint8_t *e, size_t e_len,
    const uint8_t *d, size_t d_len,
    const uint8_t *p, size_t p_len,
    const uint8_t *q, size_t q_len,
    const uint8_t *dp, size_t dp_len,
    const uint8_t *dq, size_t dq_len,
    const uint8_t *qi, size_t qi_len
) {
    if (n == NULL || n_len == 0u || e == NULL || e_len == 0u || d == NULL || d_len == 0u) {
        return NULL;
    }
    int has_any_crt = (p_len > 0u || q_len > 0u || dp_len > 0u || dq_len > 0u || qi_len > 0u);
    int has_all_crt = (p_len > 0u && q_len > 0u && dp_len > 0u && dq_len > 0u && qi_len > 0u);
    if (has_any_crt && !has_all_crt) {
        return NULL;
    }
    if (has_all_crt && (p == NULL || q == NULL || dp == NULL || dq == NULL || qi == NULL)) {
        return NULL;
    }

    BIGNUM *bn_n = BN_bin2bn(n, n_len, NULL);
    BIGNUM *bn_e = BN_bin2bn(e, e_len, NULL);
    BIGNUM *bn_d = BN_bin2bn(d, d_len, NULL);
    BIGNUM *bn_p = NULL;
    BIGNUM *bn_q = NULL;
    BIGNUM *bn_dp = NULL;
    BIGNUM *bn_dq = NULL;
    BIGNUM *bn_qi = NULL;
    RSA *rsa = NULL;

    if (bn_n == NULL || bn_e == NULL || bn_d == NULL) {
        goto done;
    }
    unsigned bits = BN_num_bits(bn_n);
    if (bits < BJ_MIN_RSA_BITS || bits > BJ_MAX_RSA_BITS ||
        !BN_is_odd(bn_n) || !BN_is_odd(bn_e) ||
        BN_cmp(bn_e, BN_value_one()) <= 0 || BN_cmp(bn_e, bn_n) >= 0 ||
        BN_is_zero(bn_d) || BN_cmp(bn_d, bn_n) >= 0) {
        goto done;
    }

    if (has_all_crt) {
        bn_p = BN_bin2bn(p, p_len, NULL);
        bn_q = BN_bin2bn(q, q_len, NULL);
        bn_dp = BN_bin2bn(dp, dp_len, NULL);
        bn_dq = BN_bin2bn(dq, dq_len, NULL);
        bn_qi = BN_bin2bn(qi, qi_len, NULL);
        if (bn_p == NULL || bn_q == NULL || bn_dp == NULL || bn_dq == NULL || bn_qi == NULL ||
            !BN_is_odd(bn_p) || !BN_is_odd(bn_q) ||
            BN_cmp(bn_p, BN_value_one()) <= 0 || BN_cmp(bn_q, BN_value_one()) <= 0 ||
            BN_is_zero(bn_dp) || BN_cmp(bn_dp, bn_p) >= 0 ||
            BN_is_zero(bn_dq) || BN_cmp(bn_dq, bn_q) >= 0 ||
            BN_is_zero(bn_qi) || BN_cmp(bn_qi, bn_p) >= 0) {
            goto done;
        }
    }

    /*
     * Construct directly via RSA_set0_* (avoiding 8 BN_dup allocations and two
     * redundant RSA_check_key calls per signing/decryption; bloody_jose already
     * verifies full RSA CRT invariants on import/keygen, and AWS-LC's private
     * transform enforces Bellcore fault checks `m^e == c mod n` on every op).
     */
    rsa = RSA_new();
    if (rsa == NULL) {
        goto done;
    }
    if (RSA_set0_key(rsa, bn_n, bn_e, bn_d) != 1) {
        RSA_free(rsa);
        rsa = NULL;
        goto done;
    }
    bn_n = NULL;
    bn_e = NULL;
    bn_d = NULL;

    if (has_all_crt) {
        if (RSA_set0_factors(rsa, bn_p, bn_q) != 1) {
            RSA_free(rsa);
            rsa = NULL;
            goto done;
        }
        bn_p = NULL;
        bn_q = NULL;
        if (RSA_set0_crt_params(rsa, bn_dp, bn_dq, bn_qi) != 1) {
            RSA_free(rsa);
            rsa = NULL;
            goto done;
        }
        bn_dp = NULL;
        bn_dq = NULL;
        bn_qi = NULL;
    }

    if (RSA_bits(rsa) < BJ_MIN_RSA_BITS || RSA_bits(rsa) > BJ_MAX_RSA_BITS) {
        RSA_free(rsa);
        rsa = NULL;
    }

done:
    BN_clear_free(bn_n);
    BN_clear_free(bn_e);
    BN_clear_free(bn_d);
    BN_clear_free(bn_p);
    BN_clear_free(bn_q);
    BN_clear_free(bn_dp);
    BN_clear_free(bn_dq);
    BN_clear_free(bn_qi);
    return rsa;
}

static int write_bn_minimal(const BIGNUM *bn, uint8_t *out, size_t cap, uint64_t *out_len) {
    if (bn == NULL || out == NULL || out_len == NULL) {
        return 0;
    }
    size_t needed = (size_t)BN_num_bytes(bn);
    if (needed == 0u || needed > cap) {
        return 0;
    }
    size_t written = BN_bn2bin(bn, out);
    if (written != needed) {
        cleanse_opt(out, cap);
        return 0;
    }
    *out_len = (uint64_t)written;
    return 1;
}

static void cleanse_rsa_outputs(
    uint8_t *out_n, size_t out_n_cap,
    uint8_t *out_e, size_t out_e_cap,
    uint8_t *out_d, size_t out_d_cap,
    uint8_t *out_p, size_t out_p_cap,
    uint8_t *out_q, size_t out_q_cap,
    uint8_t *out_dp, size_t out_dp_cap,
    uint8_t *out_dq, size_t out_dq_cap,
    uint8_t *out_qi, size_t out_qi_cap,
    bj_rsa_key_lens *out_lens
) {
    cleanse_opt(out_n, out_n_cap);
    cleanse_opt(out_e, out_e_cap);
    cleanse_opt(out_d, out_d_cap);
    cleanse_opt(out_p, out_p_cap);
    cleanse_opt(out_q, out_q_cap);
    cleanse_opt(out_dp, out_dp_cap);
    cleanse_opt(out_dq, out_dq_cap);
    cleanse_opt(out_qi, out_qi_cap);
    if (out_lens != NULL) {
        memset(out_lens, 0, sizeof(*out_lens));
    }
}

static EVP_PKEY_CTX *new_oaep_ctx(EVP_PKEY *pkey, const EVP_MD *md, int is_encrypt) {
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new(pkey, NULL);
    if (ctx == NULL) {
        return NULL;
    }
    int init_ok = is_encrypt ? EVP_PKEY_encrypt_init(ctx) : EVP_PKEY_decrypt_init(ctx);
    if (init_ok != 1 ||
        EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_OAEP_PADDING) != 1 ||
        EVP_PKEY_CTX_set_rsa_oaep_md(ctx, md) != 1 ||
        EVP_PKEY_CTX_set_rsa_mgf1_md(ctx, md) != 1) {
        EVP_PKEY_CTX_free(ctx);
        return NULL;
    }
    return ctx;
}

/* ------------------------------------------------------------------------- */
/* 1. HMAC & PBKDF2                                                          */
/* ------------------------------------------------------------------------- */

int32_t blood_jose_hmac(
    uint32_t hash_alg,
    const uint8_t *key, size_t key_len,
    const uint8_t *data, size_t data_len,
    uint8_t *out, size_t out_len
) {
    ERR_clear_error();
    size_t expect_len = 0u;
    const EVP_MD *md = select_md(hash_alg, 0, &expect_len, NULL);
    if (md == NULL || out == NULL || out_len != expect_len ||
        !valid_buf(key, key_len) || !valid_buf(data, data_len)) {
        cleanse_opt(out, out_len);
        ERR_clear_error();
        return BJ_ERR_INVALID_INPUT;
    }
    unsigned int written = 0u;
    uint8_t *res = HMAC(md, nonnull_ptr(key, key_len), key_len,
                        nonnull_ptr(data, data_len), data_len, out, &written);
    if (res == NULL || (size_t)written != expect_len) {
        cleanse_opt(out, out_len);
        ERR_clear_error();
        return BJ_ERR_BACKEND;
    }
    ERR_clear_error();
    return BJ_OK;
}

int32_t blood_jose_pbkdf2(
    uint32_t hash_alg,
    const uint8_t *pass, size_t pass_len,
    const uint8_t *salt, size_t salt_len,
    uint32_t iterations,
    uint8_t *out, size_t out_len
) {
    ERR_clear_error();
    const EVP_MD *md = select_md(hash_alg, 0, NULL, NULL);
    if (md == NULL || iterations == 0u || iterations > (uint32_t)INT_MAX ||
        out == NULL || out_len == 0u ||
        !valid_buf(pass, pass_len) || !valid_buf(salt, salt_len)) {
        cleanse_opt(out, out_len);
        ERR_clear_error();
        return BJ_ERR_INVALID_INPUT;
    }
    int ok = PKCS5_PBKDF2_HMAC(
        (const char *)nonnull_ptr(pass, pass_len), pass_len,
        nonnull_ptr(salt, salt_len), salt_len,
        iterations, md, out_len, out
    );
    if (ok != 1) {
        cleanse_opt(out, out_len);
        ERR_clear_error();
        return BJ_ERR_BACKEND;
    }
    ERR_clear_error();
    return BJ_OK;
}

/* ------------------------------------------------------------------------- */
/* 2. AES-GCM (128 / 192 / 256)                                              */
/* ------------------------------------------------------------------------- */

int32_t blood_jose_aes_gcm_seal(
    const uint8_t *key, size_t key_len,
    const uint8_t *nonce, size_t nonce_len,
    const uint8_t *aad, size_t aad_len,
    const uint8_t *plain, size_t plain_len,
    uint8_t *out_ct, size_t out_ct_len,
    uint8_t *out_tag, size_t out_tag_len
) {
    ERR_clear_error();
    const EVP_AEAD *aead = select_aes_gcm(key_len);
    if (aead == NULL || key == NULL || nonce == NULL || nonce_len != BJ_AES_GCM_NONCE_LEN ||
        !valid_buf(aad, aad_len) || !valid_buf(plain, plain_len) ||
        !valid_buf(out_ct, out_ct_len) || out_ct_len != plain_len ||
        out_tag == NULL || out_tag_len != BJ_AES_GCM_TAG_LEN) {
        cleanse_opt(out_ct, out_ct_len);
        cleanse_opt(out_tag, out_tag_len);
        ERR_clear_error();
        return BJ_ERR_INVALID_INPUT;
    }
    EVP_AEAD_CTX ctx;
    EVP_AEAD_CTX_zero(&ctx);
    uint8_t empty_ct = 0u;
    uint8_t *dst_ct = plain_len == 0u ? &empty_ct : out_ct;
    int32_t rc = BJ_ERR_BACKEND;
    if (EVP_AEAD_CTX_init(&ctx, aead, key, key_len, BJ_AES_GCM_TAG_LEN, NULL) != 1) {
        goto done;
    }
    size_t tag_written = 0u;
    if (EVP_AEAD_CTX_seal_scatter(&ctx, dst_ct, out_tag, &tag_written, out_tag_len,
                                  nonce, nonce_len,
                                  nonnull_ptr(plain, plain_len), plain_len,
                                  NULL, 0u,
                                  nonnull_ptr(aad, aad_len), aad_len) != 1 ||
        tag_written != BJ_AES_GCM_TAG_LEN) {
        goto done;
    }
    rc = BJ_OK;

done:
    EVP_AEAD_CTX_cleanup(&ctx);
    if (rc != BJ_OK) {
        cleanse_opt(out_ct, out_ct_len);
        cleanse_opt(out_tag, out_tag_len);
    }
    ERR_clear_error();
    return rc;
}

int32_t blood_jose_aes_gcm_open(
    const uint8_t *key, size_t key_len,
    const uint8_t *nonce, size_t nonce_len,
    const uint8_t *aad, size_t aad_len,
    const uint8_t *ct, size_t ct_len,
    const uint8_t *tag, size_t tag_len,
    uint8_t *out_pt, size_t out_pt_len
) {
    ERR_clear_error();
    const EVP_AEAD *aead = select_aes_gcm(key_len);
    if (aead == NULL || key == NULL || nonce == NULL || nonce_len != BJ_AES_GCM_NONCE_LEN ||
        !valid_buf(aad, aad_len) || !valid_buf(ct, ct_len) ||
        tag == NULL || tag_len != BJ_AES_GCM_TAG_LEN ||
        !valid_buf(out_pt, out_pt_len) || out_pt_len != ct_len) {
        cleanse_opt(out_pt, out_pt_len);
        ERR_clear_error();
        return BJ_ERR_INVALID_INPUT;
    }
    EVP_AEAD_CTX ctx;
    EVP_AEAD_CTX_zero(&ctx);
    uint8_t empty_pt = 0u;
    uint8_t *dst_pt = ct_len == 0u ? &empty_pt : out_pt;
    int32_t rc = BJ_ERR_BACKEND;
    if (EVP_AEAD_CTX_init(&ctx, aead, key, key_len, BJ_AES_GCM_TAG_LEN, NULL) != 1) {
        goto done;
    }
    if (EVP_AEAD_CTX_open_gather(&ctx, dst_pt,
                                 nonce, nonce_len,
                                 nonnull_ptr(ct, ct_len), ct_len,
                                 tag, tag_len,
                                 nonnull_ptr(aad, aad_len), aad_len) != 1) {
        uint32_t err = ERR_peek_last_error();
        rc = (ERR_GET_LIB(err) == ERR_LIB_CIPHER && ERR_GET_REASON(err) == CIPHER_R_BAD_DECRYPT)
            ? BJ_ERR_AUTH_FAILED
            : BJ_ERR_BACKEND;
        goto done;
    }
    rc = BJ_OK;

done:
    EVP_AEAD_CTX_cleanup(&ctx);
    if (rc != BJ_OK) {
        cleanse_opt(out_pt, out_pt_len);
    }
    ERR_clear_error();
    return rc;
}

/* ------------------------------------------------------------------------- */
/* 3. AES-CBC (128 / 192 / 256) with branchless PKCS#7 unpadding             */
/* ------------------------------------------------------------------------- */

int32_t blood_jose_aes_cbc_encrypt(
    const uint8_t *key, size_t key_len,
    const uint8_t *iv, size_t iv_len,
    const uint8_t *plain, size_t plain_len,
    uint32_t pkcs7_pad,
    uint8_t *out, size_t out_cap,
    uint64_t *out_len
) {
    ERR_clear_error();
    if (out_len != NULL) {
        *out_len = 0u;
    }
    const EVP_CIPHER *cipher = select_aes_cbc(key_len);
    if (cipher == NULL || key == NULL || iv == NULL || iv_len != BJ_AES_BLOCK_LEN ||
        !valid_buf(plain, plain_len) || pkcs7_pad > 1u ||
        out_len == NULL || plain_len > (size_t)INT_MAX - BJ_AES_BLOCK_LEN) {
        cleanse_opt(out, out_cap);
        ERR_clear_error();
        return BJ_ERR_INVALID_INPUT;
    }
    size_t expected_len = plain_len;
    if (pkcs7_pad != 0u) {
        expected_len = plain_len + (BJ_AES_BLOCK_LEN - (plain_len % BJ_AES_BLOCK_LEN));
    } else if ((plain_len % BJ_AES_BLOCK_LEN) != 0u) {
        cleanse_opt(out, out_cap);
        ERR_clear_error();
        return BJ_ERR_INVALID_INPUT;
    }
    if (!valid_buf(out, out_cap) || out_cap < expected_len) {
        cleanse_opt(out, out_cap);
        ERR_clear_error();
        return BJ_ERR_INVALID_INPUT;
    }
    if (expected_len == 0u) {
        *out_len = 0u;
        ERR_clear_error();
        return BJ_OK;
    }

    EVP_CIPHER_CTX ctx;
    EVP_CIPHER_CTX_init(&ctx);
    int32_t rc = BJ_ERR_BACKEND;
    int u_len = 0;
    int f_len = 0;
    if (EVP_EncryptInit_ex(&ctx, cipher, NULL, key, iv) != 1 ||
        EVP_CIPHER_CTX_set_padding(&ctx, pkcs7_pad != 0u ? 1 : 0) != 1) {
        goto done;
    }
    if (plain_len > 0u) {
        if (EVP_EncryptUpdate(&ctx, out, &u_len, plain, (int)plain_len) != 1) {
            goto done;
        }
    }
    if (u_len < 0 || (size_t)u_len > expected_len ||
        EVP_EncryptFinal_ex(&ctx, out + u_len, &f_len) != 1 ||
        f_len < 0 || (size_t)u_len + (size_t)f_len != expected_len) {
        goto done;
    }
    *out_len = (uint64_t)expected_len;
    rc = BJ_OK;

done:
    EVP_CIPHER_CTX_cleanup(&ctx);
    if (rc != BJ_OK) {
        cleanse_opt(out, out_cap);
        *out_len = 0u;
    }
    ERR_clear_error();
    return rc;
}

int32_t blood_jose_aes_cbc_decrypt(
    const uint8_t *key, size_t key_len,
    const uint8_t *iv, size_t iv_len,
    const uint8_t *ct, size_t ct_len,
    uint32_t pkcs7_unpad,
    uint8_t *out, size_t out_cap,
    uint64_t *out_len
) {
    ERR_clear_error();
    if (out_len != NULL) {
        *out_len = 0u;
    }
    const EVP_CIPHER *cipher = select_aes_cbc(key_len);
    if (cipher == NULL || key == NULL || iv == NULL || iv_len != BJ_AES_BLOCK_LEN ||
        ct == NULL || ct_len < BJ_AES_BLOCK_LEN || (ct_len % BJ_AES_BLOCK_LEN) != 0u ||
        ct_len > (size_t)INT_MAX || pkcs7_unpad > 1u ||
        !valid_buf(out, out_cap) || out_len == NULL) {
        cleanse_opt(out, out_cap);
        ERR_clear_error();
        return BJ_ERR_INVALID_INPUT;
    }

    uint8_t *tmp = OPENSSL_malloc(ct_len);
    if (tmp == NULL) {
        cleanse_opt(out, out_cap);
        ERR_clear_error();
        return BJ_ERR_BACKEND;
    }

    EVP_CIPHER_CTX ctx;
    EVP_CIPHER_CTX_init(&ctx);
    int32_t rc = BJ_ERR_BACKEND;
    int u_len = 0;
    int f_len = 0;
    size_t result_len = ct_len;

    if (EVP_DecryptInit_ex(&ctx, cipher, NULL, key, iv) != 1 ||
        EVP_CIPHER_CTX_set_padding(&ctx, 0) != 1 ||
        EVP_DecryptUpdate(&ctx, tmp, &u_len, ct, (int)ct_len) != 1 ||
        u_len < 0 || (size_t)u_len > ct_len ||
        EVP_DecryptFinal_ex(&ctx, tmp + u_len, &f_len) != 1 ||
        f_len < 0 || (size_t)u_len + (size_t)f_len != ct_len) {
        goto done;
    }

    if (pkcs7_unpad != 0u) {
        if (!pkcs7_unpad_len_ct(tmp, ct_len, &result_len)) {
            rc = BJ_ERR_AUTH_FAILED;
            goto done;
        }
    }
    if (result_len > out_cap) {
        rc = BJ_ERR_INVALID_INPUT;
        goto done;
    }
    if (result_len > 0u) {
        memcpy(out, tmp, result_len);
    }
    *out_len = (uint64_t)result_len;
    rc = BJ_OK;

done:
    EVP_CIPHER_CTX_cleanup(&ctx);
    OPENSSL_cleanse(tmp, ct_len);
    OPENSSL_free(tmp);
    if (rc != BJ_OK) {
        cleanse_opt(out, out_cap);
        *out_len = 0u;
    }
    ERR_clear_error();
    return rc;
}

/* ------------------------------------------------------------------------- */
/* 4. AES Key Wrap (RFC 3394, 128 / 192 / 256)                               */
/* ------------------------------------------------------------------------- */

int32_t blood_jose_aes_kw_wrap(
    const uint8_t *kek, size_t kek_len,
    const uint8_t *cek, size_t cek_len,
    uint8_t *out, size_t out_len
) {
    ERR_clear_error();
    if (kek == NULL || (kek_len != 16u && kek_len != 24u && kek_len != 32u) ||
        cek == NULL || cek_len < 16u || (cek_len % 8u) != 0u ||
        cek_len > (size_t)INT_MAX - 8u ||
        out == NULL || out_len != cek_len + 8u) {
        cleanse_opt(out, out_len);
        ERR_clear_error();
        return BJ_ERR_INVALID_INPUT;
    }
    AES_KEY aes_key;
    memset(&aes_key, 0, sizeof(aes_key));
    int32_t rc = BJ_ERR_BACKEND;
    if (AES_set_encrypt_key(kek, (unsigned)(kek_len * 8u), &aes_key) != 0) {
        goto done;
    }
    int written = AES_wrap_key(&aes_key, NULL, out, cek, cek_len);
    if (written != (int)out_len) {
        goto done;
    }
    rc = BJ_OK;

done:
    OPENSSL_cleanse(&aes_key, sizeof(aes_key));
    if (rc != BJ_OK) {
        cleanse_opt(out, out_len);
    }
    ERR_clear_error();
    return rc;
}

int32_t blood_jose_aes_kw_unwrap(
    const uint8_t *kek, size_t kek_len,
    const uint8_t *wrapped, size_t wrapped_len,
    uint8_t *out, size_t out_len
) {
    ERR_clear_error();
    if (kek == NULL || (kek_len != 16u && kek_len != 24u && kek_len != 32u) ||
        wrapped == NULL || wrapped_len < 24u || (wrapped_len % 8u) != 0u ||
        wrapped_len > (size_t)INT_MAX ||
        out == NULL || out_len != wrapped_len - 8u) {
        cleanse_opt(out, out_len);
        ERR_clear_error();
        return BJ_ERR_INVALID_INPUT;
    }
    AES_KEY aes_key;
    memset(&aes_key, 0, sizeof(aes_key));
    int32_t rc = BJ_ERR_AUTH_FAILED;
    if (AES_set_decrypt_key(kek, (unsigned)(kek_len * 8u), &aes_key) != 0) {
        rc = BJ_ERR_BACKEND;
        goto done;
    }
    int written = AES_unwrap_key(&aes_key, NULL, out, wrapped, wrapped_len);
    if (written != (int)out_len) {
        goto done;
    }
    rc = BJ_OK;

done:
    OPENSSL_cleanse(&aes_key, sizeof(aes_key));
    if (rc != BJ_OK) {
        cleanse_opt(out, out_len);
    }
    ERR_clear_error();
    return rc;
}

/* ------------------------------------------------------------------------- */
/* 5. Ed25519 (RFC 8032)                                                     */
/* ------------------------------------------------------------------------- */

int32_t blood_jose_ed25519_public(
    const uint8_t *seed, size_t seed_len,
    uint8_t *out_pub, size_t out_pub_len
) {
    ERR_clear_error();
    if (seed == NULL || seed_len != ED25519_SEED_LEN ||
        out_pub == NULL || out_pub_len != ED25519_PUBLIC_KEY_LEN) {
        cleanse_opt(out_pub, out_pub_len);
        ERR_clear_error();
        return BJ_ERR_INVALID_INPUT;
    }
    uint8_t priv[ED25519_PRIVATE_KEY_LEN];
    ED25519_keypair_from_seed(out_pub, priv, seed);
    OPENSSL_cleanse(priv, sizeof(priv));
    ERR_clear_error();
    return BJ_OK;
}

int32_t blood_jose_ed25519_sign(
    const uint8_t *seed, size_t seed_len,
    const uint8_t *msg, size_t msg_len,
    uint8_t *out_sig, size_t out_sig_len
) {
    ERR_clear_error();
    if (seed == NULL || seed_len != ED25519_SEED_LEN ||
        !valid_buf(msg, msg_len) ||
        out_sig == NULL || out_sig_len != ED25519_SIGNATURE_LEN) {
        cleanse_opt(out_sig, out_sig_len);
        ERR_clear_error();
        return BJ_ERR_INVALID_INPUT;
    }
    uint8_t pub[ED25519_PUBLIC_KEY_LEN];
    uint8_t priv[ED25519_PRIVATE_KEY_LEN];
    ED25519_keypair_from_seed(pub, priv, seed);
    int ok = ED25519_sign(out_sig, nonnull_ptr(msg, msg_len), msg_len, priv);
    OPENSSL_cleanse(priv, sizeof(priv));
    OPENSSL_cleanse(pub, sizeof(pub));
    if (ok != 1) {
        cleanse_opt(out_sig, out_sig_len);
        ERR_clear_error();
        return BJ_ERR_BACKEND;
    }
    ERR_clear_error();
    return BJ_OK;
}

int32_t blood_jose_ed25519_verify(
    const uint8_t *pub, size_t pub_len,
    const uint8_t *msg, size_t msg_len,
    const uint8_t *sig, size_t sig_len
) {
    ERR_clear_error();
    if (pub == NULL || pub_len != ED25519_PUBLIC_KEY_LEN ||
        !valid_buf(msg, msg_len) ||
        sig == NULL || sig_len != ED25519_SIGNATURE_LEN) {
        ERR_clear_error();
        return 0;
    }
    int ok = ED25519_verify(nonnull_ptr(msg, msg_len), msg_len, sig, pub);
    ERR_clear_error();
    return ok == 1 ? 1 : 0;
}

/* ------------------------------------------------------------------------- */
/* 6. X25519 (RFC 7748)                                                      */
/* ------------------------------------------------------------------------- */

int32_t blood_jose_x25519_public(
    const uint8_t *scalar, size_t scalar_len,
    uint8_t *out_pub, size_t out_pub_len
) {
    ERR_clear_error();
    if (scalar == NULL || scalar_len != X25519_PRIVATE_KEY_LEN ||
        out_pub == NULL || out_pub_len != X25519_PUBLIC_VALUE_LEN) {
        cleanse_opt(out_pub, out_pub_len);
        ERR_clear_error();
        return BJ_ERR_INVALID_INPUT;
    }
    X25519_public_from_private(out_pub, scalar);
    if (is_all_zero_ct(out_pub, out_pub_len)) {
        cleanse_opt(out_pub, out_pub_len);
        ERR_clear_error();
        return BJ_ERR_INVALID_INPUT;
    }
    ERR_clear_error();
    return BJ_OK;
}

int32_t blood_jose_x25519_ecdh(
    const uint8_t *scalar, size_t scalar_len,
    const uint8_t *peer_pub, size_t peer_pub_len,
    uint8_t *out_shared, size_t out_shared_len
) {
    ERR_clear_error();
    if (scalar == NULL || scalar_len != X25519_PRIVATE_KEY_LEN ||
        peer_pub == NULL || peer_pub_len != X25519_PUBLIC_VALUE_LEN ||
        out_shared == NULL || out_shared_len != X25519_SHARED_KEY_LEN) {
        cleanse_opt(out_shared, out_shared_len);
        ERR_clear_error();
        return BJ_ERR_INVALID_INPUT;
    }
    int ok = X25519(out_shared, scalar, peer_pub);
    if (ok != 1 || is_all_zero_ct(out_shared, out_shared_len)) {
        cleanse_opt(out_shared, out_shared_len);
        ERR_clear_error();
        return BJ_ERR_AUTH_FAILED;
    }
    ERR_clear_error();
    return BJ_OK;
}

/* ------------------------------------------------------------------------- */
/* 7. NIST Elliptic Curves (P-256 / P-384 / P-521, IEEE P1363 raw r || s)    */
/* ------------------------------------------------------------------------- */

int32_t blood_jose_ec_generate(
    uint32_t curve,
    uint8_t *out_d, size_t out_d_len,
    uint8_t *out_x, size_t out_x_len,
    uint8_t *out_y, size_t out_y_len
) {
    ERR_clear_error();
    int nid = 0;
    size_t coord_len = 0u;
    if (!select_ec_curve(curve, &nid, &coord_len) ||
        out_d == NULL || out_d_len != coord_len ||
        out_x == NULL || out_x_len != coord_len ||
        out_y == NULL || out_y_len != coord_len) {
        cleanse_opt(out_d, out_d_len);
        cleanse_opt(out_x, out_x_len);
        cleanse_opt(out_y, out_y_len);
        ERR_clear_error();
        return BJ_ERR_INVALID_INPUT;
    }

    EC_KEY *key = EC_KEY_new_by_curve_name(nid);
    BN_CTX *ctx = BN_CTX_new();
    BIGNUM *bx = BN_new();
    BIGNUM *by = BN_new();
    int32_t rc = BJ_ERR_BACKEND;

    if (key == NULL || ctx == NULL || bx == NULL || by == NULL ||
        EC_KEY_generate_key(key) != 1) {
        goto done;
    }
    const EC_GROUP *group = EC_KEY_get0_group(key);
    const BIGNUM *bd = EC_KEY_get0_private_key(key);
    const EC_POINT *pub = EC_KEY_get0_public_key(key);
    if (group == NULL || bd == NULL || pub == NULL ||
        EC_POINT_get_affine_coordinates_GFp(group, pub, bx, by, ctx) != 1 ||
        BN_bn2bin_padded(out_d, coord_len, bd) != 1 ||
        BN_bn2bin_padded(out_x, coord_len, bx) != 1 ||
        BN_bn2bin_padded(out_y, coord_len, by) != 1) {
        goto done;
    }
    rc = BJ_OK;

done:
    BN_clear_free(bx);
    BN_clear_free(by);
    BN_CTX_free(ctx);
    EC_KEY_free(key);
    if (rc != BJ_OK) {
        cleanse_opt(out_d, out_d_len);
        cleanse_opt(out_x, out_x_len);
        cleanse_opt(out_y, out_y_len);
    }
    ERR_clear_error();
    return rc;
}

int32_t blood_jose_ec_sign(
    uint32_t curve,
    const uint8_t *priv_d, size_t priv_d_len,
    uint32_t hash_alg,
    const uint8_t *msg, size_t msg_len,
    uint8_t *out_sig, size_t out_sig_len
) {
    ERR_clear_error();
    size_t digest_len = 0u;
    const EVP_MD *md = select_md(hash_alg, 0, &digest_len, NULL);
    size_t coord_len = 0u;
    EC_KEY *key = md != NULL ? build_ec_private(curve, priv_d, priv_d_len, &coord_len) : NULL;
    if (md == NULL || key == NULL || !valid_buf(msg, msg_len) ||
        out_sig == NULL || out_sig_len != coord_len * 2u) {
        EC_KEY_free(key);
        cleanse_opt(out_sig, out_sig_len);
        ERR_clear_error();
        return BJ_ERR_INVALID_INPUT;
    }

    uint8_t digest[EVP_MAX_MD_SIZE];
    ECDSA_SIG *sig = NULL;
    int32_t rc = BJ_ERR_BACKEND;

    if (!digest_message(md, msg, msg_len, digest, digest_len)) {
        goto done;
    }
    sig = ECDSA_do_sign(digest, digest_len, key);
    if (sig == NULL) {
        goto done;
    }
    const BIGNUM *r = NULL;
    const BIGNUM *s = NULL;
    ECDSA_SIG_get0(sig, &r, &s);
    if (r == NULL || s == NULL ||
        BN_bn2bin_padded(out_sig, coord_len, r) != 1 ||
        BN_bn2bin_padded(out_sig + coord_len, coord_len, s) != 1) {
        goto done;
    }
    rc = BJ_OK;

done:
    OPENSSL_cleanse(digest, sizeof(digest));
    ECDSA_SIG_free(sig);
    EC_KEY_free(key);
    if (rc != BJ_OK) {
        cleanse_opt(out_sig, out_sig_len);
    }
    ERR_clear_error();
    return rc;
}

int32_t blood_jose_ec_verify(
    uint32_t curve,
    const uint8_t *pub_x, size_t pub_x_len,
    const uint8_t *pub_y, size_t pub_y_len,
    uint32_t hash_alg,
    const uint8_t *msg, size_t msg_len,
    const uint8_t *sig, size_t sig_len
) {
    ERR_clear_error();
    size_t digest_len = 0u;
    const EVP_MD *md = select_md(hash_alg, 0, &digest_len, NULL);
    size_t coord_len = 0u;
    EC_KEY *key = md != NULL
        ? build_ec_public(curve, pub_x, pub_x_len, pub_y, pub_y_len, &coord_len)
        : NULL;
    if (md == NULL || key == NULL || !valid_buf(msg, msg_len) ||
        sig == NULL || sig_len != coord_len * 2u) {
        EC_KEY_free(key);
        ERR_clear_error();
        return 0;
    }

    const EC_GROUP *group = EC_KEY_get0_group(key);
    const BIGNUM *order = group != NULL ? EC_GROUP_get0_order(group) : NULL;
    BIGNUM *r = BN_bin2bn(sig, coord_len, NULL);
    BIGNUM *s = BN_bin2bn(sig + coord_len, coord_len, NULL);
    ECDSA_SIG *ec_sig = ECDSA_SIG_new();
    uint8_t digest[EVP_MAX_MD_SIZE];
    int ok = 0;

    if (order == NULL || r == NULL || s == NULL || ec_sig == NULL ||
        BN_is_zero(r) || BN_cmp(r, order) >= 0 ||
        BN_is_zero(s) || BN_cmp(s, order) >= 0) {
        goto done;
    }
    if (ECDSA_SIG_set0(ec_sig, r, s) != 1) {
        goto done;
    }
    r = NULL;
    s = NULL;
    if (!digest_message(md, msg, msg_len, digest, digest_len)) {
        goto done;
    }
    ok = ECDSA_do_verify(digest, digest_len, ec_sig, key) == 1 ? 1 : 0;

done:
    OPENSSL_cleanse(digest, sizeof(digest));
    BN_free(r);
    BN_free(s);
    ECDSA_SIG_free(ec_sig);
    EC_KEY_free(key);
    ERR_clear_error();
    return ok;
}

int32_t blood_jose_ec_ecdh(
    uint32_t curve,
    const uint8_t *priv_d, size_t priv_d_len,
    const uint8_t *peer_x, size_t peer_x_len,
    const uint8_t *peer_y, size_t peer_y_len,
    uint8_t *out_shared, size_t out_shared_len
) {
    ERR_clear_error();
    size_t coord_len = 0u;
    size_t peer_coord_len = 0u;
    EC_KEY *priv_key = build_ec_private(curve, priv_d, priv_d_len, &coord_len);
    EC_KEY *peer_key = priv_key != NULL
        ? build_ec_public(curve, peer_x, peer_x_len, peer_y, peer_y_len, &peer_coord_len)
        : NULL;
    if (priv_key == NULL || peer_key == NULL || coord_len != peer_coord_len ||
        out_shared == NULL || out_shared_len != coord_len) {
        EC_KEY_free(priv_key);
        EC_KEY_free(peer_key);
        cleanse_opt(out_shared, out_shared_len);
        ERR_clear_error();
        return BJ_ERR_INVALID_INPUT;
    }

    int written = ECDH_compute_key(
        out_shared, out_shared_len,
        EC_KEY_get0_public_key(peer_key), priv_key, NULL
    );
    EC_KEY_free(priv_key);
    EC_KEY_free(peer_key);
    if (written != (int)coord_len) {
        cleanse_opt(out_shared, out_shared_len);
        ERR_clear_error();
        return BJ_ERR_AUTH_FAILED;
    }
    ERR_clear_error();
    return BJ_OK;
}

/* ------------------------------------------------------------------------- */
/* 8. RSA (keygen e=65537, PKCS#1 v1.5, PSS saltlen=digest, OAEP)            */
/* ------------------------------------------------------------------------- */

int32_t blood_jose_rsa_generate(
    uint32_t modulus_bits,
    uint8_t *out_n, size_t out_n_cap,
    uint8_t *out_e, size_t out_e_cap,
    uint8_t *out_d, size_t out_d_cap,
    uint8_t *out_p, size_t out_p_cap,
    uint8_t *out_q, size_t out_q_cap,
    uint8_t *out_dp, size_t out_dp_cap,
    uint8_t *out_dq, size_t out_dq_cap,
    uint8_t *out_qi, size_t out_qi_cap,
    bj_rsa_key_lens *out_lens
) {
    ERR_clear_error();
    if (out_lens != NULL) {
        memset(out_lens, 0, sizeof(*out_lens));
    }
    if (modulus_bits < BJ_MIN_RSA_BITS || modulus_bits > BJ_MAX_RSA_BITS ||
        (modulus_bits % 128u) != 0u ||
        out_n == NULL || out_e == NULL || out_d == NULL ||
        out_p == NULL || out_q == NULL || out_dp == NULL ||
        out_dq == NULL || out_qi == NULL || out_lens == NULL) {
        cleanse_rsa_outputs(
            out_n, out_n_cap, out_e, out_e_cap, out_d, out_d_cap,
            out_p, out_p_cap, out_q, out_q_cap, out_dp, out_dp_cap,
            out_dq, out_dq_cap, out_qi, out_qi_cap, out_lens
        );
        ERR_clear_error();
        return BJ_ERR_INVALID_INPUT;
    }

    RSA *rsa = RSA_new();
    BIGNUM *bn_e = BN_new();
    int32_t rc = BJ_ERR_BACKEND;

    if (rsa == NULL || bn_e == NULL ||
        BN_set_word(bn_e, RSA_F4) != 1 ||
        RSA_generate_key_ex(rsa, (int)modulus_bits, bn_e, NULL) != 1 ||
        RSA_bits(rsa) != modulus_bits) {
        goto done;
    }

    const BIGNUM *n = NULL;
    const BIGNUM *e = NULL;
    const BIGNUM *d = NULL;
    const BIGNUM *p = NULL;
    const BIGNUM *q = NULL;
    const BIGNUM *dp = NULL;
    const BIGNUM *dq = NULL;
    const BIGNUM *qi = NULL;
    RSA_get0_key(rsa, &n, &e, &d);
    RSA_get0_factors(rsa, &p, &q);
    RSA_get0_crt_params(rsa, &dp, &dq, &qi);

    if (!write_bn_minimal(n, out_n, out_n_cap, &out_lens->n_len) ||
        !write_bn_minimal(e, out_e, out_e_cap, &out_lens->e_len) ||
        !write_bn_minimal(d, out_d, out_d_cap, &out_lens->d_len) ||
        !write_bn_minimal(p, out_p, out_p_cap, &out_lens->p_len) ||
        !write_bn_minimal(q, out_q, out_q_cap, &out_lens->q_len) ||
        !write_bn_minimal(dp, out_dp, out_dp_cap, &out_lens->dp_len) ||
        !write_bn_minimal(dq, out_dq, out_dq_cap, &out_lens->dq_len) ||
        !write_bn_minimal(qi, out_qi, out_qi_cap, &out_lens->qi_len)) {
        rc = BJ_ERR_INVALID_INPUT;
        goto done;
    }
    rc = BJ_OK;

done:
    BN_free(bn_e);
    RSA_free(rsa);
    if (rc != BJ_OK) {
        cleanse_rsa_outputs(
            out_n, out_n_cap, out_e, out_e_cap, out_d, out_d_cap,
            out_p, out_p_cap, out_q, out_q_cap, out_dp, out_dp_cap,
            out_dq, out_dq_cap, out_qi, out_qi_cap, out_lens
        );
    }
    ERR_clear_error();
    return rc;
}

int32_t blood_jose_rsa_sign(
    uint32_t scheme,
    uint32_t hash_alg,
    const uint8_t *n, size_t n_len,
    const uint8_t *e, size_t e_len,
    const uint8_t *d, size_t d_len,
    const uint8_t *p, size_t p_len,
    const uint8_t *q, size_t q_len,
    const uint8_t *dp, size_t dp_len,
    const uint8_t *dq, size_t dq_len,
    const uint8_t *qi, size_t qi_len,
    const uint8_t *msg, size_t msg_len,
    uint8_t *out_sig, size_t out_sig_cap,
    uint64_t *out_sig_len
) {
    ERR_clear_error();
    if (out_sig_len != NULL) {
        *out_sig_len = 0u;
    }
    size_t digest_len = 0u;
    int nid = 0;
    const EVP_MD *md = select_md(hash_alg, 0, &digest_len, &nid);
    if ((scheme != BJ_RSA_PKCS1_V15 && scheme != BJ_RSA_PSS) ||
        md == NULL || !valid_buf(msg, msg_len) ||
        out_sig == NULL || out_sig_len == NULL) {
        cleanse_opt(out_sig, out_sig_cap);
        ERR_clear_error();
        return BJ_ERR_INVALID_INPUT;
    }

    RSA *rsa = build_rsa_private(n, n_len, e, e_len, d, d_len,
                                 p, p_len, q, q_len, dp, dp_len, dq, dq_len, qi, qi_len);
    if (rsa == NULL) {
        cleanse_opt(out_sig, out_sig_cap);
        ERR_clear_error();
        return BJ_ERR_INVALID_INPUT;
    }
    size_t k = (size_t)RSA_size(rsa);
    if (out_sig_cap < k) {
        RSA_free(rsa);
        cleanse_opt(out_sig, out_sig_cap);
        ERR_clear_error();
        return BJ_ERR_INVALID_INPUT;
    }

    uint8_t digest[EVP_MAX_MD_SIZE];
    int32_t rc = BJ_ERR_BACKEND;

    if (!digest_message(md, msg, msg_len, digest, digest_len)) {
        goto done;
    }
    if (scheme == BJ_RSA_PKCS1_V15) {
        unsigned int written = 0u;
        if (RSA_sign(nid, digest, digest_len, out_sig, &written, rsa) != 1 ||
            (size_t)written != k) {
            goto done;
        }
        *out_sig_len = (uint64_t)written;
    } else {
        size_t written = 0u;
        if (RSA_sign_pss_mgf1(rsa, &written, out_sig, out_sig_cap,
                              digest, digest_len, md, md, RSA_PSS_SALTLEN_DIGEST) != 1 ||
            written != k) {
            goto done;
        }
        *out_sig_len = (uint64_t)written;
    }
    rc = BJ_OK;

done:
    OPENSSL_cleanse(digest, sizeof(digest));
    RSA_free(rsa);
    if (rc != BJ_OK) {
        cleanse_opt(out_sig, out_sig_cap);
        *out_sig_len = 0u;
    }
    ERR_clear_error();
    return rc;
}

int32_t blood_jose_rsa_verify(
    uint32_t scheme,
    uint32_t hash_alg,
    const uint8_t *n, size_t n_len,
    const uint8_t *e, size_t e_len,
    const uint8_t *msg, size_t msg_len,
    const uint8_t *sig, size_t sig_len
) {
    ERR_clear_error();
    size_t digest_len = 0u;
    int nid = 0;
    const EVP_MD *md = select_md(hash_alg, 0, &digest_len, &nid);
    if ((scheme != BJ_RSA_PKCS1_V15 && scheme != BJ_RSA_PSS) ||
        md == NULL || !valid_buf(msg, msg_len) || sig == NULL) {
        ERR_clear_error();
        return 0;
    }

    RSA *rsa = build_rsa_public(n, n_len, e, e_len);
    if (rsa == NULL || sig_len != (size_t)RSA_size(rsa)) {
        RSA_free(rsa);
        ERR_clear_error();
        return 0;
    }

    uint8_t digest[EVP_MAX_MD_SIZE];
    int ok = 0;
    if (!digest_message(md, msg, msg_len, digest, digest_len)) {
        goto done;
    }
    if (scheme == BJ_RSA_PKCS1_V15) {
        ok = RSA_verify(nid, digest, digest_len, sig, sig_len, rsa) == 1 ? 1 : 0;
    } else {
        ok = RSA_verify_pss_mgf1(rsa, digest, digest_len, md, md,
                                 RSA_PSS_SALTLEN_DIGEST, sig, sig_len) == 1 ? 1 : 0;
    }

done:
    OPENSSL_cleanse(digest, sizeof(digest));
    RSA_free(rsa);
    ERR_clear_error();
    return ok;
}

int32_t blood_jose_rsa_oaep_encrypt(
    uint32_t hash_alg,
    const uint8_t *n, size_t n_len,
    const uint8_t *e, size_t e_len,
    const uint8_t *plain, size_t plain_len,
    uint8_t *out_ct, size_t out_ct_cap,
    uint64_t *out_ct_len
) {
    ERR_clear_error();
    if (out_ct_len != NULL) {
        *out_ct_len = 0u;
    }
    size_t digest_len = 0u;
    const EVP_MD *md = select_md(hash_alg, 1, &digest_len, NULL);
    if (md == NULL || !valid_buf(plain, plain_len) ||
        out_ct == NULL || out_ct_len == NULL) {
        cleanse_opt(out_ct, out_ct_cap);
        ERR_clear_error();
        return BJ_ERR_INVALID_INPUT;
    }

    RSA *rsa = build_rsa_public(n, n_len, e, e_len);
    if (rsa == NULL) {
        cleanse_opt(out_ct, out_ct_cap);
        ERR_clear_error();
        return BJ_ERR_INVALID_INPUT;
    }
    size_t k = (size_t)RSA_size(rsa);
    if (k < 2u * digest_len + 2u || plain_len > k - 2u * digest_len - 2u || out_ct_cap < k) {
        RSA_free(rsa);
        cleanse_opt(out_ct, out_ct_cap);
        ERR_clear_error();
        return BJ_ERR_INVALID_INPUT;
    }

    EVP_PKEY *pkey = EVP_PKEY_new();
    EVP_PKEY_CTX *ctx = NULL;
    int32_t rc = BJ_ERR_BACKEND;

    if (pkey == NULL || EVP_PKEY_set1_RSA(pkey, rsa) != 1) {
        goto done;
    }
    ctx = new_oaep_ctx(pkey, md, 1);
    if (ctx == NULL) {
        goto done;
    }
    size_t written = out_ct_cap;
    if (EVP_PKEY_encrypt(ctx, out_ct, &written,
                         nonnull_ptr(plain, plain_len), plain_len) != 1 ||
        written != k) {
        goto done;
    }
    *out_ct_len = (uint64_t)written;
    rc = BJ_OK;

done:
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(pkey);
    RSA_free(rsa);
    if (rc != BJ_OK) {
        cleanse_opt(out_ct, out_ct_cap);
        *out_ct_len = 0u;
    }
    ERR_clear_error();
    return rc;
}

int32_t blood_jose_rsa_oaep_decrypt(
    uint32_t hash_alg,
    const uint8_t *n, size_t n_len,
    const uint8_t *e, size_t e_len,
    const uint8_t *d, size_t d_len,
    const uint8_t *p, size_t p_len,
    const uint8_t *q, size_t q_len,
    const uint8_t *dp, size_t dp_len,
    const uint8_t *dq, size_t dq_len,
    const uint8_t *qi, size_t qi_len,
    const uint8_t *ct, size_t ct_len,
    uint8_t *out_pt, size_t out_pt_cap,
    uint64_t *out_pt_len
) {
    ERR_clear_error();
    if (out_pt_len != NULL) {
        *out_pt_len = 0u;
    }
    size_t digest_len = 0u;
    const EVP_MD *md = select_md(hash_alg, 1, &digest_len, NULL);
    if (md == NULL || ct == NULL || !valid_buf(out_pt, out_pt_cap) || out_pt_len == NULL) {
        cleanse_opt(out_pt, out_pt_cap);
        ERR_clear_error();
        return BJ_ERR_INVALID_INPUT;
    }

    RSA *rsa = build_rsa_private(n, n_len, e, e_len, d, d_len,
                                 p, p_len, q, q_len, dp, dp_len, dq, dq_len, qi, qi_len);
    if (rsa == NULL) {
        cleanse_opt(out_pt, out_pt_cap);
        ERR_clear_error();
        return BJ_ERR_INVALID_INPUT;
    }
    size_t k = (size_t)RSA_size(rsa);
    if (k > BJ_RSA_MAX_BYTES || k < 2u * digest_len + 2u || ct_len != k) {
        RSA_free(rsa);
        cleanse_opt(out_pt, out_pt_cap);
        ERR_clear_error();
        return BJ_ERR_INVALID_INPUT;
    }

    uint8_t tmp[BJ_RSA_MAX_BYTES];
    memset(tmp, 0, sizeof(tmp));
    EVP_PKEY *pkey = EVP_PKEY_new();
    EVP_PKEY_CTX *ctx = NULL;
    int32_t rc = BJ_ERR_BACKEND;

    if (pkey == NULL || EVP_PKEY_set1_RSA(pkey, rsa) != 1) {
        goto done;
    }
    ctx = new_oaep_ctx(pkey, md, 0);
    if (ctx == NULL) {
        goto done;
    }
    size_t written = k;
    if (EVP_PKEY_decrypt(ctx, tmp, &written, ct, ct_len) != 1) {
        rc = BJ_ERR_AUTH_FAILED;
        goto done;
    }
    if (written > out_pt_cap) {
        rc = BJ_ERR_INVALID_INPUT;
        goto done;
    }
    if (written > 0u) {
        memcpy(out_pt, tmp, written);
    }
    *out_pt_len = (uint64_t)written;
    rc = BJ_OK;

done:
    OPENSSL_cleanse(tmp, sizeof(tmp));
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(pkey);
    RSA_free(rsa);
    if (rc != BJ_OK) {
        cleanse_opt(out_pt, out_pt_cap);
        *out_pt_len = 0u;
    }
    ERR_clear_error();
    return rc;
}

/* ------------------------------------------------------------------------- */
/* 9. Post-quantum FIPS 204 ML-DSA (ML-DSA-44 / ML-DSA-65 / ML-DSA-87)       */
/* ------------------------------------------------------------------------- */

static int select_mldsa_params(uint32_t alg_id, size_t *out_pk_len, size_t *out_sig_len) {
    switch (alg_id) {
        case BJ_MLDSA_44:
            if (out_pk_len != NULL) *out_pk_len = BJ_MLDSA44_PUB_LEN;
            if (out_sig_len != NULL) *out_sig_len = BJ_MLDSA44_SIG_LEN;
            return NID_MLDSA44;
        case BJ_MLDSA_65:
            if (out_pk_len != NULL) *out_pk_len = BJ_MLDSA65_PUB_LEN;
            if (out_sig_len != NULL) *out_sig_len = BJ_MLDSA65_SIG_LEN;
            return NID_MLDSA65;
        case BJ_MLDSA_87:
            if (out_pk_len != NULL) *out_pk_len = BJ_MLDSA87_PUB_LEN;
            if (out_sig_len != NULL) *out_sig_len = BJ_MLDSA87_SIG_LEN;
            return NID_MLDSA87;
        default:
            return 0;
    }
}

int32_t blood_jose_mldsa_public(
    uint32_t alg_id,
    const uint8_t *seed, size_t seed_len,
    uint8_t *out_pk, size_t out_pk_cap,
    uint64_t *out_pk_len
) {
    ERR_clear_error();
    if (out_pk_len != NULL) {
        *out_pk_len = 0u;
    }
    size_t expected_pk_len = 0u;
    int nid = select_mldsa_params(alg_id, &expected_pk_len, NULL);
    if (nid == 0 || seed == NULL || seed_len != BJ_MLDSA_SEED_LEN ||
        out_pk == NULL || out_pk_cap < expected_pk_len || out_pk_len == NULL) {
        cleanse_opt(out_pk, out_pk_cap);
        ERR_clear_error();
        return BJ_ERR_INVALID_INPUT;
    }

    EVP_PKEY *pkey = EVP_PKEY_pqdsa_new_raw_private_key(nid, seed, seed_len);
    int32_t rc = BJ_ERR_BACKEND;
    if (pkey == NULL) {
        goto done;
    }
    size_t written = expected_pk_len;
    if (EVP_PKEY_get_raw_public_key(pkey, out_pk, &written) != 1 || written != expected_pk_len) {
        goto done;
    }
    *out_pk_len = (uint64_t)written;
    rc = BJ_OK;

done:
    EVP_PKEY_free(pkey);
    if (rc != BJ_OK) {
        cleanse_opt(out_pk, out_pk_cap);
        *out_pk_len = 0u;
    }
    ERR_clear_error();
    return rc;
}

int32_t blood_jose_mldsa_sign(
    uint32_t alg_id,
    const uint8_t *seed, size_t seed_len,
    const uint8_t *msg, size_t msg_len,
    uint8_t *out_sig, size_t out_sig_cap,
    uint64_t *out_sig_len
) {
    ERR_clear_error();
    if (out_sig_len != NULL) {
        *out_sig_len = 0u;
    }
    size_t expected_sig_len = 0u;
    int nid = select_mldsa_params(alg_id, NULL, &expected_sig_len);
    if (nid == 0 || seed == NULL || seed_len != BJ_MLDSA_SEED_LEN ||
        !valid_buf(msg, msg_len) ||
        out_sig == NULL || out_sig_cap < expected_sig_len || out_sig_len == NULL) {
        cleanse_opt(out_sig, out_sig_cap);
        ERR_clear_error();
        return BJ_ERR_INVALID_INPUT;
    }

    EVP_PKEY *pkey = EVP_PKEY_pqdsa_new_raw_private_key(nid, seed, seed_len);
    EVP_MD_CTX *ctx = NULL;
    int32_t rc = BJ_ERR_BACKEND;

    if (pkey == NULL) {
        goto done;
    }
    ctx = EVP_MD_CTX_new();
    if (ctx == NULL) {
        goto done;
    }
    if (EVP_DigestSignInit(ctx, NULL, NULL, NULL, pkey) != 1) {
        goto done;
    }
    size_t written = expected_sig_len;
    if (EVP_DigestSign(ctx, out_sig, &written, nonnull_ptr(msg, msg_len), msg_len) != 1 ||
        written != expected_sig_len) {
        goto done;
    }
    *out_sig_len = (uint64_t)written;
    rc = BJ_OK;

done:
    EVP_MD_CTX_free(ctx);
    EVP_PKEY_free(pkey);
    if (rc != BJ_OK) {
        cleanse_opt(out_sig, out_sig_cap);
        *out_sig_len = 0u;
    }
    ERR_clear_error();
    return rc;
}

int32_t blood_jose_mldsa_verify(
    uint32_t alg_id,
    const uint8_t *pk, size_t pk_len,
    const uint8_t *msg, size_t msg_len,
    const uint8_t *sig, size_t sig_len
) {
    ERR_clear_error();
    size_t expected_pk_len = 0u;
    size_t expected_sig_len = 0u;
    int nid = select_mldsa_params(alg_id, &expected_pk_len, &expected_sig_len);
    if (nid == 0 || pk == NULL || pk_len != expected_pk_len ||
        !valid_buf(msg, msg_len) || sig == NULL || sig_len != expected_sig_len) {
        ERR_clear_error();
        return 0;
    }

    EVP_PKEY *pkey = EVP_PKEY_pqdsa_new_raw_public_key(nid, pk, pk_len);
    EVP_MD_CTX *ctx = NULL;
    int32_t ok = 0;

    if (pkey == NULL) {
        goto done;
    }
    ctx = EVP_MD_CTX_new();
    if (ctx == NULL) {
        goto done;
    }
    if (EVP_DigestVerifyInit(ctx, NULL, NULL, NULL, pkey) != 1) {
        goto done;
    }
    if (EVP_DigestVerify(ctx, sig, sig_len, nonnull_ptr(msg, msg_len), msg_len) == 1) {
        ok = 1;
    }

done:
    EVP_MD_CTX_free(ctx);
    EVP_PKEY_free(pkey);
    ERR_clear_error();
    return ok;
}
