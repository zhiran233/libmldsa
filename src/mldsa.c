#include <string.h>

#include "internal.h"
#include "libmldsa.h"

static void mldsa_absorb_u16(mldsa_shake_ctx *ctx, uint16_t value)
{
    uint8_t bytes[2];

    bytes[0] = (uint8_t)value;
    bytes[1] = (uint8_t)(value >> 8);
    mldsa_shake_absorb(ctx, bytes, sizeof(bytes));
}

static void mldsa_sample_uniform(mldsa_poly *poly, const uint8_t rho[32], uint8_t row, uint8_t column)
{
    mldsa_shake_ctx ctx;
    uint8_t bytes[24];
    uint32_t candidate;
    size_t count = 0;
    size_t i;

    mldsa_shake128_init(&ctx);
    mldsa_shake_absorb(&ctx, rho, 32);
    mldsa_shake_absorb(&ctx, &column, 1);
    mldsa_shake_absorb(&ctx, &row, 1);
    mldsa_shake_finalize(&ctx);

    while (count < MLDSA_N) {
        mldsa_shake_squeeze(&ctx, bytes, sizeof(bytes));
        for (i = 0; i < sizeof(bytes) && count < MLDSA_N; i += 3) {
            candidate = (uint32_t)bytes[i] | ((uint32_t)bytes[i + 1] << 8) |
                (((uint32_t)bytes[i + 2] & 0x7f) << 16);
            if (candidate < MLDSA_Q)
                poly->coeffs[count++] = (int32_t)candidate;
        }
    }

    mldsa_shake_clear(&ctx);
}

static void mldsa_sample_eta(mldsa_poly *poly, const uint8_t seed[64], uint16_t nonce, const mldsa_params *params)
{
    mldsa_shake_ctx ctx;
    uint8_t bytes[32];
    uint8_t value;
    uint8_t max = params->eta == 2 ? 14 : 8;
    int32_t coefficient;
    size_t count = 0;
    size_t i;

    mldsa_shake256_init(&ctx);
    mldsa_shake_absorb(&ctx, seed, 64);
    mldsa_absorb_u16(&ctx, nonce);
    mldsa_shake_finalize(&ctx);

    while (count < MLDSA_N) {
        mldsa_shake_squeeze(&ctx, bytes, sizeof(bytes));
        for (i = 0; i < sizeof(bytes) && count < MLDSA_N; ++i) {
            value = bytes[i] & 15;
            if (value <= max) {
                coefficient = params->eta == 2 ? 2 - value % 5 : 4 - value;
                poly->coeffs[count++] = coefficient;
            }
            value = bytes[i] >> 4;
            if (value <= max && count < MLDSA_N) {
                coefficient = params->eta == 2 ? 2 - value % 5 : 4 - value;
                poly->coeffs[count++] = coefficient;
            }
        }
    }

    mldsa_shake_clear(&ctx);
}

static void mldsa_sample_gamma1(mldsa_poly *poly, const uint8_t seed[64], uint16_t nonce, const mldsa_params *params)
{
    mldsa_shake_ctx ctx;
    uint8_t bytes[640];

    mldsa_shake256_init(&ctx);
    mldsa_shake_absorb(&ctx, seed, 64);
    mldsa_absorb_u16(&ctx, nonce);
    mldsa_shake_finalize(&ctx);
    mldsa_shake_squeeze(&ctx, bytes, mldsa_poly_z_bytes(params));
    mldsa_shake_clear(&ctx);
    mldsa_poly_unpack_z(poly, bytes, params);
    mldsa_secure_zero(bytes, sizeof(bytes));
}

static void mldsa_sample_in_ball(mldsa_poly *poly, const uint8_t *seed, const mldsa_params *params)
{
    mldsa_shake_ctx ctx;
    uint8_t signs[8];
    uint8_t j;
    uint64_t sign_bits = 0;
    size_t i;
    size_t index;

    memset(poly, 0, sizeof(*poly));
    mldsa_shake256_init(&ctx);
    mldsa_shake_absorb(&ctx, seed, params->ctilde_bytes);
    mldsa_shake_finalize(&ctx);
    mldsa_shake_squeeze(&ctx, signs, sizeof(signs));
    for (i = 0; i < sizeof(signs); ++i)
        sign_bits |= (uint64_t)signs[i] << (8 * i);

    for (i = MLDSA_N - params->tau; i < MLDSA_N; ++i) {
        do {
            mldsa_shake_squeeze(&ctx, &j, 1);
        } while (j > i);
        index = j;
        poly->coeffs[i] = poly->coeffs[index];
        poly->coeffs[index] = (sign_bits & 1) ? -1 : 1;
        sign_bits >>= 1;
    }

    mldsa_shake_clear(&ctx);
}

static void mldsa_poly_center(mldsa_poly *poly);

static void mldsa_matrix_vector(
    mldsa_poly output[8],
    const uint8_t rho[32],
    mldsa_poly vector[7],
    const mldsa_params *params)
{
    mldsa_poly matrix_poly;
    mldsa_poly product;
    mldsa_poly sum;
    size_t row;
    size_t column;

    for (column = 0; column < params->l; ++column) {
        mldsa_poly_reduce(&vector[column]);
        mldsa_poly_ntt(&vector[column]);
    }

    for (row = 0; row < params->k; ++row) {
        memset(&sum, 0, sizeof(sum));
        for (column = 0; column < params->l; ++column) {
            mldsa_sample_uniform(&matrix_poly, rho, (uint8_t)row, (uint8_t)column);
            mldsa_poly_pointwise(&product, &matrix_poly, &vector[column]);
            mldsa_poly_add(&sum, &sum, &product);
        }
        mldsa_poly_invntt(&sum);
        output[row] = sum;
    }

    for (column = 0; column < params->l; ++column) {
        mldsa_poly_invntt(&vector[column]);
        mldsa_poly_center(&vector[column]);
    }

    mldsa_secure_zero(&matrix_poly, sizeof(matrix_poly));
    mldsa_secure_zero(&product, sizeof(product));
    mldsa_secure_zero(&sum, sizeof(sum));
}

static void mldsa_hash_mu(
    uint8_t mu[64],
    const uint8_t tr[64],
    const uint8_t *context,
    size_t context_length,
    const uint8_t *message,
    size_t message_length)
{
    mldsa_shake_ctx ctx;
    uint8_t domain[2];

    domain[0] = 0;
    domain[1] = (uint8_t)context_length;
    mldsa_shake256_init(&ctx);
    mldsa_shake_absorb(&ctx, tr, 64);
    mldsa_shake_absorb(&ctx, domain, sizeof(domain));
    if (context_length)
        mldsa_shake_absorb(&ctx, context, context_length);
    if (message_length)
        mldsa_shake_absorb(&ctx, message, message_length);
    mldsa_shake_finalize(&ctx);
    mldsa_shake_squeeze(&ctx, mu, 64);
    mldsa_shake_clear(&ctx);
}

static size_t mldsa_pack_hint(uint8_t *output, const mldsa_poly *hints, const mldsa_params *params)
{
    size_t count = 0;
    size_t row;
    size_t i;

    memset(output, 0, params->omega + params->k);
    for (row = 0; row < params->k; ++row) {
        for (i = 0; i < MLDSA_N; ++i)
            if (hints[row].coeffs[i])
                output[count++] = (uint8_t)i;
        output[params->omega + row] = (uint8_t)count;
    }

    return count;
}

static int mldsa_unpack_hint(mldsa_poly *hints, const uint8_t *input, const mldsa_params *params)
{
    size_t count = 0;
    size_t row;
    size_t i;
    size_t end;
    int previous;

    memset(hints, 0, sizeof(mldsa_poly) * params->k);
    for (row = 0; row < params->k; ++row) {
        end = input[params->omega + row];
        if (end < count || end > params->omega)
            return 0;
        previous = -1;
        while (count < end) {
            i = input[count++];
            if ((int)i <= previous)
                return 0;
            hints[row].coeffs[i] = 1;
            previous = (int)i;
        }
    }

    while (count < params->omega)
        if (input[count++] != 0)
            return 0;

    return 1;
}

static int mldsa_norm_vector(const mldsa_poly *vector, size_t count, uint32_t bound)
{
    size_t i;

    for (i = 0; i < count; ++i)
        if (mldsa_poly_chknorm(&vector[i], bound))
            return 1;
    return 0;
}

static int mldsa_equal(const uint8_t *left, const uint8_t *right, size_t length)
{
    uint8_t difference = 0;
    size_t i;

    for (i = 0; i < length; ++i)
        difference |= left[i] ^ right[i];
    return difference == 0;
}

static void mldsa_poly_center(mldsa_poly *poly)
{
    size_t i;

    for (i = 0; i < MLDSA_N; ++i)
        if (poly->coeffs[i] > MLDSA_Q / 2)
            poly->coeffs[i] -= MLDSA_Q;
}

static void mldsa_unpack_secret(
    mldsa_poly s1[7],
    const uint8_t *secret_key,
    const mldsa_params *params)
{
    size_t offset = 128;
    size_t i;

    for (i = 0; i < params->l; ++i) {
        mldsa_poly_unpack_eta(&s1[i], secret_key + offset, params);
        offset += mldsa_poly_eta_bytes(params);
    }
}

static int mldsa_secret_valid(
    const uint8_t *secret_key,
    const mldsa_params *params,
    mldsa_poly s1[7])
{
    uint8_t public_key[32 + 8 * 320];
    uint8_t tr[64];
    mldsa_poly t[8];
    mldsa_poly high;
    mldsa_poly low;
    mldsa_poly s2;
    mldsa_poly t0;
    size_t i;
    size_t j;
    int valid;
    size_t s2_offset = 128 + params->l * mldsa_poly_eta_bytes(params);
    size_t t0_offset = s2_offset + params->k * mldsa_poly_eta_bytes(params);

    memcpy(public_key, secret_key, 32);
    mldsa_matrix_vector(t, secret_key, s1, params);
    for (i = 0; i < params->k; ++i) {
        mldsa_poly_unpack_eta(&s2, secret_key + s2_offset + i * mldsa_poly_eta_bytes(params), params);
        for (j = 0; j < MLDSA_N; ++j)
            if (s2.coeffs[j] < -(int32_t)params->eta || s2.coeffs[j] > params->eta) {
                mldsa_secure_zero(public_key, sizeof(public_key));
                mldsa_secure_zero(tr, sizeof(tr));
                mldsa_secure_zero(t, sizeof(t));
                mldsa_secure_zero(&high, sizeof(high));
                mldsa_secure_zero(&low, sizeof(low));
                mldsa_secure_zero(&s2, sizeof(s2));
                mldsa_secure_zero(&t0, sizeof(t0));
                return 0;
            }
        mldsa_poly_add(&t[i], &t[i], &s2);
        mldsa_poly_power2round(&high, &low, &t[i]);
        mldsa_poly_pack_t1(public_key + 32 + i * 320, &high);
        mldsa_poly_unpack_t0(&t0, secret_key + t0_offset + i * 416);
        for (j = 0; j < MLDSA_N; ++j)
            if (low.coeffs[j] != t0.coeffs[j]) {
                mldsa_secure_zero(public_key, sizeof(public_key));
                mldsa_secure_zero(tr, sizeof(tr));
                mldsa_secure_zero(t, sizeof(t));
                mldsa_secure_zero(&high, sizeof(high));
                mldsa_secure_zero(&low, sizeof(low));
                mldsa_secure_zero(&s2, sizeof(s2));
                mldsa_secure_zero(&t0, sizeof(t0));
                return 0;
            }
    }

    mldsa_hash(tr, sizeof(tr), public_key, params->public_key_bytes);
    valid = mldsa_equal(tr, secret_key + 64, sizeof(tr));
    mldsa_secure_zero(public_key, sizeof(public_key));
    mldsa_secure_zero(tr, sizeof(tr));
    mldsa_secure_zero(t, sizeof(t));
    mldsa_secure_zero(&high, sizeof(high));
    mldsa_secure_zero(&low, sizeof(low));
    mldsa_secure_zero(&s2, sizeof(s2));
    mldsa_secure_zero(&t0, sizeof(t0));
    return valid;
}

size_t mldsa_public_key_size(unsigned int parameter_set)
{
    const mldsa_params *params = mldsa_params_get(parameter_set);
    return params ? params->public_key_bytes : 0;
}

size_t mldsa_secret_key_size(unsigned int parameter_set)
{
    const mldsa_params *params = mldsa_params_get(parameter_set);
    return params ? params->secret_key_bytes : 0;
}

size_t mldsa_signature_size(unsigned int parameter_set)
{
    const mldsa_params *params = mldsa_params_get(parameter_set);
    return params ? params->signature_bytes : 0;
}

mldsa_status mldsa_keygen(
    unsigned int parameter_set,
    const uint8_t seed[32],
    uint8_t *public_key,
    size_t public_key_capacity,
    uint8_t *secret_key,
    size_t secret_key_capacity)
{
    const mldsa_params *params = mldsa_params_get(parameter_set);
    uint8_t expanded[128];
    uint8_t tr[64];
    uint8_t *rho = expanded;
    uint8_t *rhoprime = expanded + 32;
    uint8_t *key = expanded + 96;
    mldsa_poly s1[7];
    mldsa_poly s2[8];
    mldsa_poly t[8];
    mldsa_poly t1;
    mldsa_poly t0;
    size_t i;
    size_t offset;

    if (!params || !seed || !public_key || !secret_key)
        return MLDSA_ERROR_INVALID_ARGUMENT;
    if (public_key_capacity < params->public_key_bytes || secret_key_capacity < params->secret_key_bytes)
        return MLDSA_ERROR_BUFFER_TOO_SMALL;

    mldsa_shake_ctx ctx;
    uint8_t keygen_input[34];
    memcpy(keygen_input, seed, 32);
    keygen_input[32] = params->k;
    keygen_input[33] = params->l;
    mldsa_shake256_init(&ctx);
    mldsa_shake_absorb(&ctx, keygen_input, sizeof(keygen_input));
    mldsa_shake_finalize(&ctx);
    mldsa_shake_squeeze(&ctx, expanded, sizeof(expanded));
    mldsa_shake_clear(&ctx);
    mldsa_secure_zero(keygen_input, sizeof(keygen_input));

    for (i = 0; i < params->l; ++i)
        mldsa_sample_eta(&s1[i], rhoprime, (uint16_t)i, params);
    for (i = 0; i < params->k; ++i)
        mldsa_sample_eta(&s2[i], rhoprime, (uint16_t)(params->l + i), params);

    mldsa_matrix_vector(t, rho, s1, params);
    for (i = 0; i < params->k; ++i) {
        mldsa_poly_add(&t[i], &t[i], &s2[i]);
        mldsa_poly_power2round(&t1, &t0, &t[i]);
        mldsa_poly_pack_t1(public_key + 32 + i * 320, &t1);
        mldsa_poly_pack_t0(secret_key + 128 +
            (params->l + params->k) * mldsa_poly_eta_bytes(params) + i * 416, &t0);
    }

    memcpy(public_key, rho, 32);
    offset = 0;
    for (i = 0; i < params->l; ++i) {
        mldsa_poly_pack_eta(secret_key + 128 + offset, &s1[i], params);
        offset += mldsa_poly_eta_bytes(params);
    }
    for (i = 0; i < params->k; ++i) {
        mldsa_poly_pack_eta(secret_key + 128 + offset, &s2[i], params);
        offset += mldsa_poly_eta_bytes(params);
    }
    memcpy(secret_key, rho, 32);
    memcpy(secret_key + 32, key, 32);
    mldsa_hash(tr, sizeof(tr), public_key, params->public_key_bytes);
    memcpy(secret_key + 64, tr, sizeof(tr));

    mldsa_secure_zero(expanded, sizeof(expanded));
    mldsa_secure_zero(tr, sizeof(tr));
    mldsa_secure_zero(s1, sizeof(s1));
    mldsa_secure_zero(s2, sizeof(s2));
    mldsa_secure_zero(t, sizeof(t));
    mldsa_secure_zero(&t1, sizeof(t1));
    mldsa_secure_zero(&t0, sizeof(t0));
    return MLDSA_OK;
}

mldsa_status mldsa_sign(
    unsigned int parameter_set,
    const uint8_t *secret_key,
    size_t secret_key_length,
    const uint8_t *message,
    size_t message_length,
    const uint8_t *context,
    size_t context_length,
    const uint8_t randomness[32],
    uint8_t *signature,
    size_t signature_capacity,
    size_t *signature_length)
{
    const mldsa_params *params = mldsa_params_get(parameter_set);
    uint8_t rhoprime[64];
    uint8_t mu[64];
    uint8_t challenge_seed[64];
    uint8_t packed_w1[192];
    const uint8_t *rho;
    const uint8_t *key;
    const uint8_t *tr;
    mldsa_poly s1[7];
    mldsa_poly y[7];
    mldsa_poly w[8];
    mldsa_poly hints[8];
    mldsa_poly challenge;
    mldsa_poly temp;
    mldsa_poly low;
    mldsa_shake_ctx hash_ctx;
    size_t offset;
    size_t i;
    size_t j;
    size_t packed_length;
    uint32_t attempt;
    uint32_t max_attempts;

    if (!params || !secret_key || (!message && message_length) || (!context && context_length) ||
        !randomness || !signature || !signature_length || context_length > 255)
        return MLDSA_ERROR_INVALID_ARGUMENT;
    *signature_length = 0;
    if (secret_key_length != params->secret_key_bytes)
        return MLDSA_ERROR_INVALID_KEY;
    if (signature_capacity < params->signature_bytes)
        return MLDSA_ERROR_BUFFER_TOO_SMALL;

    rho = secret_key;
    key = secret_key + 32;
    tr = secret_key + 64;
    mldsa_unpack_secret(s1, secret_key, params);
    for (i = 0; i < params->l; ++i)
        for (j = 0; j < MLDSA_N; ++j)
            if (s1[i].coeffs[j] < -(int32_t)params->eta || s1[i].coeffs[j] > params->eta)
                goto invalid_key;
    if (!mldsa_secret_valid(secret_key, params, s1))
        goto invalid_key;

    mldsa_hash_mu(mu, tr, context, context_length, message, message_length);
    mldsa_shake256_init(&hash_ctx);
    mldsa_shake_absorb(&hash_ctx, key, 32);
    mldsa_shake_absorb(&hash_ctx, randomness, 32);
    mldsa_shake_absorb(&hash_ctx, mu, sizeof(mu));
    mldsa_shake_finalize(&hash_ctx);
    mldsa_shake_squeeze(&hash_ctx, rhoprime, sizeof(rhoprime));
    mldsa_shake_clear(&hash_ctx);

    max_attempts = 65536U / params->l;
    for (attempt = 0; attempt < max_attempts; ++attempt) {
        for (i = 0; i < params->l; ++i)
            mldsa_sample_gamma1(&y[i], rhoprime, (uint16_t)(attempt * params->l + i), params);

        mldsa_matrix_vector(w, rho, y, params);
        for (i = 0; i < params->k; ++i)
            mldsa_poly_decompose(&hints[i], &w[i], &w[i], params);

        mldsa_shake256_init(&hash_ctx);
        mldsa_shake_absorb(&hash_ctx, mu, sizeof(mu));
        for (i = 0; i < params->k; ++i) {
            size_t packed_w1_length = params->gamma2 == 95232 ? 192 : 128;
            mldsa_poly_pack_w1(packed_w1, &hints[i], params);
            mldsa_shake_absorb(&hash_ctx, packed_w1, packed_w1_length);
        }
        mldsa_shake_finalize(&hash_ctx);
        mldsa_shake_squeeze(&hash_ctx, challenge_seed, params->ctilde_bytes);
        mldsa_shake_clear(&hash_ctx);
        mldsa_sample_in_ball(&challenge, challenge_seed, params);
        mldsa_poly_reduce(&challenge);
        mldsa_poly_ntt(&challenge);

        for (i = 0; i < params->l; ++i) {
            mldsa_poly_mul_ntt_left(&temp, &challenge, &s1[i]);
            mldsa_poly_add(&y[i], &y[i], &temp);
            mldsa_poly_center(&y[i]);
        }
        if (mldsa_norm_vector(y, params->l, params->gamma1 - params->beta))
            continue;

        for (i = 0; i < params->k; ++i) {
            size_t s2_offset = 128 + (params->l + i) * mldsa_poly_eta_bytes(params);
            mldsa_poly_unpack_eta(&low, secret_key + s2_offset, params);
            mldsa_poly_mul_ntt_left(&temp, &challenge, &low);
            mldsa_poly_sub(&w[i], &w[i], &temp);
            mldsa_poly_center(&w[i]);
        }
        if (mldsa_norm_vector(w, params->k, params->gamma2 - params->beta))
            continue;

        for (i = 0; i < params->k; ++i) {
            size_t t0_offset = 128 +
                (params->l + params->k) * mldsa_poly_eta_bytes(params) + i * 416;
            mldsa_poly_unpack_t0(&low, secret_key + t0_offset);
            mldsa_poly_mul_ntt_left(&temp, &challenge, &low);
            if (mldsa_poly_chknorm(&temp, params->gamma2))
                break;
            mldsa_poly_add(&low, &w[i], &temp);
            mldsa_poly_center(&low);
            mldsa_poly_make_hint(&hints[i], &low, &hints[i], params);
        }
        if (i != params->k)
            continue;

        packed_length = 0;
        for (i = 0; i < params->k; ++i)
            for (j = 0; j < MLDSA_N; ++j)
                packed_length += hints[i].coeffs[j] != 0;
        if (packed_length > params->omega)
            continue;

        memcpy(signature, challenge_seed, params->ctilde_bytes);
        offset = params->ctilde_bytes;
        for (i = 0; i < params->l; ++i) {
            mldsa_poly_pack_z(signature + offset, &y[i], params);
            offset += mldsa_poly_z_bytes(params);
        }
        mldsa_pack_hint(signature + offset, hints, params);
        *signature_length = params->signature_bytes;
        mldsa_secure_zero(rhoprime, sizeof(rhoprime));
        mldsa_secure_zero(mu, sizeof(mu));
        mldsa_secure_zero(challenge_seed, sizeof(challenge_seed));
        mldsa_secure_zero(s1, sizeof(s1));
        mldsa_secure_zero(y, sizeof(y));
        mldsa_secure_zero(w, sizeof(w));
        mldsa_secure_zero(hints, sizeof(hints));
        mldsa_secure_zero(&challenge, sizeof(challenge));
        mldsa_secure_zero(&temp, sizeof(temp));
        mldsa_secure_zero(&low, sizeof(low));
        mldsa_secure_zero(packed_w1, sizeof(packed_w1));
        return MLDSA_OK;
    }

    mldsa_secure_zero(rhoprime, sizeof(rhoprime));
    mldsa_secure_zero(mu, sizeof(mu));
    mldsa_secure_zero(challenge_seed, sizeof(challenge_seed));
    mldsa_secure_zero(s1, sizeof(s1));
    mldsa_secure_zero(y, sizeof(y));
    mldsa_secure_zero(w, sizeof(w));
    mldsa_secure_zero(hints, sizeof(hints));
    mldsa_secure_zero(&challenge, sizeof(challenge));
    mldsa_secure_zero(&temp, sizeof(temp));
    mldsa_secure_zero(&low, sizeof(low));
    mldsa_secure_zero(packed_w1, sizeof(packed_w1));
    return MLDSA_ERROR_RETRY_LIMIT;

invalid_key:
    mldsa_secure_zero(s1, sizeof(s1));
    return MLDSA_ERROR_INVALID_KEY;
}

mldsa_status mldsa_verify(
    unsigned int parameter_set,
    const uint8_t *public_key,
    size_t public_key_length,
    const uint8_t *message,
    size_t message_length,
    const uint8_t *context,
    size_t context_length,
    const uint8_t *signature,
    size_t signature_length)
{
    const mldsa_params *params = mldsa_params_get(parameter_set);
    uint8_t tr[64];
    uint8_t mu[64];
    uint8_t hash_input[64 + 8 * 192];
    uint8_t challenge_seed[64];
    mldsa_poly z[7];
    mldsa_poly t1[8];
    mldsa_poly hints[8];
    mldsa_poly w[8];
    mldsa_poly challenge;
    mldsa_poly product;
    size_t offset;
    size_t i;
    mldsa_status status = MLDSA_ERROR_INVALID_SIGNATURE;

    if (!params || !public_key || (!message && message_length) || (!context && context_length) ||
        !signature || context_length > 255)
        return MLDSA_ERROR_INVALID_ARGUMENT;
    if (public_key_length != params->public_key_bytes || signature_length != params->signature_bytes)
        return MLDSA_ERROR_INVALID_SIGNATURE;

    offset = params->ctilde_bytes;
    for (i = 0; i < params->l; ++i) {
        mldsa_poly_unpack_z(&z[i], signature + offset, params);
        offset += mldsa_poly_z_bytes(params);
    }
    if (mldsa_norm_vector(z, params->l, params->gamma1 - params->beta))
        goto cleanup;
    if (!mldsa_unpack_hint(hints, signature + offset, params))
        goto cleanup;

    for (i = 0; i < params->k; ++i) {
        mldsa_poly_unpack_t1(&t1[i], public_key + 32 + i * 320);
    }
    mldsa_hash(tr, sizeof(tr), public_key, public_key_length);
    mldsa_hash_mu(mu, tr, context, context_length, message, message_length);
    mldsa_sample_in_ball(&challenge, signature, params);
    mldsa_poly_reduce(&challenge);
    mldsa_poly_ntt(&challenge);
    mldsa_matrix_vector(w, public_key, z, params);

    for (i = 0; i < params->k; ++i) {
        size_t j;
        for (j = 0; j < MLDSA_N; ++j)
            t1[i].coeffs[j] = mldsa_freeze((int64_t)t1[i].coeffs[j] << 13);
        mldsa_poly_mul_ntt_left(&product, &challenge, &t1[i]);
        mldsa_poly_sub(&w[i], &w[i], &product);
        mldsa_poly_use_hint(&t1[i], &w[i], &hints[i], params);
        mldsa_poly_pack_w1(hash_input + 64 + i * (params->gamma2 == 95232 ? 192 : 128), &t1[i], params);
    }

    memcpy(hash_input, mu, 64);
    offset = 64 + params->k * (params->gamma2 == 95232 ? 192 : 128);
    mldsa_hash(challenge_seed, params->ctilde_bytes, hash_input, offset);
    if (mldsa_equal(challenge_seed, signature, params->ctilde_bytes))
        status = MLDSA_OK;

cleanup:
    mldsa_secure_zero(tr, sizeof(tr));
    mldsa_secure_zero(mu, sizeof(mu));
    mldsa_secure_zero(hash_input, sizeof(hash_input));
    mldsa_secure_zero(challenge_seed, sizeof(challenge_seed));
    mldsa_secure_zero(z, sizeof(z));
    mldsa_secure_zero(t1, sizeof(t1));
    mldsa_secure_zero(hints, sizeof(hints));
    mldsa_secure_zero(w, sizeof(w));
    mldsa_secure_zero(&challenge, sizeof(challenge));
    mldsa_secure_zero(&product, sizeof(product));
    return status;
}
