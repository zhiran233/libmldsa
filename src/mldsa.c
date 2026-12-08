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
    uint8_t nonce[2];
    uint8_t bytes[3];
    uint32_t candidate;
    size_t count = 0;

    mldsa_shake128_init(&ctx);
    mldsa_shake_absorb(&ctx, rho, 32);
    mldsa_shake_absorb(&ctx, &column, 1);
    mldsa_shake_absorb(&ctx, &row, 1);
    mldsa_shake_finalize(&ctx);

    while (count < MLDSA_N) {
        mldsa_shake_squeeze(&ctx, bytes, sizeof(bytes));
        candidate = (uint32_t)bytes[0] | ((uint32_t)bytes[1] << 8) |
            (((uint32_t)bytes[2] & 0x7f) << 16);
        if (candidate < MLDSA_Q)
            poly->coeffs[count++] = (int32_t)candidate;
    }

    mldsa_shake_clear(&ctx);
}

static void mldsa_sample_eta(mldsa_poly *poly, const uint8_t seed[64], uint16_t nonce, const mldsa_params *params)
{
    mldsa_shake_ctx ctx;
    uint8_t byte;
    uint8_t value;
    uint8_t max = (uint8_t)(2 * params->eta);
    size_t count = 0;

    mldsa_shake256_init(&ctx);
    mldsa_shake_absorb(&ctx, seed, 64);
    mldsa_absorb_u16(&ctx, nonce);
    mldsa_shake_finalize(&ctx);

    while (count < MLDSA_N) {
        mldsa_shake_squeeze(&ctx, &byte, 1);
        value = byte & 15;
        if (value <= max)
            poly->coeffs[count++] = (int32_t)params->eta - value;
        value = byte >> 4;
        if (value <= max && count < MLDSA_N)
            poly->coeffs[count++] = (int32_t)params->eta - value;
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

static void mldsa_matrix_vector(
    mldsa_poly output[8],
    const uint8_t rho[32],
    const mldsa_poly vector[7],
    const mldsa_params *params)
{
    mldsa_poly matrix_poly;
    mldsa_poly product;
    mldsa_poly sum;
    mldsa_poly vector_ntt[7];
    size_t row;
    size_t column;

    for (column = 0; column < params->l; ++column) {
        vector_ntt[column] = vector[column];
        mldsa_poly_reduce(&vector_ntt[column]);
        mldsa_poly_ntt(&vector_ntt[column]);
    }

    for (row = 0; row < params->k; ++row) {
        memset(&sum, 0, sizeof(sum));
        for (column = 0; column < params->l; ++column) {
            mldsa_sample_uniform(&matrix_poly, rho, (uint8_t)row, (uint8_t)column);
            mldsa_poly_ntt(&matrix_poly);
            mldsa_poly_pointwise(&product, &matrix_poly, &vector_ntt[column]);
            mldsa_poly_add(&sum, &sum, &product);
        }
        mldsa_poly_invntt(&sum);
        output[row] = sum;
    }

    mldsa_secure_zero(&matrix_poly, sizeof(matrix_poly));
    mldsa_secure_zero(&product, sizeof(product));
    mldsa_secure_zero(&sum, sizeof(sum));
    mldsa_secure_zero(vector_ntt, sizeof(vector_ntt));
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
