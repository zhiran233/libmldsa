#include <stdint.h>

#include "internal.h"

static int test_ntt_roundtrip(void)
{
    mldsa_poly poly;
    size_t i;

    for (i = 0; i < MLDSA_N; ++i)
        poly.coeffs[i] = (int32_t)((i * 193 + i * i * 7) % MLDSA_Q);

    mldsa_poly_ntt(&poly);
    mldsa_poly_invntt(&poly);

    for (i = 0; i < MLDSA_N; ++i)
        if (poly.coeffs[i] != (int32_t)((i * 193 + i * i * 7) % MLDSA_Q))
            return 1;

    return 0;
}

static int test_negacyclic_product(void)
{
    mldsa_poly left;
    mldsa_poly right;
    mldsa_poly product;
    int64_t expected[MLDSA_N] = {0};
    size_t i;
    size_t j;
    size_t index;

    for (i = 0; i < MLDSA_N; ++i) {
        left.coeffs[i] = (int32_t)(i % 7);
        right.coeffs[i] = (int32_t)(i % 5);
    }

    for (i = 0; i < MLDSA_N; ++i)
        for (j = 0; j < MLDSA_N; ++j) {
            index = i + j;
            if (index >= MLDSA_N)
                expected[index - MLDSA_N] -= (int64_t)left.coeffs[i] * right.coeffs[j];
            else
                expected[index] += (int64_t)left.coeffs[i] * right.coeffs[j];
        }

    mldsa_poly_ntt(&left);
    mldsa_poly_ntt(&right);
    mldsa_poly_pointwise(&product, &left, &right);
    mldsa_poly_invntt(&product);

    for (i = 0; i < MLDSA_N; ++i)
        if (product.coeffs[i] != mldsa_freeze(expected[i]))
            return 1;

    return 0;
}

static int test_random_negacyclic_product(void)
{
    mldsa_poly left;
    mldsa_poly right;
    mldsa_poly product;
    uint32_t state = 0x6d2b79f5;
    int64_t expected[MLDSA_N] = {0};
    size_t i;
    size_t j;
    size_t index;

    for (i = 0; i < MLDSA_N; ++i) {
        state ^= state << 13;
        state ^= state >> 17;
        state ^= state << 5;
        left.coeffs[i] = (int32_t)(state % MLDSA_Q);
        state ^= state << 13;
        state ^= state >> 17;
        state ^= state << 5;
        right.coeffs[i] = (int32_t)(state % MLDSA_Q);
    }

    for (i = 0; i < MLDSA_N; ++i)
        for (j = 0; j < MLDSA_N; ++j) {
            index = i + j;
            expected[index & 255] += (index < MLDSA_N ? 1 : -1) *
                (int64_t)left.coeffs[i] * right.coeffs[j];
        }

    mldsa_poly_mul(&product, &left, &right);
    for (i = 0; i < MLDSA_N; ++i)
        if (product.coeffs[i] != mldsa_freeze(expected[i]))
            return 1;

    return 0;
}

static int test_pointwise_product_boundary(void)
{
    mldsa_poly left;
    mldsa_poly right;
    mldsa_poly product;
    uint32_t state = 0x243f6a88;
    size_t i;

    for (i = 0; i < MLDSA_N; ++i) {
        state ^= state << 13;
        state ^= state >> 17;
        state ^= state << 5;
        left.coeffs[i] = (int32_t)(state % MLDSA_Q);
        state ^= state << 13;
        state ^= state >> 17;
        state ^= state << 5;
        right.coeffs[i] = (int32_t)(state % MLDSA_Q);
    }

    mldsa_poly_pointwise(&product, &left, &right);

    for (i = 0; i < MLDSA_N; ++i)
        if (product.coeffs[i] != mldsa_freeze((int64_t)left.coeffs[i] * right.coeffs[i]))
            return 1;

    for (i = 0; i < MLDSA_N; ++i) {
        left.coeffs[i] = MLDSA_Q - 1;
        right.coeffs[i] = MLDSA_Q - 1;
    }
    mldsa_poly_pointwise(&product, &left, &right);
    for (i = 0; i < MLDSA_N; ++i)
        if (product.coeffs[i] != 1)
            return 2;

    return 0;
}

static int test_pretransformed_left_product(void)
{
    mldsa_poly left;
    mldsa_poly left_ntt;
    mldsa_poly right;
    mldsa_poly expected;
    mldsa_poly actual;
    uint32_t state = 0x9e3779b9;
    size_t i;

    for (i = 0; i < MLDSA_N; ++i) {
        state ^= state << 13;
        state ^= state >> 17;
        state ^= state << 5;
        left.coeffs[i] = (int32_t)(state % 3) - 1;
        state ^= state << 13;
        state ^= state >> 17;
        state ^= state << 5;
        right.coeffs[i] = (int32_t)(state % MLDSA_Q);
    }

    mldsa_poly_mul(&expected, &left, &right);
    left_ntt = left;
    mldsa_poly_reduce(&left_ntt);
    mldsa_poly_ntt(&left_ntt);
    mldsa_poly_mul_ntt_left(&actual, &left_ntt, &right);

    for (i = 0; i < MLDSA_N; ++i)
        if (actual.coeffs[i] != expected.coeffs[i])
            return 1;

    return 0;
}

static int test_parameter_sets(void)
{
    const mldsa_params *p44 = mldsa_params_get(44);
    const mldsa_params *p65 = mldsa_params_get(65);
    const mldsa_params *p87 = mldsa_params_get(87);

    return !p44 || !p65 || !p87 ||
        p44->public_key_bytes != 1312 || p44->secret_key_bytes != 2560 || p44->signature_bytes != 2420 ||
        p65->public_key_bytes != 1952 || p65->secret_key_bytes != 4032 || p65->signature_bytes != 3309 ||
        p87->public_key_bytes != 2592 || p87->secret_key_bytes != 4896 || p87->signature_bytes != 4627 ||
        mldsa_params_get(0) != NULL;
}

int main(void)
{
    if (test_ntt_roundtrip())
        return 1;
    if (test_negacyclic_product())
        return 2;
    if (test_random_negacyclic_product())
        return 3;
    if (test_pointwise_product_boundary())
        return 4;
    if (test_pretransformed_left_product())
        return 5;
    return test_parameter_sets() ? 6 : 0;
}
