#include <stdint.h>

#include "internal.h"

static int test_parameter_set(const mldsa_params *params)
{
    mldsa_poly input;
    mldsa_poly output;
    uint8_t encoded[640];
    size_t i;

    for (i = 0; i < MLDSA_N; ++i)
        input.coeffs[i] = (int32_t)((i * 17) % (2 * params->eta + 1)) - params->eta;
    mldsa_poly_pack_eta(encoded, &input, params);
    mldsa_poly_unpack_eta(&output, encoded, params);
    for (i = 0; i < MLDSA_N; ++i)
        if (input.coeffs[i] != output.coeffs[i])
            return 1;

    for (i = 0; i < MLDSA_N; ++i)
        input.coeffs[i] = (int32_t)((i * 7919) % (2 * params->gamma1));
    for (i = 0; i < MLDSA_N; ++i)
        input.coeffs[i] = (int32_t)params->gamma1 - input.coeffs[i];
    mldsa_poly_pack_z(encoded, &input, params);
    mldsa_poly_unpack_z(&output, encoded, params);
    for (i = 0; i < MLDSA_N; ++i)
        if (input.coeffs[i] != output.coeffs[i])
            return 2;

    for (i = 0; i < MLDSA_N; ++i)
        input.coeffs[i] = (int32_t)(i % 1024);
    mldsa_poly_pack_t1(encoded, &input);
    mldsa_poly_unpack_t1(&output, encoded);
    for (i = 0; i < MLDSA_N; ++i)
        if (input.coeffs[i] != output.coeffs[i])
            return 3;

    for (i = 0; i < MLDSA_N; ++i)
        input.coeffs[i] = (int32_t)(i % 8192) - 4095;
    mldsa_poly_pack_t0(encoded, &input);
    mldsa_poly_unpack_t0(&output, encoded);
    for (i = 0; i < MLDSA_N; ++i)
        if (input.coeffs[i] != output.coeffs[i])
            return 4;

    for (i = 0; i < MLDSA_N; ++i)
        input.coeffs[i] = (int32_t)(i % (params->gamma2 == 95232 ? 44 : 16));
    mldsa_poly_pack_w1(encoded, &input, params);
    mldsa_poly_unpack_w1(&output, encoded, params);
    for (i = 0; i < MLDSA_N; ++i)
        if (input.coeffs[i] != output.coeffs[i])
            return 5;

    return 0;
}

int main(void)
{
    return test_parameter_set(mldsa_params_get(44)) ||
        test_parameter_set(mldsa_params_get(65)) ||
        test_parameter_set(mldsa_params_get(87));
}
