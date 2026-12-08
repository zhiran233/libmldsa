#include "internal.h"

static void mldsa_pack_bits(uint8_t *output, const mldsa_poly *poly, unsigned int bits, int32_t offset, int negate)
{
    uint64_t accumulator = 0;
    unsigned int available = 0;
    uint64_t mask = (UINT64_C(1) << bits) - 1;
    size_t i;

    for (i = 0; i < MLDSA_N; ++i) {
        int32_t value = negate ? offset - poly->coeffs[i] : poly->coeffs[i] + offset;
        accumulator |= ((uint64_t)value & mask) << available;
        available += bits;
        while (available >= 8) {
            *output++ = (uint8_t)accumulator;
            accumulator >>= 8;
            available -= 8;
        }
    }
}

static void mldsa_unpack_bits(mldsa_poly *poly, const uint8_t *input, unsigned int bits, int32_t offset, int negate)
{
    uint64_t accumulator = 0;
    unsigned int available = 0;
    uint64_t mask = (UINT64_C(1) << bits) - 1;
    size_t i;

    for (i = 0; i < MLDSA_N; ++i) {
        while (available < bits) {
            accumulator |= (uint64_t)*input++ << available;
            available += 8;
        }
        poly->coeffs[i] = negate ? offset - (int32_t)(accumulator & mask) :
            (int32_t)(accumulator & mask) + offset;
        accumulator >>= bits;
        available -= bits;
    }
}

size_t mldsa_poly_eta_bytes(const mldsa_params *params)
{
    return params->eta == 2 ? 96 : 128;
}

size_t mldsa_poly_z_bytes(const mldsa_params *params)
{
    return params->gamma1 == 131072 ? 576 : 640;
}

void mldsa_poly_pack_eta(uint8_t *output, const mldsa_poly *poly, const mldsa_params *params)
{
    mldsa_pack_bits(output, poly, params->eta == 2 ? 3 : 4, params->eta, 1);
}

void mldsa_poly_unpack_eta(mldsa_poly *poly, const uint8_t *input, const mldsa_params *params)
{
    mldsa_unpack_bits(poly, input, params->eta == 2 ? 3 : 4, params->eta, 1);
}

void mldsa_poly_pack_t0(uint8_t *output, const mldsa_poly *poly)
{
    mldsa_pack_bits(output, poly, 13, 4096, 1);
}

void mldsa_poly_unpack_t0(mldsa_poly *poly, const uint8_t *input)
{
    mldsa_unpack_bits(poly, input, 13, 4096, 1);
}

void mldsa_poly_pack_t1(uint8_t *output, const mldsa_poly *poly)
{
    mldsa_pack_bits(output, poly, 10, 0, 0);
}

void mldsa_poly_unpack_t1(mldsa_poly *poly, const uint8_t *input)
{
    mldsa_unpack_bits(poly, input, 10, 0, 0);
}

void mldsa_poly_pack_z(uint8_t *output, const mldsa_poly *poly, const mldsa_params *params)
{
    mldsa_pack_bits(output, poly, params->gamma1 == 131072 ? 18 : 20, (int32_t)params->gamma1, 1);
}

void mldsa_poly_unpack_z(mldsa_poly *poly, const uint8_t *input, const mldsa_params *params)
{
    mldsa_unpack_bits(poly, input, params->gamma1 == 131072 ? 18 : 20, (int32_t)params->gamma1, 1);
}

void mldsa_poly_pack_w1(uint8_t *output, const mldsa_poly *poly, const mldsa_params *params)
{
    mldsa_pack_bits(output, poly, params->gamma2 == 95232 ? 6 : 4, 0, 0);
}

void mldsa_poly_unpack_w1(mldsa_poly *poly, const uint8_t *input, const mldsa_params *params)
{
    mldsa_unpack_bits(poly, input, params->gamma2 == 95232 ? 6 : 4, 0, 0);
}
