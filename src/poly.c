#include "internal.h"

static const uint32_t mldsa_zetas[MLDSA_N] = {
    1, 4808194, 3765607, 3761513, 5178923, 5496691, 5234739, 5178987,
    7778734, 3542485, 2682288, 2129892, 3764867, 7375178, 557458, 7159240,
    5010068, 4317364, 2663378, 6705802, 4855975, 7946292, 676590, 7044481,
    5152541, 1714295, 2453983, 1460718, 7737789, 4795319, 2815639, 2283733,
    3602218, 3182878, 2740543, 4793971, 5269599, 2101410, 3704823, 1159875,
    394148, 928749, 1095468, 4874037, 2071829, 4361428, 3241972, 2156050,
    3415069, 1759347, 7562881, 4805951, 3756790, 6444618, 6663429, 4430364,
    5483103, 3192354, 556856, 3870317, 2917338, 1853806, 3345963, 1858416,
    3073009, 1277625, 5744944, 3852015, 4183372, 5157610, 5258977, 8106357,
    2508980, 2028118, 1937570, 4564692, 2811291, 5396636, 7270901, 4158088,
    1528066, 482649, 1148858, 5418153, 7814814, 169688, 2462444, 5046034,
    4213992, 4892034, 1987814, 5183169, 1736313, 235407, 5130263, 3258457,
    5801164, 1787943, 5989328, 6125690, 3482206, 4197502, 7080401, 6018354,
    7062739, 2461387, 3035980, 621164, 3901472, 7153756, 2925816, 3374250,
    1356448, 5604662, 2683270, 5601629, 4912752, 2312838, 7727142, 7921254,
    348812, 8052569, 1011223, 6026202, 4561790, 6458164, 6143691, 1744507,
    1753, 6444997, 5720892, 6924527, 2660408, 6600190, 8321269, 2772600,
    1182243, 87208, 636927, 4415111, 4423672, 6084020, 5095502, 4663471,
    8352605, 822541, 1009365, 5926272, 6400920, 1596822, 4423473, 4620952,
    6695264, 4969849, 2678278, 4611469, 4829411, 635956, 8129971, 5925040,
    4234153, 6607829, 2192938, 6653329, 2387513, 4768667, 8111961, 5199961,
    3747250, 2296099, 1239911, 4541938, 3195676, 2642980, 1254190, 8368000,
    2998219, 141835, 8291116, 2513018, 7025525, 613238, 7070156, 6161950,
    7921677, 6458423, 4040196, 4908348, 2039144, 6500539, 7561656, 6201452,
    6757063, 2105286, 6006015, 6346610, 586241, 7200804, 527981, 5637006,
    6903432, 1994046, 2491325, 6987258, 507927, 7192532, 7655613, 6545891,
    5346675, 8041997, 2647994, 3009748, 5767564, 4148469, 749577, 4357667,
    3980599, 2569011, 6764887, 1723229, 1665318, 2028038, 1163598, 5011144,
    3994671, 8368538, 7009900, 3020393, 3363542, 214880, 545376, 7609976,
    3105558, 7277073, 508145, 7826699, 860144, 3430436, 140244, 6866265,
    6195333, 3123762, 2358373, 6187330, 5365997, 6663603, 2926054, 7987710,
    8077412, 3531229, 4405932, 4606686, 1900052, 7598542, 1054478, 7648983
};

int32_t mldsa_freeze(int64_t value)
{
    value %= MLDSA_Q;
    return (int32_t)(value < 0 ? value + MLDSA_Q : value);
}

static int32_t mldsa_reduce_product(uint64_t product)
{
    uint64_t value;

    value = (product & 0x7fffff) + (product >> 23) * 8191;
    value = (value & 0x7fffff) + (value >> 23) * 8191;
    value = (value & 0x7fffff) + (value >> 23) * 8191;
    value -= (uint64_t)MLDSA_Q & (UINT64_C(0) - (uint64_t)(value >= MLDSA_Q));
    return (int32_t)value;
}

void mldsa_poly_ntt(mldsa_poly *poly)
{
    size_t length;
    size_t start;
    size_t j;
    size_t k = 1;
    uint32_t zeta;
    int32_t product;
    int32_t value;

    for (length = 128; length != 0; length >>= 1) {
        for (start = 0; start < MLDSA_N; start += 2 * length) {
            zeta = mldsa_zetas[k++];
            for (j = start; j < start + length; ++j) {
                product = mldsa_reduce_product((uint64_t)zeta * (uint32_t)poly->coeffs[j + length]);
                value = poly->coeffs[j];
                poly->coeffs[j] = value + product;
                if (poly->coeffs[j] >= MLDSA_Q)
                    poly->coeffs[j] -= MLDSA_Q;
                poly->coeffs[j + length] = value - product;
                if (poly->coeffs[j + length] < 0)
                    poly->coeffs[j + length] += MLDSA_Q;
            }
        }
    }
}

void mldsa_poly_invntt(mldsa_poly *poly)
{
    size_t length;
    size_t start;
    size_t j;
    size_t k = MLDSA_N;
    uint32_t zeta;
    int32_t left;
    int32_t right;
    int32_t sum;

    for (length = 1; length < MLDSA_N; length <<= 1) {
        for (start = 0; start < MLDSA_N; start += 2 * length) {
            zeta = MLDSA_Q - mldsa_zetas[--k];
            for (j = start; j < start + length; ++j) {
                left = poly->coeffs[j];
                right = poly->coeffs[j + length];
                sum = left + right;
                if (sum >= MLDSA_Q)
                    sum -= MLDSA_Q;
                poly->coeffs[j] = sum;
                sum = left - right;
                sum += (int32_t)((0U - (uint32_t)(sum < 0)) & MLDSA_Q);
                poly->coeffs[j + length] = mldsa_reduce_product((uint64_t)zeta * (uint32_t)sum);
            }
        }
    }

    for (j = 0; j < MLDSA_N; ++j)
        poly->coeffs[j] = mldsa_reduce_product((uint64_t)poly->coeffs[j] * 8347681);
}

void mldsa_poly_add(mldsa_poly *result, const mldsa_poly *left, const mldsa_poly *right)
{
    size_t i;

    for (i = 0; i < MLDSA_N; ++i)
        result->coeffs[i] = mldsa_freeze((int64_t)left->coeffs[i] + right->coeffs[i]);
}

void mldsa_poly_sub(mldsa_poly *result, const mldsa_poly *left, const mldsa_poly *right)
{
    size_t i;

    for (i = 0; i < MLDSA_N; ++i)
        result->coeffs[i] = mldsa_freeze((int64_t)left->coeffs[i] - right->coeffs[i]);
}

void mldsa_poly_pointwise(mldsa_poly *result, const mldsa_poly *left, const mldsa_poly *right)
{
    size_t i;

    for (i = 0; i < MLDSA_N; ++i)
        result->coeffs[i] = mldsa_reduce_product(
            (uint64_t)(uint32_t)left->coeffs[i] * (uint32_t)right->coeffs[i]);
}

void mldsa_poly_reduce(mldsa_poly *poly)
{
    size_t i;

    for (i = 0; i < MLDSA_N; ++i)
        poly->coeffs[i] = mldsa_freeze(poly->coeffs[i]);
}

void mldsa_poly_caddq(mldsa_poly *poly)
{
    size_t i;

    for (i = 0; i < MLDSA_N; ++i)
        if (poly->coeffs[i] < 0)
            poly->coeffs[i] += MLDSA_Q;
}

void mldsa_poly_power2round(mldsa_poly *high, mldsa_poly *low, const mldsa_poly *input)
{
    size_t i;
    int32_t value;

    for (i = 0; i < MLDSA_N; ++i) {
        value = mldsa_freeze(input->coeffs[i]);
        high->coeffs[i] = (value + 4095) >> 13;
        low->coeffs[i] = value - (high->coeffs[i] << 13);
    }
}

void mldsa_poly_decompose(mldsa_poly *high, mldsa_poly *low, const mldsa_poly *input, const mldsa_params *params)
{
    size_t i;
    int32_t value;
    int32_t alpha = (int32_t)(2 * params->gamma2);
    int32_t maximum = params->gamma2 == 95232 ? 43 : 15;
    int32_t upper;

    for (i = 0; i < MLDSA_N; ++i) {
        value = mldsa_freeze(input->coeffs[i]);
        upper = (value + (int32_t)params->gamma2 - 1) / alpha;
        if (upper > maximum)
            upper = 0;
        high->coeffs[i] = upper;
        low->coeffs[i] = value - upper * alpha;
        if (low->coeffs[i] > (MLDSA_Q - 1) / 2)
            low->coeffs[i] -= MLDSA_Q;
    }
}

void mldsa_poly_make_hint(mldsa_poly *hint, const mldsa_poly *low, const mldsa_poly *high, const mldsa_params *params)
{
    size_t i;
    int32_t bound = (int32_t)params->gamma2;

    for (i = 0; i < MLDSA_N; ++i)
        hint->coeffs[i] = low->coeffs[i] > bound ||
            low->coeffs[i] < -bound ||
            (low->coeffs[i] == -bound && high->coeffs[i] != 0);
}

void mldsa_poly_use_hint(mldsa_poly *output, const mldsa_poly *input, const mldsa_poly *hint, const mldsa_params *params)
{
    mldsa_poly high;
    mldsa_poly low;
    size_t i;
    int32_t maximum = params->gamma2 == 95232 ? 43 : 15;

    mldsa_poly_decompose(&high, &low, input, params);
    for (i = 0; i < MLDSA_N; ++i) {
        if (!hint->coeffs[i]) {
            output->coeffs[i] = high.coeffs[i];
        } else if (low.coeffs[i] > 0) {
            output->coeffs[i] = high.coeffs[i] == maximum ? 0 : high.coeffs[i] + 1;
        } else {
            output->coeffs[i] = high.coeffs[i] == 0 ? maximum : high.coeffs[i] - 1;
        }
    }

    mldsa_secure_zero(&high, sizeof(high));
    mldsa_secure_zero(&low, sizeof(low));
}

int mldsa_poly_chknorm(const mldsa_poly *poly, uint32_t bound)
{
    size_t i;
    int32_t value;

    if (bound > (MLDSA_Q - 1) / 2)
        return 1;

    for (i = 0; i < MLDSA_N; ++i) {
        value = poly->coeffs[i];
        if (value > MLDSA_Q / 2)
            value -= MLDSA_Q;
        if (value < 0)
            value = -value;
        if ((uint32_t)value >= bound)
            return 1;
    }

    return 0;
}

void mldsa_poly_mul(mldsa_poly *result, const mldsa_poly *left, const mldsa_poly *right)
{
    mldsa_poly a = *left;
    mldsa_poly b = *right;

    mldsa_poly_reduce(&a);
    mldsa_poly_reduce(&b);
    mldsa_poly_ntt(&a);
    mldsa_poly_ntt(&b);
    mldsa_poly_pointwise(result, &a, &b);
    mldsa_poly_invntt(result);
    mldsa_secure_zero(&a, sizeof(a));
    mldsa_secure_zero(&b, sizeof(b));
}

void mldsa_poly_mul_ntt_left(mldsa_poly *result, const mldsa_poly *left_ntt, const mldsa_poly *right)
{
    mldsa_poly b = *right;

    mldsa_poly_reduce(&b);
    mldsa_poly_ntt(&b);
    mldsa_poly_pointwise(result, left_ntt, &b);
    mldsa_poly_invntt(result);
    mldsa_secure_zero(&b, sizeof(b));
}
