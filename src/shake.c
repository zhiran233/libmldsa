#include "internal.h"

static const uint64_t mldsa_round_constants[24] = {
    UINT64_C(0x0000000000000001), UINT64_C(0x0000000000008082),
    UINT64_C(0x800000000000808a), UINT64_C(0x8000000080008000),
    UINT64_C(0x000000000000808b), UINT64_C(0x0000000080000001),
    UINT64_C(0x8000000080008081), UINT64_C(0x8000000000008009),
    UINT64_C(0x000000000000008a), UINT64_C(0x0000000000000088),
    UINT64_C(0x0000000080008009), UINT64_C(0x000000008000000a),
    UINT64_C(0x000000008000808b), UINT64_C(0x800000000000008b),
    UINT64_C(0x8000000000008089), UINT64_C(0x8000000000008003),
    UINT64_C(0x8000000000008002), UINT64_C(0x8000000000000080),
    UINT64_C(0x000000000000800a), UINT64_C(0x800000008000000a),
    UINT64_C(0x8000000080008081), UINT64_C(0x8000000000008080),
    UINT64_C(0x0000000080000001), UINT64_C(0x8000000080008008)
};

static const unsigned char mldsa_rotation_offsets[25] = {
    0, 1, 62, 28, 27,
    36, 44, 6, 55, 20,
    3, 10, 43, 25, 39,
    41, 45, 15, 21, 8,
    18, 2, 61, 56, 14
};

static uint64_t mldsa_rotate_left(uint64_t value, unsigned int shift)
{
    return (value << shift) | (value >> (64 - shift));
}

static void mldsa_keccak_f1600(uint64_t state[25])
{
    uint64_t columns[5];
    uint64_t delta[5];
    uint64_t permuted[25];
    unsigned int round;
    unsigned int x;
    unsigned int y;

    for (round = 0; round < 24; ++round) {
        for (x = 0; x < 5; ++x)
            columns[x] = state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20];

        for (x = 0; x < 5; ++x)
            delta[x] = columns[(x + 4) % 5] ^ mldsa_rotate_left(columns[(x + 1) % 5], 1);

        for (y = 0; y < 5; ++y)
            for (x = 0; x < 5; ++x)
                state[x + 5 * y] ^= delta[x];

        for (y = 0; y < 5; ++y)
            for (x = 0; x < 5; ++x)
                permuted[y + 5 * ((2 * x + 3 * y) % 5)] =
                    mldsa_rotate_left(state[x + 5 * y], mldsa_rotation_offsets[x + 5 * y]);

        for (y = 0; y < 5; ++y)
            for (x = 0; x < 5; ++x)
                state[x + 5 * y] = permuted[x + 5 * y] ^
                    (~permuted[(x + 1) % 5 + 5 * y] & permuted[(x + 2) % 5 + 5 * y]);

        state[0] ^= mldsa_round_constants[round];
    }

    mldsa_secure_zero(columns, sizeof(columns));
    mldsa_secure_zero(delta, sizeof(delta));
    mldsa_secure_zero(permuted, sizeof(permuted));
}

void mldsa_shake128_init(mldsa_shake_ctx *ctx)
{
    mldsa_secure_zero(ctx, sizeof(*ctx));
    ctx->rate = 168;
}

void mldsa_shake256_init(mldsa_shake_ctx *ctx)
{
    mldsa_secure_zero(ctx, sizeof(*ctx));
    ctx->rate = 136;
}

void mldsa_shake_absorb(mldsa_shake_ctx *ctx, const uint8_t *input, size_t length)
{
    size_t lane;
    unsigned int shift;

    while (length-- != 0) {
        lane = ctx->position >> 3;
        shift = (unsigned int)(ctx->position & 7) * 8;
        ctx->state[lane] ^= (uint64_t)*input++ << shift;

        if (++ctx->position == ctx->rate) {
            mldsa_keccak_f1600(ctx->state);
            ctx->position = 0;
        }
    }
}

void mldsa_shake_finalize(mldsa_shake_ctx *ctx)
{
    size_t lane = ctx->position >> 3;
    unsigned int shift = (unsigned int)(ctx->position & 7) * 8;

    ctx->state[lane] ^= UINT64_C(0x1f) << shift;
    lane = (ctx->rate - 1) >> 3;
    shift = (unsigned int)((ctx->rate - 1) & 7) * 8;
    ctx->state[lane] ^= UINT64_C(0x80) << shift;
    mldsa_keccak_f1600(ctx->state);
    ctx->position = 0;
    ctx->squeezing = 1;
}

void mldsa_shake_squeeze(mldsa_shake_ctx *ctx, uint8_t *output, size_t length)
{
    size_t lane;
    unsigned int shift;

    while (length-- != 0) {
        if (ctx->position == ctx->rate) {
            mldsa_keccak_f1600(ctx->state);
            ctx->position = 0;
        }

        lane = ctx->position >> 3;
        shift = (unsigned int)(ctx->position & 7) * 8;
        *output++ = (uint8_t)(ctx->state[lane] >> shift);
        ++ctx->position;
    }
}
