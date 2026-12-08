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

static const unsigned char mldsa_rotation_offsets[24] = {
    1, 3, 6, 10, 15, 21, 28, 36,
    45, 55, 2, 14, 27, 41, 56, 8,
    25, 43, 62, 18, 39, 61, 20, 44
};

static const unsigned char mldsa_permutation[24] = {
    10, 7, 11, 17, 18, 3, 5, 16,
    8, 21, 24, 4, 15, 23, 19, 13,
    12, 2, 20, 14, 22, 9, 6, 1
};

static uint64_t mldsa_rotate_left(uint64_t value, unsigned int shift)
{
    return (value << shift) | (value >> ((64 - shift) & 63));
}

static void mldsa_keccak_f1600(uint64_t state[25])
{
    uint64_t columns[5];
    uint64_t value;
    uint64_t displaced;
    size_t lane;
    unsigned int round;
    unsigned int i;
    unsigned int x;
    unsigned int y;

    for (round = 0; round < 24; ++round) {
        for (x = 0; x < 5; ++x)
            columns[x] = state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20];

        for (x = 0; x < 5; ++x) {
            value = columns[(x + 4) % 5] ^ mldsa_rotate_left(columns[(x + 1) % 5], 1);
            for (y = 0; y < 25; y += 5)
                state[x + y] ^= value;
        }

        value = state[1];
        for (i = 0; i < 24; ++i) {
            lane = mldsa_permutation[i];
            displaced = state[lane];
            state[lane] = mldsa_rotate_left(value, mldsa_rotation_offsets[i]);
            value = displaced;
        }

        for (y = 0; y < 25; y += 5) {
            for (x = 0; x < 5; ++x)
                columns[x] = state[y + x];
            for (x = 0; x < 5; ++x)
                state[y + x] = columns[x] ^ (~columns[(x + 1) % 5] & columns[(x + 2) % 5]);
        }

        state[0] ^= mldsa_round_constants[round];
    }
}

void mldsa_shake_clear(mldsa_shake_ctx *ctx)
{
    mldsa_secure_zero(ctx, sizeof(*ctx));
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

void mldsa_hash(uint8_t *output, size_t output_length, const uint8_t *input, size_t input_length)
{
    mldsa_shake_ctx ctx;

    mldsa_shake256_init(&ctx);
    mldsa_shake_absorb(&ctx, input, input_length);
    mldsa_shake_finalize(&ctx);
    mldsa_shake_squeeze(&ctx, output, output_length);
    mldsa_shake_clear(&ctx);
}
