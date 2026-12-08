#ifndef MLDSA_INTERNAL_H
#define MLDSA_INTERNAL_H

#include <stddef.h>
#include <stdint.h>

typedef struct {
    uint64_t state[25];
    size_t rate;
    size_t position;
} mldsa_shake_ctx;

void mldsa_secure_zero(void *data, size_t length);
void mldsa_shake_clear(mldsa_shake_ctx *ctx);
void mldsa_shake128_init(mldsa_shake_ctx *ctx);
void mldsa_shake256_init(mldsa_shake_ctx *ctx);
void mldsa_shake_absorb(mldsa_shake_ctx *ctx, const uint8_t *input, size_t length);
void mldsa_shake_finalize(mldsa_shake_ctx *ctx);
void mldsa_shake_squeeze(mldsa_shake_ctx *ctx, uint8_t *output, size_t length);

#endif
