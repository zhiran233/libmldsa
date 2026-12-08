#ifndef MLDSA_INTERNAL_H
#define MLDSA_INTERNAL_H

#include <stddef.h>
#include <stdint.h>

#define MLDSA_N 256
#define MLDSA_Q 8380417

typedef struct {
    uint8_t id;
    uint8_t k;
    uint8_t l;
    uint8_t eta;
    uint8_t tau;
    uint8_t ctilde_bytes;
    uint16_t beta;
    uint16_t omega;
    uint32_t gamma1;
    uint32_t gamma2;
    uint16_t public_key_bytes;
    uint16_t secret_key_bytes;
    uint16_t signature_bytes;
} mldsa_params;

typedef struct {
    int32_t coeffs[MLDSA_N];
} mldsa_poly;

typedef struct {
    uint64_t state[25];
    size_t rate;
    size_t position;
} mldsa_shake_ctx;

const mldsa_params *mldsa_params_get(unsigned int id);
int32_t mldsa_freeze(int64_t value);
size_t mldsa_poly_eta_bytes(const mldsa_params *params);
size_t mldsa_poly_z_bytes(const mldsa_params *params);
void mldsa_poly_pack_eta(uint8_t *output, const mldsa_poly *poly, const mldsa_params *params);
void mldsa_poly_unpack_eta(mldsa_poly *poly, const uint8_t *input, const mldsa_params *params);
void mldsa_poly_pack_t0(uint8_t *output, const mldsa_poly *poly);
void mldsa_poly_unpack_t0(mldsa_poly *poly, const uint8_t *input);
void mldsa_poly_pack_t1(uint8_t *output, const mldsa_poly *poly);
void mldsa_poly_unpack_t1(mldsa_poly *poly, const uint8_t *input);
void mldsa_poly_pack_z(uint8_t *output, const mldsa_poly *poly, const mldsa_params *params);
void mldsa_poly_unpack_z(mldsa_poly *poly, const uint8_t *input, const mldsa_params *params);
void mldsa_poly_pack_w1(uint8_t *output, const mldsa_poly *poly, const mldsa_params *params);
void mldsa_poly_unpack_w1(mldsa_poly *poly, const uint8_t *input, const mldsa_params *params);
void mldsa_poly_ntt(mldsa_poly *poly);
void mldsa_poly_invntt(mldsa_poly *poly);
void mldsa_poly_add(mldsa_poly *result, const mldsa_poly *left, const mldsa_poly *right);
void mldsa_poly_sub(mldsa_poly *result, const mldsa_poly *left, const mldsa_poly *right);
void mldsa_poly_pointwise(mldsa_poly *result, const mldsa_poly *left, const mldsa_poly *right);
void mldsa_secure_zero(void *data, size_t length);
void mldsa_shake_clear(mldsa_shake_ctx *ctx);
void mldsa_shake128_init(mldsa_shake_ctx *ctx);
void mldsa_shake256_init(mldsa_shake_ctx *ctx);
void mldsa_shake_absorb(mldsa_shake_ctx *ctx, const uint8_t *input, size_t length);
void mldsa_shake_finalize(mldsa_shake_ctx *ctx);
void mldsa_shake_squeeze(mldsa_shake_ctx *ctx, uint8_t *output, size_t length);

#endif
