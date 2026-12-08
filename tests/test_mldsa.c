#include <string.h>

#include "internal.h"
#include "libmldsa.h"

static const uint8_t seed44[32] = {
    0x34, 0xdd, 0xf7, 0xff, 0x0b, 0x09, 0x5d, 0x07,
    0x89, 0xee, 0x18, 0x1c, 0xe7, 0x59, 0x2b, 0x60,
    0xd3, 0xe4, 0xaa, 0x08, 0xc9, 0xd7, 0xcd, 0xbb,
    0x84, 0x12, 0x18, 0xf7, 0xe4, 0xe8, 0xb0, 0xb7
};

static const uint8_t seed65[32] = {
    0xa2, 0x04, 0x9a, 0x93, 0xb8, 0xdc, 0x41, 0x43,
    0x69, 0x58, 0x3e, 0x1e, 0xe3, 0x3f, 0x34, 0x52,
    0x8d, 0x13, 0x92, 0xc7, 0x38, 0xdd, 0x0a, 0x77,
    0x51, 0xa0, 0x1e, 0x98, 0xaf, 0x92, 0x0b, 0x2a
};

static const uint8_t seed87[32] = {
    0xf2, 0x83, 0x63, 0x93, 0x0d, 0x68, 0x91, 0xfd,
    0xe2, 0x72, 0x07, 0x24, 0x6d, 0x2e, 0xbd, 0x09,
    0x48, 0x6f, 0x04, 0xa0, 0xbe, 0xe3, 0xf7, 0xb2,
    0x5c, 0x6b, 0x2d, 0xce, 0xdb, 0xab, 0x16, 0x26
};

static const uint8_t expected_pk_hash[3][32] = {
    {0x00, 0xef, 0xb0, 0x27, 0x65, 0xa6, 0xa1, 0xd4, 0x64, 0xdf, 0xec, 0x9b, 0x9c, 0x38, 0x9f, 0x02, 0xf4, 0x15, 0x9a, 0x63, 0x03, 0x1c, 0xda, 0x53, 0xc0, 0xb0, 0x1d, 0x57, 0xd9, 0x15, 0x5e, 0x70},
    {0xe9, 0x60, 0x12, 0x75, 0xdf, 0x93, 0xb2, 0xd3, 0x80, 0x79, 0x52, 0x7c, 0xf0, 0x1a, 0xaa, 0xb5, 0xdf, 0x0e, 0x7d, 0x99, 0xc4, 0x30, 0x66, 0x9a, 0x85, 0x6a, 0x87, 0x8b, 0xd3, 0x1c, 0xea, 0x35},
    {0x36, 0x34, 0x3d, 0xed, 0x9e, 0x74, 0x87, 0x51, 0x83, 0x12, 0x6e, 0x67, 0xb1, 0x20, 0x18, 0xb3, 0xec, 0x15, 0xc2, 0xb3, 0xe9, 0x44, 0x3a, 0xa7, 0x61, 0xb5, 0xc1, 0xb2, 0x40, 0x9c, 0xee, 0xd5}
};

static const uint8_t expected_sk_hash[3][32] = {
    {0x73, 0xd5, 0xb5, 0xa6, 0xaa, 0x94, 0x10, 0xd7, 0x82, 0xaa, 0xdb, 0x6e, 0x25, 0x30, 0x46, 0x72, 0x22, 0x04, 0x03, 0xb9, 0x91, 0x6c, 0xa2, 0x38, 0xfb, 0x7c, 0x8c, 0xa4, 0x75, 0x56, 0x3b, 0xf8},
    {0x10, 0xda, 0x3f, 0xc3, 0x8b, 0x47, 0xe1, 0xf9, 0xd3, 0x11, 0xa1, 0xed, 0x5a, 0xfa, 0xac, 0xde, 0xb0, 0x07, 0xb1, 0x05, 0xfc, 0x0b, 0x7f, 0x5f, 0x43, 0xe4, 0xbf, 0x23, 0xd7, 0x23, 0xff, 0x2c},
    {0x38, 0xaf, 0x4f, 0x45, 0xb0, 0xb2, 0xfb, 0x2a, 0xf5, 0xdf, 0x0c, 0xc0, 0x4c, 0xdc, 0x70, 0xe3, 0x80, 0x89, 0xee, 0x0e, 0x90, 0x28, 0xb6, 0x9e, 0x3e, 0xa2, 0x1a, 0x47, 0x33, 0xc4, 0x75, 0x75}
};

static const uint8_t expected_sig_hash[3][32] = {
    {0xd5, 0xaa, 0x20, 0x35, 0xc5, 0x77, 0xab, 0x6e, 0x96, 0xe3, 0x7e, 0xf5, 0x93, 0x7e, 0x64, 0xf1, 0x8b, 0x5c, 0x70, 0xbf, 0x9e, 0xe4, 0xe0, 0xb6, 0x1f, 0xd1, 0x57, 0x3e, 0xeb, 0x15, 0x98, 0xc2},
    {0xb3, 0x2a, 0x2e, 0xea, 0xf1, 0xe3, 0x7b, 0xdb, 0xbf, 0xb3, 0xbd, 0x36, 0x22, 0x63, 0xfc, 0x53, 0xcd, 0xb7, 0xd1, 0x80, 0x55, 0x9d, 0x54, 0x7d, 0x07, 0x41, 0xdc, 0x30, 0xda, 0xce, 0xe0, 0xf9},
    {0xb9, 0x05, 0x47, 0xf0, 0x56, 0xb2, 0x4e, 0x8c, 0xd9, 0xe6, 0xc9, 0x8f, 0xfe, 0x6f, 0x56, 0x57, 0x2a, 0xe2, 0x50, 0xe4, 0x8f, 0x7a, 0x4c, 0x35, 0x9a, 0xa6, 0xba, 0x77, 0x9d, 0x6e, 0x5c, 0x3d}
};

static const uint8_t *const seeds[3] = {seed44, seed65, seed87};
static const unsigned int parameter_sets[3] = {44, 65, 87};

static int test_parameter_set(size_t index)
{
    unsigned int parameter_set = parameter_sets[index];
    uint8_t seed[32];
    uint8_t digest[32];
    uint8_t randomness[32] = {0};
    uint8_t public_key[2592];
    uint8_t secret_key[4896];
    uint8_t signature[4627];
    uint8_t context[3] = {0, 1, 2};
    uint8_t message[5] = {5, 4, 3, 2, 1};
    const mldsa_params *params = mldsa_params_get(parameter_set);
    size_t public_key_length = mldsa_public_key_size(parameter_set);
    size_t secret_key_length = mldsa_secret_key_size(parameter_set);
    size_t signature_length = 0;
    size_t hint_offset;
    uint8_t hint_end;

    memcpy(seed, seeds[index], sizeof(seed));

    if (mldsa_keygen(parameter_set, seed, public_key, public_key_length - 1,
            secret_key, secret_key_length) != MLDSA_ERROR_BUFFER_TOO_SMALL)
        return 1;
    if (mldsa_keygen(parameter_set, seed, public_key, sizeof(public_key),
            secret_key, sizeof(secret_key)) != MLDSA_OK)
        return 2;
    mldsa_hash(digest, sizeof(digest), public_key, public_key_length);
    if (memcmp(digest, expected_pk_hash[index], sizeof(digest)))
        return 3;
    mldsa_hash(digest, sizeof(digest), secret_key, secret_key_length);
    if (memcmp(digest, expected_sk_hash[index], sizeof(digest)))
        return 4;
    signature_length = 7;
    if (mldsa_sign(parameter_set, secret_key, secret_key_length, message, sizeof(message),
            NULL, 0, randomness, signature, mldsa_signature_size(parameter_set) - 1,
            &signature_length) != MLDSA_ERROR_BUFFER_TOO_SMALL || signature_length != 0)
        return 5;
    if (mldsa_sign(parameter_set, secret_key, secret_key_length, message, sizeof(message),
            NULL, 0, randomness, signature, sizeof(signature),
            &signature_length) != MLDSA_OK)
        return 6;
    if (signature_length != mldsa_signature_size(parameter_set))
        return 7;
    mldsa_hash(digest, sizeof(digest), signature, signature_length);
    if (memcmp(digest, expected_sig_hash[index], sizeof(digest)))
        return 8;
    if (mldsa_verify(parameter_set, public_key, public_key_length, message, sizeof(message),
            NULL, 0, signature, signature_length) != MLDSA_OK)
        return 9;
    if (mldsa_verify(parameter_set, public_key, public_key_length, message, sizeof(message),
            NULL, 0, signature, signature_length - 1) != MLDSA_ERROR_INVALID_SIGNATURE)
        return 10;

    message[0] ^= 1;
    if (mldsa_verify(parameter_set, public_key, public_key_length, message, sizeof(message),
            NULL, 0, signature, signature_length) != MLDSA_ERROR_INVALID_SIGNATURE)
        return 11;
    message[0] ^= 1;
    if (mldsa_sign(parameter_set, secret_key, secret_key_length, message, sizeof(message),
            context, sizeof(context), randomness, signature, sizeof(signature),
            &signature_length) != MLDSA_OK)
        return 12;
    if (mldsa_verify(parameter_set, public_key, public_key_length, message, sizeof(message),
            context, sizeof(context), signature, signature_length) != MLDSA_OK)
        return 13;
    hint_offset = params->ctilde_bytes + params->l * mldsa_poly_z_bytes(params);
    hint_end = signature[hint_offset + params->omega];
    signature[hint_offset + params->omega] = (uint8_t)(params->omega + 1);
    if (mldsa_verify(parameter_set, public_key, public_key_length, message, sizeof(message),
            context, sizeof(context), signature, signature_length) != MLDSA_ERROR_INVALID_SIGNATURE)
        return 14;
    signature[hint_offset + params->omega] = hint_end;
    context[0] ^= 1;
    if (mldsa_verify(parameter_set, public_key, public_key_length, message, sizeof(message),
            context, sizeof(context), signature, signature_length) != MLDSA_ERROR_INVALID_SIGNATURE)
        return 15;
    if (mldsa_sign(parameter_set, secret_key, secret_key_length, NULL, 0,
            NULL, 0, randomness, signature, sizeof(signature),
            &signature_length) != MLDSA_OK)
        return 16;
    if (mldsa_verify(parameter_set, public_key, public_key_length, NULL, 0,
            NULL, 0, signature, signature_length) != MLDSA_OK)
        return 17;

    signature[signature_length - 1] ^= 1;
    if (mldsa_verify(parameter_set, public_key, public_key_length, message, sizeof(message),
            context, sizeof(context), signature, signature_length) != MLDSA_ERROR_INVALID_SIGNATURE)
        return 18;

    memset(secret_key, 0, secret_key_length);
    if (mldsa_sign(parameter_set, secret_key, secret_key_length, message, sizeof(message),
            context, sizeof(context), randomness, signature, sizeof(signature),
            &signature_length) != MLDSA_ERROR_INVALID_KEY)
        return 19;
    if (mldsa_public_key_size(0) || mldsa_secret_key_size(0) || mldsa_signature_size(0))
        return 20;
    if (mldsa_keygen(0, seed, public_key, sizeof(public_key), secret_key, sizeof(secret_key)) !=
            MLDSA_ERROR_INVALID_ARGUMENT)
        return 21;
    if (mldsa_verify(parameter_set, public_key, public_key_length, message, sizeof(message),
            context, 256, signature, signature_length) != MLDSA_ERROR_INVALID_ARGUMENT)
        return 22;

    return 0;
}

int main(void)
{
    size_t i;
    int result;

    for (i = 0; i < 3; ++i) {
        result = test_parameter_set(i);
        if (result)
            return (int)(i + 1) * 16 + result;
    }

    return 0;
}
