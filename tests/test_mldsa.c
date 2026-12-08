#include <string.h>
#include <stdio.h>

#include "libmldsa.h"

static int test_parameter_set(unsigned int parameter_set)
{
    uint8_t seed[32];
    uint8_t randomness[32];
    uint8_t public_key[2592];
    uint8_t secret_key[4896];
    uint8_t signature[4627];
    uint8_t context[3] = {0, 1, 2};
    uint8_t message[5] = {5, 4, 3, 2, 1};
    size_t public_key_length = mldsa_public_key_size(parameter_set);
    size_t secret_key_length = mldsa_secret_key_size(parameter_set);
    size_t signature_length = 0;
    size_t i;

    for (i = 0; i < sizeof(seed); ++i) {
        seed[i] = (uint8_t)i;
        randomness[i] = (uint8_t)(255 - i);
    }

    if (mldsa_keygen(parameter_set, seed, public_key, sizeof(public_key),
            secret_key, sizeof(secret_key)) != MLDSA_OK)
        return 1;
    if (mldsa_sign(parameter_set, secret_key, secret_key_length, message, sizeof(message),
            context, sizeof(context), randomness, signature, sizeof(signature),
            &signature_length) != MLDSA_OK)
        return 2;
    if (signature_length != mldsa_signature_size(parameter_set))
        return 3;
    if (parameter_set == 44) {
        FILE *file = fopen("/tmp/libmldsa_pk.bin", "wb");
        fwrite(public_key, 1, public_key_length, file);
        fclose(file);
        file = fopen("/tmp/libmldsa_sig.bin", "wb");
        fwrite(signature, 1, signature_length, file);
        fclose(file);
        file = fopen("/tmp/libmldsa_msg.bin", "wb");
        fwrite(message, 1, sizeof(message), file);
        fclose(file);
    }
    if (mldsa_verify(parameter_set, public_key, public_key_length, message, sizeof(message),
            context, sizeof(context), signature, signature_length) != MLDSA_OK)
        return 4;

    message[0] ^= 1;
    if (mldsa_verify(parameter_set, public_key, public_key_length, message, sizeof(message),
            context, sizeof(context), signature, signature_length) != MLDSA_ERROR_INVALID_SIGNATURE)
        return 5;
    message[0] ^= 1;
    context[0] ^= 1;
    if (mldsa_verify(parameter_set, public_key, public_key_length, message, sizeof(message),
            context, sizeof(context), signature, signature_length) != MLDSA_ERROR_INVALID_SIGNATURE)
        return 6;

    signature[signature_length - 1] ^= 1;
    if (mldsa_verify(parameter_set, public_key, public_key_length, message, sizeof(message),
            context, sizeof(context), signature, signature_length) != MLDSA_ERROR_INVALID_SIGNATURE)
        return 7;

    memset(secret_key, 0, secret_key_length);
    if (mldsa_sign(parameter_set, secret_key, secret_key_length, message, sizeof(message),
            context, sizeof(context), randomness, signature, sizeof(signature),
            &signature_length) != MLDSA_ERROR_INVALID_KEY)
        return 8;

    return 0;
}

int main(void)
{
    int result = test_parameter_set(44);
    if (result)
        return 10 + result;
    result = test_parameter_set(65);
    if (result)
        return 20 + result;
    result = test_parameter_set(87);
    return result ? 30 + result : 0;
}
