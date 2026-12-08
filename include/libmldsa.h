#ifndef LIBMLDSA_H
#define LIBMLDSA_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define MLDSA_VERSION_MAJOR 0
#define MLDSA_VERSION_MINOR 1
#define MLDSA_VERSION_PATCH 0

typedef enum {
    MLDSA_OK = 0,
    MLDSA_ERROR_INVALID_ARGUMENT = -1,
    MLDSA_ERROR_BUFFER_TOO_SMALL = -2,
    MLDSA_ERROR_INVALID_KEY = -3,
    MLDSA_ERROR_INVALID_SIGNATURE = -4,
    MLDSA_ERROR_RETRY_LIMIT = -5
} mldsa_status;

const char *mldsa_version_string(void);
size_t mldsa_public_key_size(unsigned int parameter_set);
size_t mldsa_secret_key_size(unsigned int parameter_set);
size_t mldsa_signature_size(unsigned int parameter_set);
mldsa_status mldsa_keygen(
    unsigned int parameter_set,
    const uint8_t seed[32],
    uint8_t *public_key,
    size_t public_key_capacity,
    uint8_t *secret_key,
    size_t secret_key_capacity);
mldsa_status mldsa_sign(
    unsigned int parameter_set,
    const uint8_t *secret_key,
    size_t secret_key_length,
    const uint8_t *message,
    size_t message_length,
    const uint8_t *context,
    size_t context_length,
    const uint8_t randomness[32],
    uint8_t *signature,
    size_t signature_capacity,
    size_t *signature_length);
mldsa_status mldsa_verify(
    unsigned int parameter_set,
    const uint8_t *public_key,
    size_t public_key_length,
    const uint8_t *message,
    size_t message_length,
    const uint8_t *context,
    size_t context_length,
    const uint8_t *signature,
    size_t signature_length);

#ifdef __cplusplus
}
#endif

#endif
