#include "internal.h"

void mldsa_secure_zero(void *data, size_t length)
{
    volatile uint8_t *p = (volatile uint8_t *)data;

    while (length-- != 0)
        *p++ = 0;
}
