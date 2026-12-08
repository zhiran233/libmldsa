#include "internal.h"

static const mldsa_params mldsa_parameter_sets[] = {
    {44, 4, 4, 2, 39, 32, 78, 80, 131072, 95232, 1312, 2560, 2420},
    {65, 6, 5, 4, 49, 48, 196, 55, 524288, 261888, 1952, 4032, 3309},
    {87, 8, 7, 2, 60, 64, 120, 75, 524288, 261888, 2592, 4896, 4627}
};

const mldsa_params *mldsa_params_get(unsigned int id)
{
    size_t i;

    for (i = 0; i < sizeof(mldsa_parameter_sets) / sizeof(mldsa_parameter_sets[0]); ++i)
        if (mldsa_parameter_sets[i].id == id)
            return &mldsa_parameter_sets[i];

    return NULL;
}
