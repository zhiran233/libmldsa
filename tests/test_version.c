#include <string.h>

#include "libmldsa.h"

int main(void)
{
    return strcmp(mldsa_version_string(), "0.1.0") != 0;
}
