# libmldsa

libmldsa is intended to be a dependency-free, embeddable, efficient C library
implementing FIPS 204 ML-DSA for Bitcoin and other constrained environments.

## Build and test

Targets ISO C99 and requires CMake 3.16 or later. The library has no external
dependencies.

```sh
cmake -S . -B build
cmake --build build
ctest --test-dir build --output-on-failure
```

Set `-DMLDSA_BUILD_TESTS=OFF` to omit the test executable.

## API

Include `libmldsa.h` from `include/`. Parameter-set identifiers are `44`,
`65`, and `87`. The size functions return the FIPS 204 encoded sizes, or zero
for an unsupported identifier.

`mldsa_keygen` takes a caller-provided 32-byte seed. `mldsa_sign` takes a
caller-provided 32-byte randomness value; obtain it from a cryptographically
secure random generator and do not reuse it. The library intentionally does
not select or implement a platform entropy source. Pass `NULL` for an empty
message or context; otherwise provide valid buffers. Contexts are limited to
255 bytes. Signatures and keys use the FIPS 204 encodings.

Return values use `mldsa_status`; verification returns
`MLDSA_ERROR_INVALID_SIGNATURE` for malformed or non-verifying signatures.

Ensure the target has enough stack for the operations. On the tested GCC
64-bit build, signing uses roughly 40 KiB at peak, including nested calls;
actual usage depends on compiler and optimization settings.
