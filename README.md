# libmldsa

libmldsa is intended to be a dependency-free, embeddable, efficient C library
implementing FIPS 204 ML-DSA for Bitcoin and other constrained environments.

## Status

The library currently provides its internal Keccak-f[1600] and streaming
SHAKE128/SHAKE256 foundation. ML-DSA operations are not implemented yet.

## Build and test

Targets ISO C99 and requires CMake 3.16 or later. The library has no external
dependencies.

```sh
cmake -S . -B build
cmake --build build
ctest --test-dir build --output-on-failure
```

Set `-DMLDSA_BUILD_TESTS=OFF` to omit the test executable.

## Public header

Include `libmldsa.h` from the `include/` directory. The initial API only
exposes the library version; cryptographic APIs will be added alongside their
implementations.
