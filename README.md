libmldsa
========

![Dependencies: None](https://img.shields.io/badge/dependencies-none-success)

A dependency-free C99 implementation of FIPS 204 ML-DSA for embedded and
general-purpose applications.

Features:
* ML-DSA-44, ML-DSA-65, and ML-DSA-87 key generation, signing, and verification.
* FIPS 204 public-key, secret-key, and signature encodings.
* No third-party runtime dependencies.
* No dynamic heap allocation.
* Caller-controlled key-generation seed and signing randomness.
* CMake build with tests for SHAKE, polynomial operations, encodings, and
  deterministic end-to-end vectors.

Implementation details
----------------------

* General
  * Written in ISO C99; no architecture-specific assembly or SIMD requirement.
  * Operations use caller-provided buffers.
  * Entropy acquisition is left to the application.
* Modular arithmetic
  * Uses the pseudo-Mersenne structure of the ML-DSA modulus:
    `q = 2^23 - 2^13 + 1`, so `2^23 = 8191 (mod q)`.
  * Reduces NTT-path products with three high-bit folds and a masked final
    correction, avoiding general remainder operations in these hot paths.
* Polynomial transforms
  * Reuses the challenge polynomial's NTT representation across the multiple
    products required by signing and verification.
* Sampling and hashing
  * Samples uniform and eta coefficients from batched SHAKE output, reducing
    per-candidate squeeze-call overhead.
  * Streams signing hash inputs as rows are packed rather than building a
    concatenated temporary message.
* Memory
  * Packs W1 rows through one 192-byte temporary buffer.
  * Signing uses roughly 40 KiB of stack at peak on the tested GCC 64-bit
    build, including nested calls. Actual usage varies with compiler and
    optimization settings; check the target's stack budget.
* Security scope
  * No general side-channel-resistance or independent-certification claim is
    made. Assess the implementation for the target platform and threat model.

Building with CMake
-------------------

The project requires CMake 3.16 or later and an ISO C99 compiler.

    $ cmake -S . -B build
    $ cmake --build build
    $ ctest --test-dir build --output-on-failure

To omit test executables, configure with `-DMLDSA_BUILD_TESTS=OFF`.

API and usage
-------------

Include `libmldsa.h` from `include/`. Parameter-set identifiers are `44`, `65`,
and `87`. Size functions return the corresponding FIPS 204 encoding size, or
zero for an unsupported identifier.

`mldsa_keygen` takes a caller-provided 32-byte seed. `mldsa_sign` takes a
caller-provided 32-byte randomness value; use fresh output from a
cryptographically secure random source and do not reuse it. The library does
not select or implement an entropy source.

Signing and verification accept an optional context of at most 255 bytes. Pass
`NULL` for an empty message or context; otherwise provide valid buffers.
Operations write to caller-provided output buffers, whose capacities must meet
the corresponding size requirements. Status is returned as `mldsa_status`;
verification reports `MLDSA_ERROR_INVALID_SIGNATURE` for malformed or
non-verifying signatures.
