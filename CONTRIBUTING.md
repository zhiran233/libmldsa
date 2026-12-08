# Contributing to libmldsa

## Scope

libmldsa is a dependency-free C99 implementation of ML-DSA as specified in
FIPS 204. It supports the ML-DSA-44, ML-DSA-65, and ML-DSA-87 parameter sets
and is intended for embedded and general-purpose applications.

libmldsa is not a general-purpose cryptography library. Contributions should
support its ML-DSA implementation and its goals of portability, a small
runtime footprint, and caller-controlled memory and entropy.

## Adding new functionality

The project welcomes contributions that fit within its scope. For substantial
new functionality or changes to cryptographic behavior, please explain the
motivation and intended use case in an issue or pull request before doing
significant implementation work.

Contributors are encouraged to include the following with proposed
cryptographic changes:

* **Specification:** Identify the relevant standard or other authoritative
  specification, and describe any design choices needed to implement it.
* **Security rationale:** Explain the security goals and how the change
  addresses them. Include relevant assumptions and limitations; do not imply
  that the implementation is constant-time, independently certified, or
  otherwise side-channel resistant without evidence.
* **Tests:** Add tests for the changed behavior, including applicable
  parameter sets, boundary conditions, and reference or known-answer vectors
  where available.

New functionality should preserve the project's portability and avoid
unnecessary runtime dependencies, heap allocation, and changes to the public
API. Public API changes should document their behavior, buffer requirements,
and error cases.

## Communication channels

Project communication takes place through GitHub issues and pull requests in
the [libmldsa repository](https://github.com/zhiran233/libmldsa). Use an issue
to discuss substantial proposals or report problems, and use a pull request
to submit changes for review.

## Contributor workflow and peer review

Keep pull requests focused and explain what changed, why it is needed, and how
it was tested. Separate unrelated formatting or refactoring from functional
changes where practical. Be prepared to revise a contribution in response to
review.

### Coding conventions

* Follow the surrounding code's style and write portable ISO C99.
* Preserve the library's dependency-free runtime and caller-provided-buffer
  design. Do not add heap allocation or acquire entropy inside the library
  without first discussing the change.
* Keep public API behavior and error handling explicit. Update the public
  header and relevant documentation when changing the API.
* Avoid unsupported security claims. Changes involving secret data should
  include a clear security rationale and appropriate tests.
* Keep changes small and reviewable; avoid mixing unrelated formatting,
  renames, or code movement with functional changes.

### Tests

Tests are built with CMake and run with CTest. Before submitting a pull
request, configure, build, and run the test suite:

    $ cmake -S . -B build -DMLDSA_BUILD_TESTS=ON
    $ cmake --build build --parallel 2
    $ ctest --test-dir build --output-on-failure

For changes involving memory safety or arithmetic, the sanitizer configuration
used by the project can also be run with Clang:

    $ cmake -S . -B build-sanitize \
        -DMLDSA_BUILD_TESTS=ON \
        -DCMAKE_BUILD_TYPE=Debug \
        -DCMAKE_C_COMPILER=clang \
        "-DCMAKE_C_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer -Wall -Wextra -Werror -pedantic" \
        "-DCMAKE_EXE_LINKER_FLAGS=-fsanitize=address,undefined"
    $ cmake --build build-sanitize --parallel 2
    $ ctest --test-dir build-sanitize --output-on-failure

The CI workflow also builds and tests the project on Linux, Windows, and
macOS. Contributions should pass the applicable tests and CI checks.
