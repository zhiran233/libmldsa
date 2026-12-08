cmake_minimum_required(VERSION 3.16)

project(libmldsa
    VERSION 0.1.0
    DESCRIPTION "A dependency-free, embeddable C implementation of FIPS 204 ML-DSA"
    LANGUAGES C
)

option(MLDSA_BUILD_TESTS "Build libmldsa tests" ON)

add_library(mldsa STATIC
    src/common.c
    src/libmldsa.c
    src/shake.c
)

add_library(libmldsa::mldsa ALIAS mldsa)

target_compile_features(mldsa PUBLIC c_std_99)
target_include_directories(mldsa
    PUBLIC
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
        $<INSTALL_INTERFACE:include>
)

if(MLDSA_BUILD_TESTS)
    enable_testing()

    add_executable(mldsa_test_version
        tests/test_version.c
    )
    target_link_libraries(mldsa_test_version PRIVATE libmldsa::mldsa)
    add_test(NAME mldsa.version COMMAND mldsa_test_version)

    add_executable(mldsa_test_shake
        tests/test_shake.c
    )
    target_include_directories(mldsa_test_shake PRIVATE src)
    target_link_libraries(mldsa_test_shake PRIVATE libmldsa::mldsa)
    add_test(NAME mldsa.shake COMMAND mldsa_test_shake)
endif()
