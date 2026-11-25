cmake_minimum_required(VERSION 3.16)
project(roadside_rsu C CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE Release)
endif()

# Pinned IAIK hybrid-HE-framework checkout (D1, D9). Only the plain Pasta-3
# sources and the portable Keccak are compiled, so this also builds on the Pi
# (aarch64) without HElib/SEAL.
set(HHE_FRAMEWORK_DIR "$ENV{HOME}/hhe-eval/hybrid-HE-framework" CACHE PATH
    "IAIK hybrid-HE-framework checkout")
set(KECCAK_DIR ${HHE_FRAMEWORK_DIR}/util/keccak)
if(NOT EXISTS ${HHE_FRAMEWORK_DIR}/ciphers/pasta_3/plain/pasta_3_plain.cpp)
  message(FATAL_ERROR "Pasta sources not found; set -DHHE_FRAMEWORK_DIR=...")
endif()

add_library(pasta3_plain STATIC
  ${HHE_FRAMEWORK_DIR}/ciphers/pasta_3/plain/pasta_3_plain.cpp
  ${KECCAK_DIR}/KeccakSpongeWidth1600.c
  ${KECCAK_DIR}/KeccakHash.c
  ${KECCAK_DIR}/opt64/KeccakP-1600-opt64.c)
target_include_directories(pasta3_plain PUBLIC
  ${HHE_FRAMEWORK_DIR}/ciphers ${KECCAK_DIR} ${KECCAK_DIR}/opt64)

# libsodium: pkg-config if available, otherwise plain header/library search.
find_package(PkgConfig QUIET)
if(PKG_CONFIG_FOUND)
  pkg_check_modules(SODIUM QUIET IMPORTED_TARGET libsodium)
endif()
if(TARGET PkgConfig::SODIUM)
  set(SODIUM_LINK PkgConfig::SODIUM)
else()
  find_path(SODIUM_INCLUDE_DIR sodium.h)
  find_library(SODIUM_LIBRARY NAMES sodium)
  if(NOT SODIUM_INCLUDE_DIR OR NOT SODIUM_LIBRARY)
    message(FATAL_ERROR "libsodium not found: sudo apt install libsodium-dev")
  endif()
  add_library(sodium_lib UNKNOWN IMPORTED)
  set_target_properties(sodium_lib PROPERTIES IMPORTED_LOCATION ${SODIUM_LIBRARY}
                        INTERFACE_INCLUDE_DIRECTORIES ${SODIUM_INCLUDE_DIR})
  set(SODIUM_LINK sodium_lib)
endif()

add_library(roadside STATIC roadside.cpp)
target_link_libraries(roadside PUBLIC pasta3_plain ${SODIUM_LINK})
target_compile_options(roadside PRIVATE -Wall -Wextra)

foreach(tool rsu_keygen encrypt_record verify_batches test_roadside)
  add_executable(${tool} ${tool}.cpp)
  target_link_libraries(${tool} roadside)
  target_compile_options(${tool} PRIVATE -Wall -Wextra)
endforeach()

# Optional baseline (BFV directly on the RSU): only if SEAL is available, e.g.
# the framework's pinned SEAL 3.7. Not needed for the RSU client itself.
find_package(SEAL 3.7 QUIET PATHS ${HHE_FRAMEWORK_DIR}/thirdparty/SEAL/build/cmake NO_DEFAULT_PATH)
if(SEAL_FOUND)
  add_executable(rsu_bfv_bench rsu_bfv_bench.cpp)
  target_link_libraries(rsu_bfv_bench SEAL::seal)
  message(STATUS "SEAL ${SEAL_VERSION} found: building rsu_bfv_bench")
else()
  message(STATUS "SEAL not found: skipping rsu_bfv_bench")
endif()

enable_testing()
add_test(NAME test_roadside COMMAND test_roadside)
