# Top-level build: RSU client + server + decryption authority.
#
#   cmake -S . -B ~/roadside-build/all -DHHE_FRAMEWORK_DIR=$HOME/hhe-eval/hybrid-HE-framework
#   cmake --build ~/roadside-build/all -j
#   ctest --test-dir ~/roadside-build/all
#
# The Raspberry Pi only needs the RSU client: build rsu/cpp on its own there
# (no SEAL needed). Everything with HE in it needs the framework's pinned
# SEAL 3.7 build (D2).
cmake_minimum_required(VERSION 3.16)
project(roadside_he C CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE Release)
endif()

enable_testing()
add_subdirectory(rsu/cpp)

find_package(SEAL 3.7 REQUIRED PATHS ${HHE_FRAMEWORK_DIR}/thirdparty/SEAL/build/cmake NO_DEFAULT_PATH)
find_package(Threads REQUIRED)

add_subdirectory(server/cpp)
add_subdirectory(authority/cpp)
