# Server HE path. Built from the top-level CMakeLists.txt (needs SEAL 3.7 and
# the RSU library for batch parsing and the plain Pasta-3 generator).
add_library(roadside_he STATIC he_common.cpp transcipher.cpp violation.cpp)
target_link_libraries(roadside_he PUBLIC SEAL::seal roadside)
target_compile_options(roadside_he PRIVATE -Wall -Wextra)

foreach(tool server_violation encrypt_pasta_key test_he)
  add_executable(${tool} ${tool}.cpp)
  target_link_libraries(${tool} roadside_he Threads::Threads)
  target_compile_options(${tool} PRIVATE -Wall -Wextra)
endforeach()

add_test(NAME test_he COMMAND test_he)
set_tests_properties(test_he PROPERTIES TIMEOUT 300)
