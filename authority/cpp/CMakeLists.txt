# Decryption authority tools. Built from the top-level CMakeLists.txt.
foreach(tool da_keygen decrypt_result)
  add_executable(${tool} ${tool}.cpp)
  target_link_libraries(${tool} roadside_he)
  target_compile_options(${tool} PRIVATE -Wall -Wextra)
endforeach()
