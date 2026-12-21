# Minimal build glue: the HEP core as a static library and the
# behaviour tests, run with ctest.
cmake_minimum_required(VERSION 3.16)
project(hepconnector C)

set(CMAKE_C_STANDARD 99)

add_library(hepcore STATIC core_hep.c)
target_include_directories(hepcore PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})

add_executable(hep_gen_test tests/hep_gen_test.c)
target_link_libraries(hep_gen_test PRIVATE hepcore)

add_executable(hep_sock_test tests/hep_sock_test.c)
target_link_libraries(hep_sock_test PRIVATE hepcore)

if (CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(hepcore PRIVATE -Wall -Werror)
    target_compile_options(hep_gen_test PRIVATE -Wall -Werror)
    target_compile_options(hep_sock_test PRIVATE -Wall -Werror)
endif ()

enable_testing()
add_test(NAME hep_gen_test COMMAND hep_gen_test)
add_test(NAME hep_sock_test COMMAND hep_sock_test)
