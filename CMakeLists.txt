// CMakeLists.txt
cmake_minimum_required(VERSION 3.10)
project(tls_tee_project C)

add_executable(tls_client ca/tls_ca.c)
add_executable(tls_server ca/tls_server.c)

target_link_libraries(tls_client teec)
target_link_libraries(tls_server teec)
