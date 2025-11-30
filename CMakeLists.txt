cmake_minimum_required(VERSION 3.16)

project(TlsCryptoCore
    VERSION 0.1.0
    LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

find_package(OpenSSL REQUIRED)

# Библиотека с ядром HKDF-SHA256
add_library(HkdfSha256 STATIC
    Src/HkdfSha256.cpp
)

target_include_directories(HkdfSha256
    PUBLIC
        ${CMAKE_CURRENT_SOURCE_DIR}/Src
)

target_link_libraries(HkdfSha256
    PUBLIC
        OpenSSL::Crypto
)

# Демо: фрагмент key schedule TLS 1.3
add_executable(Tls13KeysDemo
    Src/Tls13KeysDemo.cpp
)

target_link_libraries(Tls13KeysDemo
    PRIVATE
        HkdfSha256
)

# Тесты
enable_testing()

add_executable(HkdfSha256Tests
    Tests/HkdfSha256Tests.cpp
)

target_link_libraries(HkdfSha256Tests
    PRIVATE
        HkdfSha256
)

add_test(
    NAME HkdfSha256Tests
    COMMAND HkdfSha256Tests
)

