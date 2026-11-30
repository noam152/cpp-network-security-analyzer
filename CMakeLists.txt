cmake_minimum_required(VERSION 3.20)

project(NetworkSecurityAnalyzer
    VERSION 0.1.0
    LANGUAGES CXX
)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

add_executable(network_analyzer
    src/main.cpp
)

target_include_directories(network_analyzer PRIVATE include)

target_compile_options(network_analyzer PRIVATE
    -Wall
    -Wextra
    -Wpedantic
)