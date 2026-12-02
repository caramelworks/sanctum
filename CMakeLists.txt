cmake_minimum_required(VERSION 3.24)
project(caramel_sanctum VERSION 0.1.0 LANGUAGES CXX)
set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

find_package(Caramel CONFIG REQUIRED)
find_package(OpenSSL REQUIRED)

# Header-only library
add_library(caramel_sanctum INTERFACE)
target_include_directories(caramel_sanctum INTERFACE
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
    $<INSTALL_INTERFACE:include>
)
target_link_libraries(caramel_sanctum INTERFACE
    Caramel::caramel
    OpenSSL::Crypto
)
add_library(Caramel::sanctum ALIAS caramel_sanctum)

# Tests
include(CTest)
if(BUILD_TESTING)
    add_executable(sanctum_unit tests/sanctum.cpp)
    target_link_libraries(sanctum_unit PRIVATE caramel_sanctum)
    target_compile_options(sanctum_unit PRIVATE -Wall -Wextra -Wpedantic)
    add_test(NAME sanctum_unit COMMAND sanctum_unit)
endif()

# Install
install(TARGETS caramel_sanctum EXPORT CaramelSanctumTargets)
install(DIRECTORY include/ DESTINATION include)
install(EXPORT CaramelSanctumTargets
    NAMESPACE Caramel::
    DESTINATION lib/cmake/CaramelSanctum
)
