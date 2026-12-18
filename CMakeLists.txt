cmake_minimum_required(VERSION 3.20)

project(
    gateway_core
    VERSION 0.1.0
    DESCRIPTION "gateway core software"
    LANGUAGES CXX
)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

# Compile SPDLOG_DEBUG/TRACE call sites in, so per-poll/per-message detail can be
# switched on in the field with GATEWAY_CORE_LOG_LEVEL=debug without a rebuild.
# The runtime default stays "info" (see core/runtime_health.cpp).
add_compile_definitions(SPDLOG_ACTIVE_LEVEL=SPDLOG_LEVEL_TRACE)



add_subdirectory(third_party/spdlog EXCLUDE_FROM_ALL)
add_subdirectory(src/core)
add_subdirectory(src/modules)
add_subdirectory(apps)
