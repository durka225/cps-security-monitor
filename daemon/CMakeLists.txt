cmake_minimum_required(VERSION 3.16)
project(cps_secmon_daemon LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

find_package(Threads REQUIRED)
find_package(nlohmann_json REQUIRED)

add_executable(cps-secmon-daemon
    src/main.cpp
    src/infrastructure/kernel_reader.cpp
    src/infrastructure/secure_boot_probe.cpp
    src/infrastructure/system_snapshot.cpp
    src/infrastructure/event_store.cpp
    src/application/security_rules.cpp
    src/application/monitor_service.cpp
    src/presentation/json_serializer.cpp
    src/presentation/http_server.cpp
)

target_include_directories(cps-secmon-daemon PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
    ${CMAKE_CURRENT_SOURCE_DIR}/third_party
    ${CMAKE_CURRENT_SOURCE_DIR}/../shared/include
)

target_compile_options(cps-secmon-daemon PRIVATE
    -Wall -Wextra -Wpedantic
)

target_link_libraries(cps-secmon-daemon PRIVATE
    Threads::Threads
    nlohmann_json::nlohmann_json
)
