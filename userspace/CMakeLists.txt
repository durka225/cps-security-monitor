cmake_minimum_required(VERSION 3.22)
project(cps_security_monitor VERSION 0.1.0 LANGUAGES CXX)
include(GNUInstallDirs)
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

find_package(OpenSSL REQUIRED)
find_package(jsoncpp CONFIG REQUIRED)
find_package(yaml-cpp CONFIG REQUIRED)
find_package(SQLite3 REQUIRED)
if(TARGET SQLite3::SQLite3)
  set(CPS_SQLITE_TARGET SQLite3::SQLite3)
else()
  set(CPS_SQLITE_TARGET SQLite::SQLite3)
endif()
find_package(Threads REQUIRED)
find_path(LIBYAML_INCLUDE_DIR yaml.h REQUIRED)
find_library(LIBYAML_LIBRARY yaml REQUIRED)

add_library(cpsmonitor SHARED
  lib/common.cpp lib/profile.cpp lib/kernel.cpp lib/rules.cpp lib/storage.cpp lib/providers.cpp)
target_include_directories(cpsmonitor PUBLIC lib ../include/uapi PRIVATE "${LIBYAML_INCLUDE_DIR}")
target_link_libraries(cpsmonitor PUBLIC JsonCpp::JsonCpp
  PRIVATE yaml-cpp::yaml-cpp "${LIBYAML_LIBRARY}" OpenSSL::Crypto ${CPS_SQLITE_TARGET} Threads::Threads)
set_target_properties(cpsmonitor PROPERTIES VERSION ${PROJECT_VERSION} SOVERSION 0)
target_compile_options(cpsmonitor PRIVATE -Wall -Wextra -Wpedantic)

add_executable(cpsctl tools/cpsctl.cpp)
target_link_libraries(cpsctl PRIVATE cpsmonitor)
target_compile_options(cpsctl PRIVATE -Wall -Wextra -Wpedantic)

install(TARGETS cpsmonitor cpsctl LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR} RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
install(FILES lib/cps.hpp lib/storage.hpp lib/providers.hpp ../include/uapi/cps_monitor.h
  DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/cpsmonitor)
install(FILES ../shared/catalog.json DESTINATION ${CMAKE_INSTALL_DATADIR}/cps-monitor)
