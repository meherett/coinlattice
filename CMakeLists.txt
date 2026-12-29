cmake_minimum_required(VERSION 3.15)
project(coinlattice VERSION 0.2.0 LANGUAGES C)

option(COINLATTICE_BUILD_SHARED "Build the shared library" ON)
option(COINLATTICE_BUILD_STATIC "Build the static library" ON)
option(COINLATTICE_BUILD_TESTS "Build the C tests" ON)

set(CMAKE_C_STANDARD 99)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)
set(CMAKE_C_VISIBILITY_PRESET hidden)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)
if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
  set(CMAKE_BUILD_TYPE Release)
endif()

set(COINLATTICE_VENDOR ${CMAKE_CURRENT_SOURCE_DIR}/vendor)
set(COINLATTICE_SOURCES
  src/coinlattice.c
  src/coinlattice_mlkem.c
  src/coinlattice_mldsa.c
  src/coinlattice_slhdsa.c
  src/coinlattice_falcon.c
  src/falcon/falcon_codec.c
  src/falcon/falcon_common.c
  src/falcon/falcon_falcon.c
  src/falcon/falcon_fft.c
  src/falcon/falcon_fpr.c
  src/falcon/falcon_keygen.c
  src/falcon/falcon_rng.c
  src/falcon/falcon_shake.c
  src/falcon/falcon_sign.c
  src/falcon/falcon_vrfy.c
  ${COINLATTICE_VENDOR}/slhdsa-c/slh_dsa.c
  ${COINLATTICE_VENDOR}/slhdsa-c/slh_sha2.c
  ${COINLATTICE_VENDOR}/slhdsa-c/slh_shake.c
  ${COINLATTICE_VENDOR}/slhdsa-c/sha2_256.c
  ${COINLATTICE_VENDOR}/slhdsa-c/sha2_512.c
  ${COINLATTICE_VENDOR}/slhdsa-c/sha3_api.c
  ${COINLATTICE_VENDOR}/slhdsa-c/sha3_f1600.c)

function(coinlattice_configure target)
  target_include_directories(${target}
    PUBLIC $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
           $<INSTALL_INTERFACE:include>
    PRIVATE src ${COINLATTICE_VENDOR}/mlkem-native/mlkem
            ${COINLATTICE_VENDOR}/mldsa-native/mldsa ${COINLATTICE_VENDOR}/slhdsa-c
            ${COINLATTICE_VENDOR}/falcon)
  set_target_properties(${target} PROPERTIES OUTPUT_NAME coinlattice)
endfunction()

if(COINLATTICE_BUILD_STATIC)
  add_library(coinlattice_static STATIC ${COINLATTICE_SOURCES})
  coinlattice_configure(coinlattice_static)
  target_compile_definitions(coinlattice_static PUBLIC COINLATTICE_STATIC)
  if(MSVC)
    set_target_properties(coinlattice_static PROPERTIES OUTPUT_NAME coinlattice_static)
  endif()
endif()

if(COINLATTICE_BUILD_SHARED)
  add_library(coinlattice_shared SHARED ${COINLATTICE_SOURCES})
  coinlattice_configure(coinlattice_shared)
  target_compile_definitions(coinlattice_shared PRIVATE COINLATTICE_BUILD)
  set_target_properties(coinlattice_shared PROPERTIES
    VERSION ${PROJECT_VERSION} SOVERSION 0)
endif()

if(COINLATTICE_BUILD_TESTS AND COINLATTICE_BUILD_STATIC)
  enable_testing()
  add_executable(test_coinlattice tests/test_coinlattice.c)
  target_link_libraries(test_coinlattice PRIVATE coinlattice_static)
  add_test(NAME test_coinlattice COMMAND test_coinlattice)
endif()

include(GNUInstallDirs)
install(FILES include/coinlattice.h DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})
if(COINLATTICE_BUILD_STATIC)
  install(TARGETS coinlattice_static ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR})
endif()
if(COINLATTICE_BUILD_SHARED)
  install(TARGETS coinlattice_shared
    LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
    ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
    RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
endif()
