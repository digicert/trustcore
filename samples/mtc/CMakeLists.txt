cmake_minimum_required(VERSION 3.16)

project(MTCExample LANGUAGES C CXX)

set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} -g")
set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -g")

if (DEFINED SECURE_PATH)
  message("\nSECURE_PATH = ${SECURE_PATH}")
  add_definitions("-D__ENABLE_DIGICERT_SECURE_PATH__")
  add_definitions("-D__ENABLE_DIGICERT_FMGMT_FORCE_ABSOLUTE_PATH__")
  add_definitions("-DMANDATORY_BASE_PATH=\"${SECURE_PATH}\"")
endif()

set(SRC_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../../src")
set(LIB_DIR       "${CMAKE_CURRENT_SOURCE_DIR}/../../lib")
set(CMAKE_BUILD_RPATH "${LIB_DIR}")
set(SAMPLE_BIN_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../../samples/bin")
set(SAMPLE_FILE_PATH "${SAMPLE_BIN_DIR}/mtc_example")

set(INCLUDE_DIR
    "${CMAKE_CURRENT_SOURCE_DIR}/../../src"
    )
include_directories(${INCLUDE_DIR})

set(SOURCE_FILES
    ${CMAKE_CURRENT_SOURCE_DIR}/src/mtc_example.c
)

add_executable(mtc_example ${SOURCE_FILES})

set(MTC_TARGET mtc_example)

# Set library paths based on build type
if("STATIC" STREQUAL "${LIB_TYPE}")
  message("Building mtc_example with STATIC libraries")
  
  set(ASN1_LIB             "${LIB_DIR}/libasn1.a")
  set(COMMON_LIB           "${LIB_DIR}/libcommon.a")
  set(INITIALIZE_LIB       "${LIB_DIR}/libinitialize.a")
  set(PLATFORM_LIB         "${LIB_DIR}/libplatform.a")
  set(NANOCRYPTO_LIB       "${LIB_DIR}/libnanocrypto.a")
  set(NANOCAP_LIB          "${LIB_DIR}/libnanocap.a")
  set(CRYPTO_INTERFACE_LIB "${LIB_DIR}/libcryptointerface.a")
  set(NANOCERT_LIB         "${LIB_DIR}/libnanocert.a")
  
  if(CM_ENABLE_TAP)
    set(NANOTAP2_COMMON_LIB "${LIB_DIR}/libnanotap2_common.a")
    set(NANOTAP2_CONFIGPARSER_LIB "${LIB_DIR}/libnanotap2_configparser.a")
    set(NANOTAP2_LIB "${LIB_DIR}/libnanotap2.a")
    if(ENABLE_PKCS11_SOFTHSM OR ENABLE_PKCS11_TEE)
      set(SMP_LIB "${LIB_DIR}/libsmppkcs11.a")
      set(TPM2_LIB "${LIB_DIR}/libtpm2.a")
    elseif(ENABLE_TPM2)
      set(SMP_LIB "${LIB_DIR}/libsmptpm2.a")
      set(TPM2_LIB "${LIB_DIR}/libtpm2.a")
    endif()
  endif()
  
else()
  message("Building mtc_example with SHARED libraries")
  
  set(ASN1_LIB             "${LIB_DIR}/libasn1.so")
  set(COMMON_LIB           "${LIB_DIR}/libcommon.so")
  set(INITIALIZE_LIB       "${LIB_DIR}/libinitialize.so")
  set(PLATFORM_LIB         "${LIB_DIR}/libplatform.so")
  set(NANOCRYPTO_LIB       "${LIB_DIR}/libnanocrypto.so")
  set(NANOCAP_LIB          "${LIB_DIR}/libnanocap.so")
  set(CRYPTO_INTERFACE_LIB "${LIB_DIR}/libcryptointerface.so")
  set(NANOCERT_LIB         "${LIB_DIR}/libnanocert.so")
  
  if(CM_ENABLE_TAP)
    set(NANOTAP2_COMMON_LIB "${LIB_DIR}/libnanotap2_common.so")
    set(NANOTAP2_CONFIGPARSER_LIB "${LIB_DIR}/libnanotap2_configparser.so")
    set(NANOTAP2_LIB "${LIB_DIR}/libnanotap2.so")
    if(ENABLE_PKCS11_SOFTHSM OR ENABLE_PKCS11_TEE)
      set(SMP_LIB "${LIB_DIR}/libsmppkcs11.so")
      set(TPM2_LIB "${LIB_DIR}/libtpm2.so")
    elseif(ENABLE_TPM2)
      set(SMP_LIB "${LIB_DIR}/libsmptpm2.so")
      set(TPM2_LIB "${LIB_DIR}/libtpm2.so")
    endif()
  endif()
  
endif()

# Link libraries to all MQTT targets
if(CM_ENABLE_TAP)
  if("STATIC" STREQUAL "${LIB_TYPE}")
    # Static libraries with circular dependencies - use --start-group/--end-group
    foreach(target ${MTC_TARGET})
      target_link_libraries(${target} PRIVATE
        ${NANOCERT_LIB}
        ${NANOTAP2_LIB}
        ${NANOTAP2_CONFIGPARSER_LIB}
        ${NANOTAP2_COMMON_LIB}
        ${SMP_LIB}
        ${TPM2_LIB}
        -Wl,--start-group
        ${INITIALIZE_LIB}
        ${NANOCRYPTO_LIB}
        ${CRYPTO_INTERFACE_LIB}
        ${NANOCAP_LIB}
        ${ASN1_LIB}
        ${COMMON_LIB}
        ${PLATFORM_LIB}
        -Wl,--end-group
        pthread
        dl
      )
    endforeach()
  else()
    # Shared libraries - order doesn't matter much
    foreach(target ${MTC_TARGET})
      target_link_libraries(${target} PRIVATE
        ${PLATFORM_LIB}
        ${ASN1_LIB}
        ${COMMON_LIB}
        ${INITIALIZE_LIB}
        ${NANOCRYPTO_LIB}
        ${NANOCAP_LIB}
        ${CRYPTO_INTERFACE_LIB}
        ${NANOCERT_LIB}
        ${NANOTAP2_COMMON_LIB}
        ${NANOTAP2_CONFIGPARSER_LIB}
        ${NANOTAP2_LIB}
        ${SMP_LIB}
        ${TPM2_LIB}
      )
    endforeach()
  endif()
else()
  if("STATIC" STREQUAL "${LIB_TYPE}")
    # Static libraries with circular dependencies - use --start-group/--end-group
    foreach(target ${MTC_TARGET})
      target_link_libraries(${target} PRIVATE
        ${NANOCERT_LIB}
        -Wl,--start-group
        ${INITIALIZE_LIB}
        ${NANOCRYPTO_LIB}
        ${CRYPTO_INTERFACE_LIB}
        ${NANOCAP_LIB}
        ${ASN1_LIB}
        ${COMMON_LIB}
        ${PLATFORM_LIB}
        -Wl,--end-group
        pthread
        dl
      )
    endforeach()
  else()
    # Shared libraries - order doesn't matter much
    foreach(target ${MTC_TARGET})
      target_link_libraries(${target} PRIVATE
        ${PLATFORM_LIB}
        ${ASN1_LIB}
        ${COMMON_LIB}
        ${INITIALIZE_LIB}
        ${NANOCRYPTO_LIB}
        ${NANOCAP_LIB}
        ${CRYPTO_INTERFACE_LIB}
        ${NANOCERT_LIB}
      )
    endforeach()
  endif()
endif()

add_custom_command(
  TARGET mtc_example
  POST_BUILD
  COMMAND ${CMAKE_COMMAND} -E copy $<TARGET_FILE:mtc_example> ${SAMPLE_FILE_PATH}
)
