
cmake_minimum_required(VERSION 3.16)

option(CM_ENABLE_TAP                                "Enable TAP"                          OFF)

project(CIExample LANGUAGES C CXX)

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
set(SAMPLE_FILE_PATH "${SAMPLE_BIN_DIR}/crypto_interface_example")

if(TARGET cryptomw)
  set(CI_NANOCRYPTO_TARGET cryptomw)
else()
  set(CI_NANOCRYPTO_TARGET nanocrypto)
endif()

set(INCLUDE_DIR
    "${CMAKE_CURRENT_SOURCE_DIR}/../../src/crypto_interface/example"
    )
include_directories(${INCLUDE_DIR})

set(SOURCE_FILES
    ${CMAKE_CURRENT_SOURCE_DIR}/src/crypto_interface_aes_example.c
    ${CMAKE_CURRENT_SOURCE_DIR}/src/crypto_interface_rsa_pss_example.c
    ${CMAKE_CURRENT_SOURCE_DIR}/src/crypto_interface_sha2_example.c
    ${CMAKE_CURRENT_SOURCE_DIR}/src/crypto_interface_aes_gcm_example.c
    ${CMAKE_CURRENT_SOURCE_DIR}/src/crypto_interface_sha3_example.c
    ${CMAKE_CURRENT_SOURCE_DIR}/src/crypto_interface_cms_example.c
    ${CMAKE_CURRENT_SOURCE_DIR}/src/crypto_interface_tap_example.c
    ${CMAKE_CURRENT_SOURCE_DIR}/src/crypto_interface_dh_example.c
    ${CMAKE_CURRENT_SOURCE_DIR}/src/crypto_interface_ecc_eg_example.c
    ${CMAKE_CURRENT_SOURCE_DIR}/src/crypto_interface_tdes_example.c
    ${CMAKE_CURRENT_SOURCE_DIR}/src/crypto_interface_ecc_example.c
    ${CMAKE_CURRENT_SOURCE_DIR}/src/crypto_interface_ecdh_example.c
    ${CMAKE_CURRENT_SOURCE_DIR}/src/crypto_interface_example.c
    ${CMAKE_CURRENT_SOURCE_DIR}/src/crypto_interface_hmac_example.c
    ${CMAKE_CURRENT_SOURCE_DIR}/src/crypto_interface_hybrid_example.c
    ${CMAKE_CURRENT_SOURCE_DIR}/src/crypto_interface_keygen_example.c
    ${CMAKE_CURRENT_SOURCE_DIR}/src/crypto_interface_moccms_streaming_example.c
    ${CMAKE_CURRENT_SOURCE_DIR}/src/crypto_interface_random_example.c
    ${CMAKE_CURRENT_SOURCE_DIR}/src/crypto_interface_rsa_example.c
)

add_executable(crypto_interface_example ${SOURCE_FILES})

set(CI_LINK_LIBRARIES
    "$<TARGET_LINKER_FILE:platform>"
    "$<TARGET_LINKER_FILE:asn1>"
    "$<TARGET_LINKER_FILE:common>"
    "$<TARGET_LINKER_FILE:initialize>"
    "$<TARGET_LINKER_FILE:${CI_NANOCRYPTO_TARGET}>"
    "$<TARGET_LINKER_FILE:nanocap>"
    "$<TARGET_LINKER_FILE:cryptointerface>"
    "$<TARGET_LINKER_FILE:nanocert>"
    "$<TARGET_LINKER_FILE:nanossl>"
    "$<TARGET_LINKER_FILE:cert_enroll>"
    )

if(TARGET nanotap2_common)
  list(APPEND CI_LINK_LIBRARIES
      "$<TARGET_LINKER_FILE:nanotap2_common>"
      "$<TARGET_LINKER_FILE:nanotap2_configparser>"
      "$<TARGET_LINKER_FILE:nanotap2>"
      )
endif()

if(TARGET smppkcs11)
  list(APPEND CI_LINK_LIBRARIES
      "$<TARGET_LINKER_FILE:smppkcs11>"
      "$<TARGET_LINKER_FILE:tpm2>"
      )
elseif(TARGET smptpm2)
  list(APPEND CI_LINK_LIBRARIES
      "$<TARGET_LINKER_FILE:smptpm2>"
      "$<TARGET_LINKER_FILE:tpm2>"
      )
endif()

# Static archives are resolved left-to-right and the core libraries have cycles.
if("STATIC" STREQUAL "${LIB_TYPE}")
  list(APPEND CI_LINK_LIBRARIES ${CI_LINK_LIBRARIES} ${CI_LINK_LIBRARIES})
endif()

target_link_libraries(crypto_interface_example PRIVATE ${CI_LINK_LIBRARIES})

add_custom_command(
  TARGET crypto_interface_example
  POST_BUILD
  COMMAND ${CMAKE_COMMAND} -E copy $<TARGET_FILE:crypto_interface_example> ${SAMPLE_FILE_PATH}
)
