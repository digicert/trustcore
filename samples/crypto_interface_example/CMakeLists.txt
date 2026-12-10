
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

if(WIN32)
  set(CI_LIBRARY_PREFIX "${CMAKE_IMPORT_LIBRARY_PREFIX}")
  set(CI_LIBRARY_SUFFIX "${CMAKE_IMPORT_LIBRARY_SUFFIX}")
else()
  set(CI_LIBRARY_PREFIX "${CMAKE_SHARED_LIBRARY_PREFIX}")
  set(CI_LIBRARY_SUFFIX "${CMAKE_SHARED_LIBRARY_SUFFIX}")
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

set(ASN1_LIB
    "${LIB_DIR}/${CI_LIBRARY_PREFIX}asn1${CI_LIBRARY_SUFFIX}")
set(COMMON_LIB
    "${LIB_DIR}/${CI_LIBRARY_PREFIX}common${CI_LIBRARY_SUFFIX}")
set(INITIALIZE_LIB
    "${LIB_DIR}/${CI_LIBRARY_PREFIX}initialize${CI_LIBRARY_SUFFIX}")
set(PLATFORM_LIB
    "${LIB_DIR}/${CI_LIBRARY_PREFIX}platform${CI_LIBRARY_SUFFIX}")
set(NANOCRYPTO_LIB
    "${LIB_DIR}/${CI_LIBRARY_PREFIX}nanocrypto${CI_LIBRARY_SUFFIX}")
set(NANOCAP_LIB
    "${LIB_DIR}/${CI_LIBRARY_PREFIX}nanocap${CI_LIBRARY_SUFFIX}")
set(CRYPTO_INTERFACE_LIB
    "${LIB_DIR}/${CI_LIBRARY_PREFIX}cryptointerface${CI_LIBRARY_SUFFIX}")
set(NANOCERT_LIB
    "${LIB_DIR}/${CI_LIBRARY_PREFIX}nanocert${CI_LIBRARY_SUFFIX}")
set(NANOSSL_LIB
    "${LIB_DIR}/${CI_LIBRARY_PREFIX}nanossl${CI_LIBRARY_SUFFIX}")
set(CERT_ENROLL_LIB
    "${LIB_DIR}/${CI_LIBRARY_PREFIX}cert_enroll${CI_LIBRARY_SUFFIX}")

if(CM_ENABLE_TAP)
  set(NANOTAP2_COMMON_LIB
      "${LIB_DIR}/${CI_LIBRARY_PREFIX}nanotap2_common${CI_LIBRARY_SUFFIX}")
  set(NANOTAP2_CONFIGPARSER_LIB
      "${LIB_DIR}/${CI_LIBRARY_PREFIX}nanotap2_configparser${CI_LIBRARY_SUFFIX}")
  set(NANOTAP2_LIB
      "${LIB_DIR}/${CI_LIBRARY_PREFIX}nanotap2${CI_LIBRARY_SUFFIX}")
  if(ENABLE_PKCS11_SOFTHSM OR ENABLE_PKCS11_TEE)
    set(SMP_LIB
        "${LIB_DIR}/${CI_LIBRARY_PREFIX}smppkcs11${CI_LIBRARY_SUFFIX}")
    set(TPM2_LIB
        "${LIB_DIR}/${CI_LIBRARY_PREFIX}tpm2${CI_LIBRARY_SUFFIX}")
  elseif(ENABLE_TPM2)
    set(SMP_LIB
        "${LIB_DIR}/${CI_LIBRARY_PREFIX}smptpm2${CI_LIBRARY_SUFFIX}")
    set(TPM2_LIB
        "${LIB_DIR}/${CI_LIBRARY_PREFIX}tpm2${CI_LIBRARY_SUFFIX}")
  endif()

  target_link_libraries(crypto_interface_example PRIVATE
      ${PLATFORM_LIB}
      ${ASN1_LIB}
      ${COMMON_LIB}
      ${INITIALIZE_LIB}
      ${NANOCRYPTO_LIB}
      ${NANOCAP_LIB}
      ${CRYPTO_INTERFACE_LIB}
      ${NANOCERT_LIB}
      ${NANOSSL_LIB}
      ${CERT_ENROLL_LIB}
      ${NANOTAP2_COMMON_LIB}
      ${NANOTAP2_CONFIGPARSER_LIB}
      ${NANOTAP2_LIB}
      ${SMP_LIB}
      ${TPM2_LIB}
      )

else()

  target_link_libraries(crypto_interface_example PRIVATE
      ${PLATFORM_LIB}
      ${ASN1_LIB}
      ${COMMON_LIB}
      ${INITIALIZE_LIB}
      ${NANOCRYPTO_LIB}
      ${NANOCAP_LIB}
      ${CRYPTO_INTERFACE_LIB}
      ${NANOCERT_LIB}
      ${NANOSSL_LIB}
      ${CERT_ENROLL_LIB}
      )

endif()

add_custom_command(
  TARGET crypto_interface_example
  POST_BUILD
  COMMAND ${CMAKE_COMMAND} -E copy $<TARGET_FILE:crypto_interface_example> ${SAMPLE_FILE_PATH}
)
