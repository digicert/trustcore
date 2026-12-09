#!/usr/bin/env bash
#
# Builds smp_pkcs11_getmoduleidstr_bin and smp_pkcs11_getslotdesc_bin and packages
# them, with a sample SMP configuration, as dist/trustedge_pkcs11_tools-<arch>.zip.
#
# Usage: build_trustedge_pkcs11_tools.sh [--toolchain <x86_64 | rpi32 | rpi64>] [--gdb] [--debug]

set -Eeuo pipefail

export CM_ENV_STRIP_FUNC=1

# Set script directory
SCRIPT_DIR=$( cd "$(dirname "$0")" ; pwd -P )

# Set paths
MSS_DIR=$( cd "${SCRIPT_DIR}/../../.." ; pwd -P )
MSS_PROJECTS_DIR=${MSS_DIR}/projects
PKCS11_TOOLS_DIR=${MSS_PROJECTS_DIR}/mocpkcs11_tools
PKCS11_SMP_CONF=${PKCS11_TOOLS_DIR}/provision/pkcs11_smp.conf

TOOLS=(smp_pkcs11_getslotdesc_bin smp_pkcs11_getmoduleidstr_bin)

# Check if building for OSI
source "${MSS_DIR}/scripts/check_for_osi.sh"

# Assume x86_64 by default
TOOLCHAIN=x86_64
ARCH_OPT="--x64"
TOOLS_ZIP_NAME=trustedge_pkcs11_tools-x86_64.zip
EXPECTED_FILE_TYPE="x86-64"

BUILD_OPTIONS=""
TOOLCHAIN_OPTIONS=""
DEBUG_OPTION=""

while test $# -gt 0
do
    case "$1" in
        --toolchain)
            if [ $# -lt 2 ]; then
                echo "Error: --toolchain requires a value (x86_64, rpi32 or rpi64)"
                exit 1
            fi
            TOOLCHAIN="$2"
            case "${TOOLCHAIN}" in
                x86|x86_64)
                    TOOLCHAIN=x86_64
                    ARCH_OPT="--x64"
                    TOOLS_ZIP_NAME=trustedge_pkcs11_tools-x86_64.zip
                    EXPECTED_FILE_TYPE="x86-64"
                    TOOLCHAIN_OPTIONS=""
                    ;;
                rpi64)
                    ARCH_OPT="--x64"
                    TOOLS_ZIP_NAME=trustedge_pkcs11_tools-aarch64.zip
                    EXPECTED_FILE_TYPE="ARM aarch64"
                    TOOLCHAIN_OPTIONS="--toolchain rpi64"
                    ;;
                rpi32)
                    ARCH_OPT="--x32"
                    TOOLS_ZIP_NAME=trustedge_pkcs11_tools-arm32.zip
                    EXPECTED_FILE_TYPE="ARM, EABI5"
                    TOOLCHAIN_OPTIONS="--toolchain rpi32"
                    ;;
                *)
                    echo "Error: unsupported toolchain '${TOOLCHAIN}' (expected x86_64, rpi32 or rpi64)"
                    exit 1
                    ;;
            esac
            shift
            ;;
        --gdb)
            BUILD_OPTIONS="${BUILD_OPTIONS} --gdb"
            ;;
        --debug)
            BUILD_OPTIONS="${BUILD_OPTIONS} --debug"
            DEBUG_OPTION="--debug"
            ;;
        *)
            echo "Unknown option $1"
            exit 1
            ;;
    esac
    shift
done

# Library specific build options. Tools are linked statically against the
# PKCS#11 SMP, which loads the PKCS#11 module with dlopen at runtime.
COMMON_BUILD_OPTIONS="--libtype static --debug --json --uri --dynamic-load --cmake-opt -DCM_TAP_TYPE=LOCAL --common-utils ${ARCH_OPT}"
PLATFORM_BUILD_OPTIONS="--libtype static ${ARCH_OPT}"
ASN1_BUILD_OPTIONS="--libtype static --cms ${ARCH_OPT}"
INITIALIZE_BUILD_OPTIONS="--libtype static ${ARCH_OPT}"
NANOCAP_BUILD_OPTIONS="--libtype static --suiteb ${ARCH_OPT}"
NANOTAP2_COMMON_BUILD_OPTIONS="--libtype static --tap-local --pkcs11 --suiteb ${ARCH_OPT}"
NANOTAP2_CONFIGPARSER_BUILD_OPTIONS="--libtype static ${ARCH_OPT}"
NANOTAP2_BUILD_OPTIONS="--libtype static --tap-local --pkcs11 nanotap2 ${ARCH_OPT}"
CRYPTO_BUILD_OPTIONS="--libtype static --suiteb --tap --tap-local --ssl --tap-hybrid-sign ${ARCH_OPT}"
TPM2_BUILD_OPTIONS="--libtype static --suiteb --pkcs11 ${ARCH_OPT}"
SMP_PKCS11_BUILD_OPTIONS="--libtype static --suiteb --pkcs11-dynamic --pkcs11-tools ${ARCH_OPT}"
NANOCERT_BUILD_OPTIONS="--libtype static --suiteb --tap --cms --cert --status-log ${ARCH_OPT}"

# Static archives, linked as a group because they reference each other. libdl is
# appended on the link line because glibc older than 2.34 (such as the rpi toolchains)
# keeps dlopen/dlsym/dlclose there.
STATIC_LIBS=(asn1 common cryptointerface initialize nanocap nanocert nanocrypto
             nanotap2 nanotap2_common nanotap2_configparser platform smppkcs11 tpm2)

if [ "${OSI_BUILD}" -eq 1 ]; then
    BUILD_OPTIONS="${BUILD_OPTIONS} --build-for-osi"
    LIB_DIR=${MSS_DIR}/lib
else
    LIB_DIR=${MSS_DIR}/bin_static
fi

for required in zip file nm; do
    if ! command -v "${required}" > /dev/null 2>&1; then
        echo "Error: '${required}' is required but was not found"
        exit 1
    fi
done

if [ ! -f "${PKCS11_SMP_CONF}" ]; then
    echo "Error: sample configuration ${PKCS11_SMP_CONF} not found"
    exit 1
fi

if [ -z "${WORKSPACE:-}" ]; then
    cd "${MSS_DIR}"
    source ./scripts/ci/devenv.sh
fi
DIST_DIR=${WORKSPACE}/dist

# Package contents are assembled in a staging directory that is always removed.
STAGING_DIR=$(mktemp -d)

cleanup()
{
    rm -rf "${STAGING_DIR}"
}

on_error()
{
    echo "Error: ${CURRENT_STEP:-build} failed (line $1); no package was created"
}

CURRENT_STEP="setup"
trap cleanup EXIT
trap 'on_error $LINENO' ERR

build_project()
{
    local project=$1
    shift

    CURRENT_STEP="building ${project}"
    echo "cd ${MSS_PROJECTS_DIR}/${project} && ./clean.sh && ./build.sh $*"
    cd "${MSS_PROJECTS_DIR}/${project}"
    ./clean.sh
    # Word splitting of the option strings is intended.
    ./build.sh "$@"
}

# Run builds in parallel unless the caller already chose a policy.
export MAKEFLAGS="${MAKEFLAGS:--j$(nproc 2>/dev/null || echo 2)}"

echo "*** Cleaning up ***"
rm -rf "${DIST_DIR}"
mkdir -p "${DIST_DIR}"

# Some project build scripts exit 0 after a failed build. Remove previous archives so
# a stale (possibly other-architecture) library can never satisfy the checks below.
for lib in "${STATIC_LIBS[@]}"; do
    rm -f "${LIB_DIR}/lib${lib}.a"
done

echo "*** Building libraries (${TOOLCHAIN}) ***"
# shellcheck disable=SC2086
{
    build_project common ${BUILD_OPTIONS} ${TOOLCHAIN_OPTIONS} ${COMMON_BUILD_OPTIONS}
    build_project platform ${BUILD_OPTIONS} ${TOOLCHAIN_OPTIONS} ${PLATFORM_BUILD_OPTIONS}
    build_project asn1 ${BUILD_OPTIONS} ${TOOLCHAIN_OPTIONS} ${ASN1_BUILD_OPTIONS}
    build_project initialize ${BUILD_OPTIONS} ${TOOLCHAIN_OPTIONS} ${INITIALIZE_BUILD_OPTIONS}
    build_project nanocap ${BUILD_OPTIONS} ${TOOLCHAIN_OPTIONS} ${NANOCAP_BUILD_OPTIONS}
    build_project nanotap2_common ${BUILD_OPTIONS} ${TOOLCHAIN_OPTIONS} ${NANOTAP2_COMMON_BUILD_OPTIONS}
    build_project nanotap2_configparser ${BUILD_OPTIONS} ${TOOLCHAIN_OPTIONS} ${NANOTAP2_CONFIGPARSER_BUILD_OPTIONS}
    build_project nanotap2 ${BUILD_OPTIONS} ${TOOLCHAIN_OPTIONS} ${NANOTAP2_BUILD_OPTIONS}
    build_project crypto ${BUILD_OPTIONS} ${TOOLCHAIN_OPTIONS} ${CRYPTO_BUILD_OPTIONS}
    build_project tpm2 ${BUILD_OPTIONS} ${TOOLCHAIN_OPTIONS} ${TPM2_BUILD_OPTIONS}
    build_project smp_pkcs11 ${BUILD_OPTIONS} ${TOOLCHAIN_OPTIONS} ${SMP_PKCS11_BUILD_OPTIONS}
    build_project nanocert ${BUILD_OPTIONS} ${TOOLCHAIN_OPTIONS} ${NANOCERT_BUILD_OPTIONS}
}

CURRENT_STEP="checking static libraries"
STATIC_LIBRARIES=""
for lib in "${STATIC_LIBS[@]}"; do
    if [ ! -s "${LIB_DIR}/lib${lib}.a" ]; then
        echo "Error: ${LIB_DIR}/lib${lib}.a was not built"
        echo "Contents of ${LIB_DIR}:"
        ls -la "${LIB_DIR}" || true
        exit 1
    fi
    STATIC_LIBRARIES="${STATIC_LIBRARIES} ${LIB_DIR}/lib${lib}.a"
done

SMP_SYMBOLS=$(nm -g --defined-only "${LIB_DIR}/libsmppkcs11.a")
if [[ "${SMP_SYMBOLS}" != *PKCS11_listModuleIdStrings* ]]; then
    echo "Error: libsmppkcs11.a was built without PKCS#11 tools support"
    exit 1
fi

echo "*** Building tools ***"
CURRENT_STEP="building PKCS#11 tools"
TARGET_PLATFORM_OPTION=""
if [ -n "${TOOLCHAIN_OPTIONS}" ]; then
    # shellcheck source=../../../projects/shared_cmake/get_toolchain.sh
    source "${MSS_PROJECTS_DIR}/shared_cmake/get_toolchain.sh"
    TARGET_PLATFORM_OPTION=$(get_platform "${TOOLCHAIN}")
    PATH="$(get_sysroot_bin "${TOOLCHAIN}"):${PATH}"
    export PATH
fi

TOOLS_CMAKE_OPTIONS="-DLIB_TYPE=STATIC -DCM_ENABLE_TAP=ON -DCM_ENABLE_TAP_LOCAL=ON -DCM_ENABLE_DYNAMIC_LOAD=ON"
if [ "${ARCH_OPT}" == "--x32" ]; then
    TOOLS_CMAKE_OPTIONS="${TOOLS_CMAKE_OPTIONS} -DCM_BUILD_X32=ON"
else
    TOOLS_CMAKE_OPTIONS="${TOOLS_CMAKE_OPTIONS} -DCM_BUILD_X64=ON"
fi
if [ "${OSI_BUILD}" -eq 1 ]; then
    TOOLS_CMAKE_OPTIONS="${TOOLS_CMAKE_OPTIONS} -DBUILD_FOR_OSI=ON"
fi
if [ -n "${DEBUG_OPTION}" ]; then
    TOOLS_CMAKE_OPTIONS="${TOOLS_CMAKE_OPTIONS} -DCM_ENABLE_DEBUG=ON"
fi

mkdir -p "${MSS_DIR}/bin"
cd "${PKCS11_TOOLS_DIR}"
./clean.sh
mkdir build
cd build
# shellcheck disable=SC2086
cmake ${TARGET_PLATFORM_OPTION} -DCMAKE_BUILD_TYPE=Release ${TOOLS_CMAKE_OPTIONS} \
    "-DCMAKE_C_STANDARD_LIBRARIES=-Wl,--start-group ${STATIC_LIBRARIES} -Wl,--end-group -ldl" \
    ..
make "${TOOLS[@]}"

CURRENT_STEP="packaging"
for tool in "${TOOLS[@]}"; do
    if [ ! -f "${PKCS11_TOOLS_DIR}/build/${tool}" ]; then
        echo "Error: ${tool} not found in ${PKCS11_TOOLS_DIR}/build"
        echo "Contents of ${PKCS11_TOOLS_DIR}/build:"
        ls -la "${PKCS11_TOOLS_DIR}/build" || true
        exit 1
    fi
done

for tool in "${TOOLS[@]}"; do
    TOOL_FILE_TYPE=$(file -b "${PKCS11_TOOLS_DIR}/build/${tool}")
    if [[ "${TOOL_FILE_TYPE}" != *"${EXPECTED_FILE_TYPE}"* ]]; then
        echo "Error: ${tool} is not a ${EXPECTED_FILE_TYPE} binary: ${TOOL_FILE_TYPE}"
        exit 1
    fi
done

PACKAGE_DIR=${STAGING_DIR}/package
mkdir -p "${PACKAGE_DIR}/bin" "${PACKAGE_DIR}/conf/tap/pkcs11"
for tool in "${TOOLS[@]}"; do
    cp "${PKCS11_TOOLS_DIR}/build/${tool}" "${PACKAGE_DIR}/bin/"
    chmod 755 "${PACKAGE_DIR}/bin/${tool}"
done
cp "${PKCS11_SMP_CONF}" "${PACKAGE_DIR}/conf/tap/pkcs11/pkcs11_smp.conf"

(cd "${PACKAGE_DIR}" && zip -r -X "${STAGING_DIR}/${TOOLS_ZIP_NAME}" bin/ conf/)

mv -f "${STAGING_DIR}/${TOOLS_ZIP_NAME}" "${DIST_DIR}/${TOOLS_ZIP_NAME}"
echo "*** Created ${DIST_DIR}/${TOOLS_ZIP_NAME} ***"
