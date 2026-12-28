#!/usr/bin/env bash

######################
function show_usage
{
  echo ""
  echo "./build.sh [Options] "
  echo ""
  echo "   --gdb             - Build Debug version."
  echo "   --debug           - Build with DigiCert logging enabled for specific build executable."
  echo "   --mauth           - Build with Mutual Authentication support."
  echo "   --rehandshake     - Build with rehandshake support."
  echo "   --disable-tls13   - Build with TLS 1.3 disabled."
  echo "   --disable-psk     - Build with TLS 1.3 PSK disabled."
  echo "   --disable-0rtt    - Build with TLS 1.3 0-RTT disabled."
  echo "   --tap-hybrid-sign - Build with hybrid signing scheme using for SW and HW."
  echo ""
  exit -1
}

BUILD_OPTIONS=""
MAUTH_OPTION=""
INV_OPT=0
REHANDSHAKE_OPTION=""
TLS13_OPTION=""
TAP_HYBRID_SIGN_OPTION=""

while test $# -gt 0
do
    case "$1" in
        --gdb)
            echo "Enabling Debug build...";
            BUILD_OPTIONS+=" $1"
            ;;
        --debug)
            echo "Building with Debug logs enabled...";
            BUILD_OPTIONS+=" $1"
            ;;
        --mauth)
            echo "Building with Mutual Authentication enabled..."
            MAUTH_OPTION=" $1"
            ;;
        --rehandshake)
            echo "Build with rehandshake support..."
            REHANDSHAKE_OPTION=" $1"
            ;;
        --disable-tls13)
            echo "Building with TLS 1.3 disabled..."
            TLS13_OPTION+=" $1"
            ;;
        --disable-psk)
            echo "Building with TLS 1.3 PSK disabled..."
            TLS13_OPTION+=" $1"
            ;;
        --disable-0rtt)
            echo "Building with TLS 1.3 0-RTT disabled..."
            TLS13_OPTION+=" $1"
            ;;
        --tap-hybrid-sign)
            echo "Building with TAP hybrid sign...";
            TAP_HYBRID_SIGN_OPTION=" $1"
            ;;
        *)
            echo "Invalid option: $1";
            INV_OPT=1
            ;;
    esac
    shift
done

if [ ${INV_OPT} -eq 1 ]; then
  show_usage
fi

if [ ! -z "${BUILD_OPTIONS}" ]; then
  echo "BUILD_OPTIONS=${BUILD_OPTIONS}"
  echo ""
fi

######################

SCRIPT_DIR=$( cd $(dirname $0) ; pwd -P )

export WORKSPACE="${SCRIPT_DIR}/../../.."

echo "WORKSPACE=${WORKSPACE}"
echo "REHANDSHAKE_OPTION=$REHANDSHAKE_OPTION"
export MSS_DIR=${WORKSPACE}
export MSS_PROJECTS_DIR=${MSS_DIR}/projects

# OSI layout: libraries in lib/, sample executables in samples/bin/
source "${SCRIPT_DIR}/../../check_for_osi.sh"
if [ "${OSI_BUILD}" -eq 1 ]; then
    LIB_DIR=${MSS_DIR}/lib
    EXE_DIR=${MSS_DIR}/samples/bin
else
    LIB_DIR=${MSS_DIR}/bin
    EXE_DIR=${MSS_DIR}/bin
fi

echo "***************************************************************"
echo "*** Building ssl client TAP (local) version of CAP..."
echo "***************************************************************"
for pass in first second
do
    if [ "$pass" == "first" ]; then
        echo "***************************************************************"
        echo "*** Cleaning binaries and libraries "
        echo "***************************************************************"

        rm -f ${LIB_DIR}/*.so
        rm -f ${LIB_DIR}/*.a
        rm -f ${EXE_DIR}/nanodtls_client
        rm -f ${EXE_DIR}/nanodtls_server
        rm -f ${EXE_DIR}/dtls_client
        rm -f ${EXE_DIR}/dtls_server

    fi
    cd ${MSS_PROJECTS_DIR}/platform && ./build.sh $BUILD_OPTIONS || exit 1
    cd ${MSS_PROJECTS_DIR}/common && ./build.sh $BUILD_OPTIONS --dtls || exit 1
    cd ${MSS_PROJECTS_DIR}/asn1 && ./build.sh $BUILD_OPTIONS || exit 1
    cd ${MSS_PROJECTS_DIR}/nanocap && ./build.sh $BUILD_OPTIONS --suiteb || exit 1
    cd ${MSS_PROJECTS_DIR}/nanotap2_common && ./build.sh $BUILD_OPTIONS --tap-local --tpm2 || exit 1
    cd ${MSS_PROJECTS_DIR}/nanotap2_configparser && ./build.sh $BUILD_OPTIONS || exit 1
    cd ${MSS_PROJECTS_DIR}/nanotap2 && ./build.sh $BUILD_OPTIONS --tap-local --tpm2 nanotap2 || exit 1
    cd ${MSS_PROJECTS_DIR}/crypto && ./build.sh $BUILD_OPTIONS --suiteb --tap --tpm2 --ssl $TAP_HYBRID_SIGN_OPTION || exit 1
    cd ${MSS_PROJECTS_DIR}/tpm2 && ./build.sh $BUILD_OPTIONS --suiteb || exit 1
    cd ${MSS_PROJECTS_DIR}/smp_tpm2 && ./build.sh $BUILD_OPTIONS --suiteb || exit 1
    cd ${MSS_PROJECTS_DIR}/initialize && ./build.sh $BUILD_OPTIONS || exit 1
    cd ${MSS_PROJECTS_DIR}/nanocert && ./build.sh $BUILD_OPTIONS --suiteb --tap || exit 1
    cd ${MSS_PROJECTS_DIR}/nanossl && ./build.sh --clean $BUILD_OPTIONS $MAUTH_OPTION $REHANDSHAKE_OPTION --suiteb --tap $TLS13_OPTION --dtls nanossl || exit 1

    if test "$?" != "0"; then
        echo "*********************************************"
        echo "**** Library build failed on $pass pass  ****"
        echo "*********************************************"
        exit 1
    else
        echo "***********************************************"
        echo "****  $pass pass library build successful  ****"
        echo "***********************************************"
    fi

    if [ "$pass" == "second" ]; then

        cd ${MSS_PROJECTS_DIR}/nanossl && ./build.sh --clean $BUILD_OPTIONS $MAUTH_OPTION $REHANDSHAKE_OPTION --suiteb --tap-local $TLS13_OPTION --nanossl-common dtls_client &&
        cd ${MSS_PROJECTS_DIR}/nanossl && ./build.sh --clean $BUILD_OPTIONS $MAUTH_OPTION $REHANDSHAKE_OPTION --suiteb --tap-local $TLS13_OPTION --nanossl-common dtls_server
        if test "$?" != "0"; then
            echo "********************************"
            echo "**** Binaries build failed  ****"
            echo "********************************"
            exit 1
        else
            echo "**************************************"
            echo "**** Binaries built successfully  ****"
            echo "**************************************"
        fi
    fi
done
