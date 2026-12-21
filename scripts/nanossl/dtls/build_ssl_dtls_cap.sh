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
  echo "   --enable_heartbeat - Build with heartbeat support."
  echo "  --dtls_interop_test - Build with dtls interop test support."
  echo "  --dtls_interop_rehandshake_test - Build with dtls interop test support."
  echo ""
  exit 1
}

BUILD_OPTIONS=""
MAUTH_OPTION=""
INV_OPT=0
REHANDSHAKE_OPTION=""
TLS13_OPTION=""
HEARTBEAT_OPTION=""
EXAMPLE_INTEROP_TEST_OPTION=""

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
        --enable_heartbeat)
            echo "Building with heartbeat enabled..."
            HEARTBEAT_OPTION+=" $1"
            ;;
       --dtls_interop_test)
            echo "Building with dtls interop test enabled..."
            EXAMPLE_INTEROP_TEST_OPTION+=" $1"
            ;;
       --dtls_interop_rehandshake_test)
            echo "Building with dtls interop test rehandshake enabled..."
            EXAMPLE_INTEROP_TEST_OPTION+=" $1"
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

echo "BUILD_OPTIONS=$BUILD_OPTIONS"
echo "MAUTH_OPTION=$MAUTH_OPTION"
echo "REHANDSHAKE_OPTION=$REHANDSHAKE_OPTION"

######################

SCRIPT_DIR=$( cd $(dirname $0) ; pwd -P )

export WORKSPACE="${SCRIPT_DIR}/../../.."

echo "WORKSPACE=${WORKSPACE}"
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
echo "*** Building ssl server and client without TAP version of CAP..."
echo "***************************************************************"

for pass in first second
do
    cd ${MSS_PROJECTS_DIR}/platform && ./clean.sh && ./build.sh $BUILD_OPTIONS &&
    cd ${MSS_PROJECTS_DIR}/common && ./clean.sh && ./build.sh $BUILD_OPTIONS --dtls &&
    cd ${MSS_PROJECTS_DIR}/asn1 && ./clean.sh &&  ./build.sh $BUILD_OPTIONS &&
    cd ${MSS_PROJECTS_DIR}/initialize && ./clean.sh && ./build.sh $BUILD_OPTIONS &&
    cd ${MSS_PROJECTS_DIR}/nanocap && ./clean.sh && ./build.sh $BUILD_OPTIONS --suiteb &&
    cd ${MSS_PROJECTS_DIR}/crypto && ./clean.sh && ./build.sh $BUILD_OPTIONS --suiteb --ssl &&
    cd ${MSS_PROJECTS_DIR}/nanocert && ./clean.sh && ./build.sh $BUILD_OPTIONS --suiteb   &&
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
done

cd ${MSS_PROJECTS_DIR}/nanossl && ./build.sh --clean $BUILD_OPTIONS --suiteb $MAUTH_OPTION $REHANDSHAKE_OPTION $TLS13_OPTION $HEARTBEAT_OPTION --dtls nanossl &&
cd ${MSS_PROJECTS_DIR}/nanossl && ./build.sh --clean $BUILD_OPTIONS --suiteb $MAUTH_OPTION $REHANDSHAKE_OPTION $TLS13_OPTION $HEARTBEAT_OPTION $EXAMPLE_INTEROP_TEST_OPTION --nanossl-common dtls_client &&
cd ${MSS_PROJECTS_DIR}/nanossl && ./build.sh --clean $BUILD_OPTIONS --suiteb $MAUTH_OPTION $REHANDSHAKE_OPTION $TLS13_OPTION $HEARTBEAT_OPTION $EXAMPLE_INTEROP_TEST_OPTION --nanossl-common dtls_server
