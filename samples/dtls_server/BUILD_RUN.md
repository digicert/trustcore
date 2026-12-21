# DTLS Server Build and Run Guide

> **Note:** Run all commands from the root of the repository.

## CMake Options

| Option                            | Description                                              | Default |
|-----------------------------------|----------------------------------------------------------|---------|
| `ENABLE_DTLS`                     | Build the DTLS library support and the DTLS samples      | `OFF`   |
| `ENABLE_TAP`                      | Enable TAP (tpm2) support                                | `OFF`   |
| `CM_ENABLE_SSL_MAUTH_SUPPORT`     | Enable Mutual Authentication                             | `OFF`   |
| `CM_ENABLE_SSL_REHANDSHAKE`       | Enable rehandshake support                               | `OFF`   |
| `CM_ENABLE_SSL_HEARTBEAT_RFC_6520`| Enable heartbeat (RFC 6520)                              | `OFF`   |
| `CM_ENABLE_TLS13`                 | Enable TLS 1.3 (DTLS 1.3)                                | `ON`    |
| `CM_ENABLE_TLS13_PSK`             | Enable TLS 1.3 PSK                                       | `ON`    |
| `CM_ENABLE_TLS13_0RTT`            | Enable TLS 1.3 0-RTT                                     | `ON`    |
| `CM_ENABLE_DTLS_SRTP`             | Enable DTLS-SRTP profiles                                | `OFF`   |

> **Note:** `ENABLE_DTLS=ON` builds the DTLS client and server samples and, unless other modules are enabled, disables the SSL samples. Add `-DDISABLE_SSL_SERVER=OFF -DDISABLE_SSL_CLIENT=OFF` to build the SSL samples as well. For the complete list of options, refer to [`projects/nanossl/CMakeLists.txt`](../../projects/nanossl/CMakeLists.txt).
> For common build options (e.g., `BUILD_SAMPLES`), see [`GUIDE.md`](../../GUIDE.md).

**Important:** The build commands below generate **both** `dtls_server` and `dtls_client` binaries in `samples/bin`.

### 1. Build

```bash
cmake -DBUILD_SAMPLES=ON -DENABLE_DTLS=ON -B build -S .
cmake --build build
```

### 2. Run Server

Default arguments (generates a test key and certificate in `./keystore` when none exist):

```bash
export LD_LIBRARY_PATH=lib/:$LD_LIBRARY_PATH
./samples/bin/dtls_server
```

With an existing certificate and key:

```bash
./samples/bin/dtls_server -ssl_dtls_certpath ${DTLS_CERT_PATH} -ssl_dtls_server_cert ${DTLS_SERVER_CERT} -ssl_dtls_server_keyblob ${DTLS_SERVER_KEYBLOB}
```

The server listens on UDP port `1440` by default (`-ssl_dtls_port` to change). Connect with the [DTLS client](../dtls_client/BUILD_RUN.md) or OpenSSL:

```bash
openssl s_client -dtls1_2 -connect 127.0.0.1:1440
```

## Docker (Ubuntu 22.04)

Each time a container starts, it clones TrustCore from GitHub, builds the samples with `-DENABLE_DTLS=ON`, generates a disposable test certificate in `/opt/trustcore/keystore` and runs `/samples/bin/dtls_server`.

```bash
docker build --progress=plain -t trustcore-nanodtls-server:local -f samples/dtls_server/Dockerfile .
docker run --detach --name trustcore-nanodtls-server -p 1440:1440/udp trustcore-nanodtls-server:local
```

Pass `-e TRUSTCORE_REF=<branch|tag|commit>` to select a revision. Build only trusted revisions: their build scripts run inside the container. The image and its generated credentials are for development and testing only.
