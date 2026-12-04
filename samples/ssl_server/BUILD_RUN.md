# SSL Server Build and Run Guide

> **Note:** Run all commands from the root of the repository.

## CMake Options

| Option                            | Description                                  | Default |
|-----------------------------------|----------------------------------------------|---------|
| `ENABLE_TAP`                      | Enable TAP (tpm2) support                    | `OFF`   |
| `CM_ENABLE_SSL_MAUTH_SUPPORT`     | Enable Mutual Authentication                 | `OFF`   |
| `CM_ENABLE_SSL_OCSP`              | Enable OCSP support                          | `OFF`   |
| `ENABLE_PQC_COMPOSITE`            | Enable PQC composite algorithm support       | `OFF`   |
| `DISABLE_SSL_CLIENT`              | Build the server only and disable the client | `OFF`   |
| `ENABLE_MTC`                      | Enable Merkle Tree Certificate support       | `OFF`   |

> **Note:** The Server is enabled by default, ie no enable flag is needed. For the complete list of options and their details, refer to [`projects/nanossl/CMakeLists.txt`](../../projects/nanossl/CMakeLists.txt).
> For common build options (e.g., `BUILD_SAMPLES`), see [`GUIDE.md`](../../GUIDE.md).

**Important:** The build commands above generate **both** `ssl_server` and `ssl_client` binaries in `build/samples/bin`. If you've already built from the [SSL Client guide](../ssl_client/BUILD_RUN.md) for the same authentication case, the binaries already exist. Rebuilding with different options may overwrite them and potentially cause compilation issues or runtime errors.

### 1. Build

```bash
cmake -DBUILD_SAMPLES=ON -B build -S .
cmake --build build
```

### 2. Run Server (default arguments with new key and cert generation)

Server command:
```bash
export LD_LIBRARY_PATH=lib/:$LD_LIBRARY_PATH
./samples/bin/ssl_server
```

### 3. Run Server (basic non-default arguments)

Server command:
```bash
export LD_LIBRARY_PATH=lib/:$LD_LIBRARY_PATH
./samples/bin/ssl_server -ssl_port ${SSL_SERVER_PORT} -ssl_servername ${SSL_SERVER_NAME} -ssl_server_cert ${SSL_SERVER_CERT} -ssl_server_keyblob ${SSL_SERVER_KEYBLOB}
```
## MTC (Merkle Tree Certificates)

### 1. Build with MTC support

```bash
cmake -DBUILD_SAMPLES=ON -DENABLE_MTC=ON -B build -S .
cmake --build build
```

### 2. Run the server

Repeat `-ssl_server_cert` up to three times to load the landmark-relative MTC, standalone MTC and traditional certificates. All three share the supplied test key.

```bash
./samples/bin/ssl_server -ssl_port 1440 -ssl_certpath keystore/mtc -ssl_server_cert landmark.der -ssl_server_cert standalone.der -ssl_server_cert traditional.der -ssl_server_keyblob test-server-key.pem
```

### 3. Run the client

Run the following commands from the repository root in a separate terminal using an MTC-capable OpenSSL client. Follow [Build the client](../nginx_mtc/README.md#3-build-the-client) and [Prepare fixtures and runtime](../nginx_mtc/README.md#4-prepare-fixtures-and-runtime) to build the client and set `CLIENT`.

**MTC standalone certificate:**
```bash
"$CLIENT" s_client -connect 127.0.0.1:1440 -tls1_3 -servername b.example -verify_hostname b.example -verify_return_error -mtc_cas keystore/mtc/mtc-ca.pem -crlf
```

**MTC landmark certificate:**
```bash
"$CLIENT" s_client -connect 127.0.0.1:1440 -tls1_3 -servername b.example -verify_hostname b.example -verify_return_error -mtc_cas keystore/mtc/mtc-ca.pem -mtc_landmarks 32473.1:1:keystore/mtc/landmarks.txt -mtc_subtrees keystore/mtc/subtrees.txt -crlf
```

**Traditional certificate:**
```bash
"$CLIENT" s_client -connect 127.0.0.1:1440 -tls1_3 -servername b.example -verify_hostname b.example -verify_return_error -CAfile keystore/mtc/traditional-ca.pem -crlf
```

For each connection, confirm `Verification: OK` and `Verify return code: 0 (ok)`.

After the handshake completes, send an HTTP request by typing the following and pressing **Enter** twice:

```text
GET / HTTP/1.0
```

The server returns an HTTP response to confirm that application data flows over the TLS connection.

> **Note:** The `keystore/mtc` key and certificates are disposable test fixtures. Do not use them in production.
