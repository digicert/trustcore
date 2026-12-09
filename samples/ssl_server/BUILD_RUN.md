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

## Docker (Ubuntu 22.04)

The Docker image installs the tools needed to build TrustCore. Each time a container starts, it clones TrustCore from GitHub, builds the samples, and runs `/samples/bin/ssl_server` without arguments. The server uses the selected revision's defaults, including port `1440`. The commands below run on the host with Docker Engine installed and running.

### 1. Build the image

```bash
docker build --progress=plain -t trustcore-nanossl:local -f samples/ssl_server/Dockerfile .
```

Run the command from the TrustCore repository root. Building the image requires access to the Ubuntu package repositories. The image installs Git, CA certificates, CMake, the C/C++ build toolchain, and Python 3; it does not build the TrustCore source yet.

### 2. Run the server

```bash
docker run --detach --name trustcore-nanossl -p 1440:1440 trustcore-nanossl:local
```

With no `TRUSTCORE_REF`, the container builds the remote repository's default branch. To select a revision, pass it with `-e` when creating the container:

```bash
docker run --detach --name trustcore-nanossl -p 1440:1440 \
	-e TRUSTCORE_REF=refs/tags/TrustCoreSDK_v9.1.0 trustcore-nanossl:local
```

Use a branch such as `refs/heads/main`, a tag such as `refs/tags/TrustCoreSDK_v9.1.0`, or a commit SHA as the value. Short branch and tag names are also accepted; a branch takes precedence if both have the same name. Fully qualified refs disambiguate them. A commit must be present in the clone or fetchable from the remote. Remove the previous container before reusing its name or changing its revision.

Each start or restart requires network access to GitHub and recompiles the selected revision, so startup may take several minutes. Local changes in this checkout are not included. The resolved commit SHA is printed in the container logs.

Port `1440` is the NanoSSL sample's default. The `-p` option publishes that container port on the host; `EXPOSE` in the Dockerfile alone does not publish it. To restrict access to the host, use `-p 127.0.0.1:1440:1440` instead.

The server uses its compiled certificate defaults rather than explicitly configured certificate arguments. The current default branch selects an ECC certificate; these defaults may differ in other revisions.

### 3. Check and follow logs

Confirm the container is running and inspect its recent output:

```bash
docker ps --filter name=trustcore-nanossl
docker logs --tail 50 trustcore-nanossl
```

Follow new output in real time with `Ctrl+C` to stop following without stopping the server:

```bash
docker logs --follow trustcore-nanossl
```

The sample reports `Server listening on port 1440` when startup succeeds, although server output can be buffered in Docker logs. A client can connect to `localhost:1440` on the host once the server is listening.

### 4. Stop and remove the container

```bash
docker stop trustcore-nanossl
docker rm trustcore-nanossl
```

### Troubleshooting

- **Docker daemon unavailable:** Start Docker Engine and verify `docker info` succeeds, then retry the build.
- **Repository clone or revision checkout fails:** Check `docker logs trustcore-nanossl`, verify the container can reach `github.com`, and confirm `TRUSTCORE_REF` identifies an available branch, tag, or commit.
- **CMake or compilation fails:** Inspect the container logs for the build error. The selected revision must contain compatible build and sample files.
- **Container exits during startup:** Run `docker ps -a --filter name=trustcore-nanossl` and `docker logs trustcore-nanossl`. An incomplete `RSACertCA`, `ECCCertCA384`, or `DSACertCA` certificate and key pair in `/opt/trustcore/keystore` causes startup to fail.
- **Server is not listening yet:** Check the logs for build progress. The server may also need time to generate sample keys and certificates on its first start.
- **Host port is already in use:** Publish another host port, for example `-p 1441:1440`, and connect to `localhost:1441`. The server still listens on `1440` inside the container.
- **Container is already named:** Remove the old container with `docker rm -f trustcore-nanossl`, then run the `docker run` command again.

#### TLS 1.3 with TrustCoreSDK_v9.1.0

When DSA is enabled, the v9.1.0 sample selects a DSA certificate by default, which cannot authenticate a TLS 1.3 handshake. If the server reports `ERR_SSL_UNSUPPORTED_ALGORITHM` and the client receives an internal error alert, start it with the sample ECC certificate and key instead. Stop any existing server using host port `1440` first.

```bash
docker run --detach --name trustcore-nanossl-ecc -p 127.0.0.1:1440:1440 \
	-e TRUSTCORE_REF=refs/tags/TrustCoreSDK_v9.1.0 trustcore-nanossl:local \
	/samples/bin/ssl_server -ssl_server_cert ECCCertCA384.der \
	-ssl_server_keyblob ECCCertCA384Key.pem
```

Once the container has built the sample and the server is listening, test the handshake:

```bash
openssl s_client -connect 127.0.0.1:1440 \
	-servername webapptap.securitydemos.net -brief </dev/null
```

The sample certificate is self-signed, so OpenSSL reports a verification error unless it is explicitly trusted. A successful handshake alone does not establish certificate trust or verify the hostname.

At startup, an empty `/opt/trustcore/keystore` is initialized from the selected checkout. A nonempty keystore is preserved, and the sample generates missing credentials as needed. The keystore persists across restarts of the same container but is removed with it unless a volume is mounted at `/opt/trustcore/keystore`.

Build only trusted revisions: their build scripts run inside the container. This image and its sample credentials are intended for development/testing; do not deploy sample keys or certificates in production or hardcode production secrets.
