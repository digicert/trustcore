# SSL Client Build and Run Guide

> **Note:** Run all commands from the root of the repository.

## CMake Options

| Option                            | Description                                  | Default |
|-----------------------------------|----------------------------------------------|---------|
| `ENABLE_TAP`                      | Enable TAP (tpm2) support                    | `OFF`   |
| `CM_ENABLE_SSL_MAUTH_SUPPORT`     | Enable Mutual Authentication                 | `OFF`   |
| `CM_ENABLE_SSL_OCSP`              | Enable OCSP support                          | `OFF`   |
| `ENABLE_PQC_COMPOSITE`            | Enable PQC composite algorithm support       | `OFF`   |
| `DISABLE_SSL_SERVER`              | Build the client only and disable the server | `OFF`   |

> **Note:** The Client is enabled by default, ie no enable flag is needed. For the complete list of options and their details, refer to [`projects/nanossl/CMakeLists.txt`](../../projects/nanossl/CMakeLists.txt).
> For common build options (e.g., `BUILD_SAMPLES`), see [`GUIDE.md`](../../GUIDE.md).

**Important:** The build commands above generate **both** `ssl_server` and `ssl_client` binaries in `build/samples/bin`. If you've already built from the [SSL Server guide](../ssl_server/BUILD_RUN.md) for the same authentication case, the binaries already exist. Rebuilding with different options may overwrite them and potentially cause compilation issues or runtime errors.

### 1. Build

```bash
cmake -DBUILD_SAMPLES=ON -B build -S .
cmake --build build
```

### 2. Run Client (default arguments)

Client command:
```bash
export LD_LIBRARY_PATH=lib/:$LD_LIBRARY_PATH
./samples/bin/ssl_client
```

### 3. Run Client (basic non-default arguments)

Client command:
```bash
export LD_LIBRARY_PATH=lib/:$LD_LIBRARY_PATH
./samples/bin/ssl_client -ssl_port ${SSL_SERVER_PORT} -ssl_servername ${SSL_SERVER_NAME} -ssl_server_cert ${SSL_SERVER_CERT}
```

## Docker

The client image imports public DER certificates from `keystore/` in the Docker build context. Use the actual certificate presented by the server, not a separately generated certificate with the same name. The image accepts parseable X.509 DER certificates, skips names beginning with `Client` or `client`, and does not copy private-key files. At least one eligible certificate is required.

### 1. Build the image

Run the following commands from the repository root with Docker Engine and BuildKit available. This example creates a certificate-only build context from a server certificate already available on the host:

```bash
CLIENT_CONTEXT=$(mktemp -d)
mkdir -p "$CLIENT_CONTEXT/keystore"
cp keystore/ECCCertCA384.der "$CLIENT_CONTEXT/keystore/"
docker build --progress=plain -t trustcore-nanossl-client:local \
	-f samples/ssl_client/Dockerfile "$CLIENT_CONTEXT"
```

If the server runs in a container, export its public certificate into the staging context instead, for example:

```bash
docker cp trustcore-nanossl-ecc:/opt/trustcore/keystore/ECCCertCA384.der \
	"$CLIENT_CONTEXT/keystore/"
```

Export the certificate before running `docker build`. Verify its origin and fingerprint before trusting it. Rebuild the image when the server certificate changes. Certificate parsing checks the format, not whether the certificate is trusted or belongs to the intended server. A certificate-only context avoids sending private keys to the Docker builder.

### 2. Run the server

Start the server separately and wait until it is listening. For example, on the Linux host, the following OpenSSL test server uses the same ECC certificate and responds to HTTP requests:

```bash
openssl s_server -cert keystore/ECCCertCA384.der -certform DER \
	-key keystore/ECCCertCA384Key.pem -accept 127.0.0.1:1440 -www
```

Ensure port `1440` is free before starting the server. An interactive `openssl s_server` without `-www` can complete the TLS handshake but will not automatically respond to the client's HTTP request.

### 3. Run the client

On Linux, use host networking to connect to the host server at `127.0.0.1:1440`:

```bash
docker run --rm --network host trustcore-nanossl-client:local \
	/samples/bin/ssl_client -ssl_ip 127.0.0.1 -ssl_port 1440 \
	-ssl_servername webapptap.securitydemos.net \
	-ssl_server_cert ECCCertCA384.der
```

Choose the server's actual certificate filename and hostname. The Linux NanoSSL client expects a numeric IP address; when using a separate container network, supply a reachable server IP instead of `127.0.0.1`.

Each client container start clones TrustCore from GitHub and builds the samples before running the client, so GitHub access is required and startup may take several minutes. Set `-e TRUSTCORE_REF=refs/tags/TrustCoreSDK_v9.1.0` on `docker run` to select a tag; branches and commit SHAs are also supported. Without `TRUSTCORE_REF`, the remote default branch is used. The resolved commit SHA appears in the output. Build only trusted revisions because their build scripts execute inside the container.

Sample certificates and private keys are for development/testing only. Do not use them in production or include production secrets in the build context.
