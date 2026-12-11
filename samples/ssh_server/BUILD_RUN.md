# SSH Server Build and Run Guide

> **Note:** Run all commands from the root of the repository.

## CMake Options

| Option                            | Description                                  | Default |
|-----------------------------------|----------------------------------------------|---------|
| `ENABLE_SSH_SERVER`               | Build SSH Server library and sample binaries | `OFF`   |
| `ENABLE_SSH_SERVER_CERT_AUTH`     | Enable SSH Server certificate authentication | `OFF`   |
| `ENABLE_SSH_ASYNC_API_SUPPORT`    | Enable asynchronous SSH APIs                 | `OFF`   |
| `ENABLE_PQC_COMPOSITE`            | Enable PQC composite algorithm support       | `OFF`   |

> **Note:** For the complete list of options and their details, refer to [`projects/nanossh/CMakeLists.txt`](../../projects/nanossh/CMakeLists.txt).
> For common build options (e.g., `BUILD_SAMPLES`), see [`GUIDE.md`](../../GUIDE.md).

## Environment Variables Setup (Example with RSA)

For convenience, you can set environment variables pointing to your keystore files:

```bash
export SSH_SERVER_CERT=keystore/certs/rsa_cert.pem
export SSH_SERVER_KEYBLOB=keystore/keys/rsa_key.pem
export SSH_CLIENT_CA_CERT=keystore/ca/rsa_ca.pem
```

## Authentication Cases

**Important:** The build commands above generate **both** `ssh_server` and `ssh_client` binaries in `build/samples/bin`. If you've already built from the [SSH Client guide](../ssh_client/BUILD_RUN.md) for the same authentication case, the binaries already exist. Rebuilding with different options may overwrite them and potentially cause compilation issues or runtime errors.

### 1. Password Based Authentication

**Build**
```bash
cmake -DBUILD_SAMPLES=ON -DENABLE_SSH_SERVER=ON -DENABLE_SSH_CLIENT=ON -B build -S .
cmake --build build
```

**Run**
```bash
export LD_LIBRARY_PATH=lib/:$LD_LIBRARY_PATH
./samples/bin/ssh_server -port 8818
```

**Note:** To connect to sample server use `admin`/`secure` as user/password.

### 2. Server X509 Certificate Authentication

**Build**
```bash
cmake -DBUILD_SAMPLES=ON -DENABLE_SSH_SERVER=ON -DENABLE_SSH_CLIENT=ON -DENABLE_SSH_SERVER_CERT_AUTH=ON -DDISABLE_SUITEB=ON -DDISABLE_PQC=ON -B build -S .
cmake --build build
```

**Run**
```bash
export LD_LIBRARY_PATH=lib/:$LD_LIBRARY_PATH
./samples/bin/ssh_server -port 8818 -ssh_server_cert ${SSH_SERVER_CERT} -ssh_server_blob ${SSH_SERVER_KEYBLOB}
```

**Note:** To connect to sample server use `admin`/`secure` as user/password.

### 3. Client X509 Certificate Authentication

**Build**
```bash
cmake -DBUILD_SAMPLES=ON -DENABLE_SSH_SERVER=ON -DENABLE_SSH_CLIENT=ON -DENABLE_SSH_CLIENT_CERT_AUTH=ON -DDISABLE_SUITEB=ON -DDISABLE_PQC=ON -DCM_ENABLE_SSL=OFF -B build -S .
cmake --build build
```

**Run**
```bash
export LD_LIBRARY_PATH=lib/:$LD_LIBRARY_PATH
./samples/bin/ssh_server -port 8818 -ssh_ca_cert ${SSH_CLIENT_CA_CERT}
```

**Note:** To connect to sample server use `admin`/`secure` as user/password.

### 4. Server and Client X509 Certificate Authentication

**Build**
```bash
cmake -DBUILD_SAMPLES=ON -DENABLE_SSH_SERVER=ON -DENABLE_SSH_CLIENT=ON -DENABLE_SSH_SERVER_CERT_AUTH=ON -DENABLE_SSH_CLIENT_CERT_AUTH=ON -DDISABLE_SUITEB=ON -DDISABLE_PQC=ON -B build -S .
cmake --build build
```

**Run**
```bash
export LD_LIBRARY_PATH=lib/:$LD_LIBRARY_PATH
./samples/bin/ssh_server -port 8818 -ssh_server_cert ${SSH_SERVER_CERT} -ssh_server_blob ${SSH_SERVER_KEYBLOB} -ssh_ca_cert ${SSH_CLIENT_CA_CERT}
```

**Note:** To connect to sample server use `admin`/`secure` as user/password.

## Additional Notes
- Replace placeholders (e.g., `${SSH_SERVER_CERT}`, `${SSH_SERVER_KEYBLOB}`, `${SSH_CLIENT_CA_CERT}`) with actual file paths from `keystore/` or set environment variables as shown above.

## OpenSSH Sanity-Test Diagnostics

Test 9 in `scripts/sanity_tests.sh` and the standalone
`src/ssh/test/run_ssh_nanosshs_test.sh` runner print an `OpenSSH logs:` directory
under `${TMPDIR:-/tmp}`. Each algorithm has a separate client log, including
`client-HostKeyAlgorithms-ssh-ed25519.log` and
`client-HostKeyAlgorithms-ecdsa-sha2-nistp256.log`.

Failed client logs are also printed to the console. Failed runs retain all
client logs, `server.log`, and `build.log`; successful runs remove them.
Inspect and redact logs before sharing: debug output can include authentication
data and other sensitive information.

When the installed OpenSSH supports `mlkem768x25519-sha256`, both runners also
explicitly test this hybrid KEX with Ed25519 and ECDSA P-256 host keys. These
regression cases check shared-secret hashing interoperability independently of
OpenSSH's default KEX preference. Older clients print a skip message for these
two cases.
