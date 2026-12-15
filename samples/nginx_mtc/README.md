# Local NGINX MTC tests

These tests run a local TLS 1.3 NGINX server with the NanoSSL OpenSSL connector
and a separate MTC-capable OpenSSL client. They do not modify system OpenSSL,
reload production NGINX, or deploy certificates.

Run the commands below on Linux from the repository root. For example, if the checkout is `~/trustcore`:

```bash
cd ~/trustcore
```

Replace this path with your checkout location if different. Commands that
temporarily change directory say so explicitly. The fixtures in `keystore/mtc/`
include a deliberately public, disposable private key. Use them only for local
tests, never for a real service. Keep other private keys, runtime directories,
and build outputs out of Git.

There are three kinds of checks:

- **Offline Python tests** check the test helpers and renewal safety, mostly
  with mocks; they do not prove a real TLS connection or live ACME issuance.
- **Connector C tests** check connector API behavior without NGINX.
- **Integration tests** start local NGINX and connect to it. Manual testing
  and the PID-file race test are optional.

The examples use the public test fixtures in `keystore/mtc/`, `thirdparty/` and
`lib/` for the connector build, and `mtc-runtime/` for test output. The
separate MTC client is placed under `$HOME/mtc-build-deps/`.

## Start here

- **Automated integration:** follow sections 1-5.
- **Manual certificate selection:** follow sections 1-4, then section 6.
- **Renewal and additional tests:** sections 7-8 are optional.

## 1. Build the OpenSSL connector

The connector lets compatible OpenSSL applications use NanoSSL for TLS and DigiCert’s crypto implementations through the OpenSSL provider. The build produces a set of
libraries, including:

- `libopenssl_shim.so`: the OpenSSL SSL/TLS compatibility API. The build
  creates `libssl.so` and `libssl.so.3` links to this library.
- `libnanossl.so`: the NanoSSL TLS implementation.
- `libcrypto.so` and `libcrypto.so.3`: the patched OpenSSL crypto library and provider integration.
- `libnanocrypto.so`: the native cryptographic implementation.
- Supporting libraries, including certificate and crypto-interface libraries.

The examples use the libraries together from `lib/`.

### Start the build container

This example builds the connector in the same Podman container where NGINX
runs. You can build on a host instead, but libraries used in the container
must be compatible with its architecture and runtime dependencies.

Set the mount paths in the current terminal:

```bash
HOST_ROOT="$(pwd -P)"
CONTAINER_ROOT=/mtc
```
If `HOST_ROOT` and `CONTAINER_ROOT` are set to the same absolute path, no
`--host-root` or `--container-root` options are needed. Otherwise, pass both
options explicitly in every container test command:

```bash
--host-root "$HOST_ROOT" --container-root "$CONTAINER_ROOT"
```

If you already created `mtc-al2023`, start it with `podman start mtc-al2023`.
It must use this mount and have the packages below installed. Container mounts
cannot be changed after creation; otherwise create a new container:

```bash
podman run -d --name mtc-al2023 --network host \
  -v "$HOST_ROOT:$CONTAINER_ROOT:rw" -w "$CONTAINER_ROOT" \
  public.ecr.aws/amazonlinux/amazonlinux:2023 sleep infinity
podman exec mtc-al2023 dnf install -y \
  gcc gcc-c++ make cmake perl patch git python3 openssl-devel \
  zlib-devel pcre2-devel
```

The example mounts the repository read-write. `--network host` shares the host
network; test servers listen on `127.0.0.1`. Use the selected container name in
all commands below.

### Prepare and build

Start with a **fresh OpenSSL 3.5.0 source tree**. The connector patches and
provider sources are specific to this version. Do not extract over an existing
`thirdparty/openssl-3.5.0` tree.

```bash
mkdir -p "$HOME/mtc-build-deps"
curl -fL https://github.com/openssl/openssl/releases/download/openssl-3.5.0/openssl-3.5.0.tar.gz \
  -o "$HOME/mtc-build-deps/openssl-3.5.0.tar.gz"
tar -xzf "$HOME/mtc-build-deps/openssl-3.5.0.tar.gz" -C thirdparty
podman exec mtc-al2023 bash -c 'cd scripts/openssl && ./apply-patch.sh openssl-3.5.0'
```

Check the patch output for failures before building. If there is failure, start again with a fresh tree.

**Build output warning:** the script removes existing `.so` and `.a` files
from the repository's `lib/` output directory, and `.a` files from
`bin_static/`. Preserve any outputs you need first.

Build the OpenSSL connector with **MTC enabled** (`--mtc`):

```bash
podman exec -e MAKEFLAGS=-j4 mtc-al2023 \
  bash scripts/nanossl/openssl_connector/build_openssl_connector_cap.sh \
  --openssl_3_5_0 --mtc --gdb
```

Build all connector libraries together in the container; do not mix libraries
from different builds or operating systems. The examples below use `lib/`.
This build enables PSK and 0-RTT. For a build without them, add `--disable-psk
--disable-0rtt` and omit `--early-data` from the integration command.

The connector's OpenSSL 3.5 QUIC entry points are unsupported stubs: this
setup tests TCP TLS, not HTTP/3.

## 2. Set up NGINX

NGINX is the server application in this example. To see the NGINX package
versions available from the container's configured repositories, optionally run:

```bash
podman exec mtc-al2023 dnf --showduplicates list nginx
```

Install the example prebuilt version in the same container and check it:

```bash
podman exec mtc-al2023 dnf install -y nginx-1.30.5-1.amzn2023.0.1
podman exec mtc-al2023 nginx -v
```

The test scripts start an isolated NGINX process and point it at the connector
libraries using `LD_LIBRARY_PATH`. They also set a test-specific OpenSSL
provider configuration.

Optionally, inspect how NGINX resolves its libraries with the connector path:

```bash
podman exec mtc-al2023 env "LD_LIBRARY_PATH=$CONTAINER_ROOT/lib" ldd /usr/sbin/nginx
```

Check that `libssl.so.3` and `libcrypto.so.3` resolve under
`$CONTAINER_ROOT/lib`. This does not inspect a running NGINX process.

## 3. Build an MTC-capable OpenSSL client

The client is a **separate public OpenSSL implementation**. The suite uses it to connect to NGINX and verify MTCs. If you already have a suitable client, skip the clone and build steps.

```bash
git clone https://github.com/bob-beck/openssl.git "$HOME/mtc-build-deps/openssl-mtc"
```

The default checkout may change. Before building, select a
compatible revision. For example, to use the revision tested with this guide:

```bash
git -C "$HOME/mtc-build-deps/openssl-mtc" fetch origin de8b0d3fff5ebf2c4d5d7aae170c4f7937511b7f
git -C "$HOME/mtc-build-deps/openssl-mtc" switch --detach FETCH_HEAD
```

Build the selected client:

```bash
cd "$HOME/mtc-build-deps/openssl-mtc"
perl Configure linux-x86_64 no-shared no-quic
make -j4
cd -
"$HOME/mtc-build-deps/openssl-mtc/apps/openssl" s_client -help
```

Clients must support `-mtc_cas`, `-verify_return_error`, `-showcerts`, and
the verification output required by the checks. The client also needs a
recognized `MTC Proof` certificate signature algorithm.

## 4. Prepare fixtures and runtime

Use the included fixtures, or set `FIXTURE_DIR` to your own fixture directory:

```bash
export FIXTURE_DIR="$PWD/keystore/mtc"
```

The included fixtures are for `b.example` and are **public test data**:

| File in `keystore/mtc/` | Purpose |
| --- | --- |
| `standalone.pem` | Standalone MTC |
| `landmark.pem` | Landmark-relative MTC |
| `traditional.pem` | Traditional certificate |
| `test-server-key.pem` | Public, test-only key shared by all three certificates |
| `mtc-ca.pem`, `traditional-ca.pem` | Client trust for the MTC and traditional certificates |
| `landmarks.txt`, `subtrees.txt` | Landmark state and trusted subtree hashes for the manual landmark test |

All three leaf certificates share the same ML-DSA-44 public key. The
traditional CA also uses ML-DSA-44; the MTC certificates use MTC proofs.
All five certificates expire on 31 December 2030 at 23:59:59 UTC. Regenerate
the fixture set before expiry, keeping the certificates, key, CA and landmark
data consistent.

The examples use the certificates differently:

- **Automated integration:** requires the standalone MTC, its matching key and
  MTC CA. The MTC must contain a nonempty, byte-aligned inclusion proof. The
  suite generates a temporary self-signed traditional certificate with the
  same hostname and key for fallback, rejection and renewal tests.
- **Manual single-certificate test:** serves the standalone MTC.
- **Manual selection test:** serves the included traditional, standalone and
  landmark-relative certificates to demonstrate certificate selection.
- **Local renewal example:** uses the included traditional certificate and a
  certificate-only copy of the standalone MTC.

The automated suite also creates a certificate-only copy of the MTC for its
renewal tests, omitting any `CERTIFICATE PROPERTIES` block. It does not change
the supplied certificate or fixture files.

To generate replacement fixtures, see the upstream
[MTC demo generator](https://github.com/ietf-plants-wg/merkle-tree-certs/tree/main/demo);
the certificate entry's public key must match your locally generated private key.
Use your fixture provider's instructions to obtain the corresponding landmark
state and trusted subtrees. Do not commit keys used outside disposable tests.

```bash
export CLIENT="$HOME/mtc-build-deps/openssl-mtc/apps/openssl"
export MTC_CERT="$FIXTURE_DIR/standalone.pem"
export MTC_KEY="$FIXTURE_DIR/test-server-key.pem"
export MTC_CA="$FIXTURE_DIR/mtc-ca.pem"
export MTC_HOST=b.example
export TRADITIONAL_CERT="$FIXTURE_DIR/traditional.pem"
export TRADITIONAL_CA="$FIXTURE_DIR/traditional-ca.pem"
export LANDMARK_CERT="$FIXTURE_DIR/landmark.pem"
export MTC_CA_ID=32473.1
export MTC_LOG=1
export MTC_LANDMARKS="$FIXTURE_DIR/landmarks.txt"
export MTC_SUBTREES="$FIXTURE_DIR/subtrees.txt"
export PROVIDER_CONFIG="$PWD/samples/nginx_mtc/openssl.cnf"

LANDMARK_SERIAL=$("$CLIENT" x509 -in "$LANDMARK_CERT" -noout -serial)
LANDMARK_SERIAL=${LANDMARK_SERIAL#serial=}
test "$LANDMARK_SERIAL" = 0100000000000A
export "MTC_LANDMARK_${LANDMARK_SERIAL}=1"
printf 'Landmark metadata: MTC_LANDMARK_%s=1\n' "$LANDMARK_SERIAL"

umask 077
mkdir -p mtc-runtime
```

The included landmark fixture has serial `0100000000000A` (log 1, index 10)
and landmark trust anchor ID `32473.1.1.1.1`, so its landmark number is `1`.
The environment name uses uppercase hexadecimal, two digits per serial value
byte, with no prefix or separators; the value is canonical decimal. Set the
number from the certificate's `trust_anchor_id` property or the CA's landmark
sequence. A missing, zero, or invalid value does not stop loading: the
landmark remains unknown and is not selected, and the connector writes one
`MTC: no valid landmark number for MTC_LANDMARK_<serial>` line to stderr
(the NGINX error log at startup).

A running NGINX cannot receive new environment variables, so a renewed
landmark certificate (new serial) loaded by `nginx -s reload` would stay
unknown. For reloads, set `MTC_LANDMARK_FILE` once at startup to the path of a
mapping file and update that file before each reload:

```text
0100000000000A 1
0100000000002C 2
```

Each line is the serial in the same uppercase hexadecimal form, whitespace,
then the decimal landmark number. The file is re-read every time a landmark
certificate is loaded. A serial-specific `MTC_LANDMARK_<serial>` variable, if
successfully read or reported as oversized, takes precedence over the file.
Invalid or oversized values leave the landmark unknown rather than falling back.
Other environment-read errors trigger file lookup; their statuses vary by platform.

The checked-in provider configuration activates the Digi and default providers.
It is scoped to the test process; the integration scripts copy it to their
per-run directories.

## 5. Run automated integration

The included ML-DSA fixtures require an MTC client that supports ML-DSA.
The suite uses this client executable to generate the traditional fallback,
compare public keys during renewal and verify TLS connections.

NGINX runs separately in the container. `--library-dir "$PWD/lib"` sets its
`LD_LIBRARY_PATH` to the connector libraries, not the client executable.
Use the correct path.

Unset the mapping file before running the suite. Otherwise, the
`landmark-missing-fallback` case may find the serial in that file and select
the landmark certificate instead of the standalone certificate.

```bash
unset MTC_LANDMARK_FILE
python3 tests/nginx_mtc/local_integration.py \
  --client "$CLIENT" \
  --container mtc-al2023 --library-dir "$PWD/lib" \
  --host-root "$HOST_ROOT" --container-root "$CONTAINER_ROOT" \
  --fixture-cert "$MTC_CERT" --fixture-key "$MTC_KEY" \
  --landmark-cert "$LANDMARK_CERT" \
  --ca "$MTC_CA" --hostname "$MTC_HOST" --runtime-dir "$PWD/mtc-runtime" \
  --output "$PWD/mtc-runtime/results.json"
```

The standard suite runs 11 cases using **NGINX with the connector as the
server** and OpenSSL as the client. `--landmark-cert` adds four selection cases
for the current fixture landmark, a stale client bound, a missing variable, and
an invalid value. The harness passes only serial-shaped `MTC_LANDMARK_*`
variables and `MTC_LANDMARK_FILE` (path-mapped) to the container; it does not
forward the rest of the host environment. In negative
cases, rejection is performed by the client; these cases do not test
server-side client-certificate validation.

### Serving certificates

| Case | Expected result |
| --- | --- |
| `issued-mtc` | Server presents the supplied MTC; the client verifies it and the hostname. The test checks the fingerprint and HTTP response. |
| `wrong-hostname` | Client rejects the server certificate when asked to verify a different hostname. |
| `wrong-ca-key` | Client rejects the server's MTC when its CA trust material is altered. |
| `expired` | Client rejects the MTC when verification time is set to one second after its expiry; the system clock is unchanged. |
| `traditional-fallback` | Server presents the generated traditional certificate to a client that trusts it. |
| `mtc-trust-rejects-traditional` | Client configured with MTC trust rejects the self-signed traditional certificate. |
| `invalid-proof` | Server presents an MTC with an altered proof, which the client rejects. |
| `landmark-current` | A client with the fixture's landmark state receives the landmark-relative certificate. |
| `landmark-stale-fallback` | A client with no active landmark state receives the standalone certificate. |
| `landmark-missing-fallback` | With the server variable unset, a client advertising the fixture state receives the standalone certificate. |
| `landmark-invalid-fallback` | With an invalid server value, a client advertising the fixture state receives the standalone certificate. |

### Local renewal

These cases test the renewal sample with an existing **candidate**: the
certificate being considered as a replacement. The sample starts a temporary
server and verifies the candidate before optionally selecting it. Selection
means updating an `output/current` symbolic link to the verified candidate's
local directory. It does not replace a production certificate or reload
production NGINX.

| Case | Expected result |
| --- | --- |
| `renewal-dry-run` | Verify a valid candidate without selecting it; `current` stays unchanged. |
| `renewal-activate` | Verify a valid candidate and update `current` to its local directory. |
| `renewal-bad-proof` | Reject a candidate with an altered proof; `current` stays unchanged. |
| `renewal-traditional` | Reject a traditional certificate as an MTC candidate; `current` stays unchanged. |

For a connector built with 0-RTT, add `--early-data` to the same command:

| Additional case | Expected result |
| --- | --- |
| `tickets-enabled` | A session ticket is received with an early-data limit of zero. |
| `early-data-enabled` | A session ticket advertises an early-data limit of 16384 bytes. |

These two cases check ticket advertisement, **not** a resumed connection
sending 0-RTT application data. The renewal cases use `--candidate`; they do
not perform live ACME issuance.

The scripts create per-run directories and private logs under `mtc-runtime`.
`--output` writes the JSON results and overwrites that file on each completed
run. A failed check returns a nonzero exit status.

### Optional: PID-file race

A PID file records the NGINX process ID. This test simulates two empty reads
during startup, then truncates the file after readiness. It checks that the
real local NGINX process and listener are stopped during cleanup.

```bash
python3 tests/nginx_mtc/pidfile_race_integration.py \
  --container mtc-al2023 --library-dir "$PWD/lib" \
  --host-root "$HOST_ROOT" --container-root "$CONTAINER_ROOT" \
  --certificate "$MTC_CERT" --key "$MTC_KEY" --hostname "$MTC_HOST" \
  --runtime-dir "$PWD/mtc-runtime" --output "$PWD/mtc-runtime/pidfile-results.json"
```

## 6. Manual tests

Use this when you want to run the client yourself, including for a
landmark-relative certificate. It starts a server only; it does not run the
automated checks.

### NGINX server with one certificate

Start a local NGINX server using the connector and the standalone MTC in one
terminal:

```bash
python3 tests/nginx_mtc/local_integration.py --manual \
  --container mtc-al2023 --library-dir "$PWD/lib" \
  --host-root "$HOST_ROOT" --container-root "$CONTAINER_ROOT" \
  --fixture-cert "$MTC_CERT" --fixture-key "$MTC_KEY" \
  --hostname "$MTC_HOST" --runtime-dir "$PWD/mtc-runtime" --port 2222
```

### NGINX server with three certificates

Alternatively, start a local NGINX server using the connector with three
certificates that share the same key (use one server command or the other,
not both on the same port):

- Traditional certificate.
- Standalone MTC.
- Landmark-relative MTC.

```bash
python3 tests/nginx_mtc/local_integration.py --manual \
  --container mtc-al2023 --library-dir "$PWD/lib" \
  --host-root "$HOST_ROOT" --container-root "$CONTAINER_ROOT" \
  --fixture-cert "$TRADITIONAL_CERT" \
  --additional-cert "$MTC_CERT" --additional-cert "$LANDMARK_CERT" \
  --fixture-key "$MTC_KEY" --hostname "$MTC_HOST" \
  --runtime-dir "$PWD/mtc-runtime" --port 2222
```

The exported `MTC_LANDMARK_${LANDMARK_SERIAL}=1` is inherited by a host NGINX process and
explicitly forwarded to the container launch. The connector reads it while
NGINX loads certificates at startup. To verify missing-variable fallback, stop
the server and restart it with the same command prefixed by
`env -u "MTC_LANDMARK_${LANDMARK_SERIAL}"`. Restart the NGINX process after
changing a variable; changing the launching shell does not change an
already-running process. Entries in `MTC_LANDMARK_FILE` only need a reload.

### Connect to the server

The server prints a fingerprint for each configured certificate. Compare the
received fingerprint with these values to identify the selection. This does
not directly inspect whether the certificates occupy the same store identity.

Omit `--port` for an automatically selected port. Wait for `READY`, then
connect from another terminal. In that terminal, run from the repository root
and set `FIXTURE_DIR` and the variables from section 4 again. If you
omitted `--port`, replace `2222` below with the port printed after `READY`:

```bash
CLIENT_OUTPUT=$(mktemp "$PWD/mtc-runtime/client.XXXXXX")
"$CLIENT" s_client \
  -connect 127.0.0.1:2222 -servername "$MTC_HOST" -tls1_3 \
  -mtc_cas "$MTC_CA" \
  -verify_hostname "$MTC_HOST" -verify_return_error \
  -no-CAfile -no-CApath -no-CAstore -showcerts -ign_eof -crlf |
  tee "$CLIENT_OUTPUT"
```

Once connected, type the request into the client terminal, replacing
`fixture.example` with the value of `MTC_HOST`. Press Enter after each line,
then press Enter once more to send the blank line that ends the request:

```text
GET / HTTP/1.0
Host: b.example

```

After the response and connection close, run this in the same terminal to
print the received certificate's fingerprint:

```bash
"$CLIENT" x509 \
  -in "$CLIENT_OUTPUT" -noout -fingerprint -sha256
```

Check `Verify return code: 0 (ok)`, the `mc128-local` response, and the
presented certificate's SHA-256 fingerprint against the server's printed
fingerprint. `CLIENT_OUTPUT` is a temporary file used to calculate the
fingerprint; it remains in `mtc-runtime` after the command. OpenSSL prints
the same digest in uppercase with colons; the server prints lowercase without
colons.

With all three certificates loaded, the command above advertises the bare MTC
CA ID and should select the standalone certificate. For landmark selection,
add these arguments to the same client command:

```bash
-mtc_landmarks "$MTC_CA_ID:$MTC_LOG:$MTC_LANDMARKS" \
-mtc_subtrees "$MTC_SUBTREES"
```

For traditional selection, use the traditional CA instead of MTC trust:

```bash
"$CLIENT" s_client \
  -connect 127.0.0.1:2222 -servername "$MTC_HOST" -tls1_3 \
  -CAfile "$TRADITIONAL_CA" -verify_hostname "$MTC_HOST" \
  -verify_return_error -no-CApath -no-CAstore -showcerts -ign_eof -crlf |
  tee "$CLIENT_OUTPUT"
```

Send the same HTTP request and compare the received fingerprint for each
connection. The landmark group also advertises standalone support. Ctrl+C
stops the manual server. A `READY` message alone does not establish
certificate verification.

## 7. Local renewal

The automated integration command runs all four renewal cases along with the
TLS cases; it has no renewal-only selector. The renewal sample demonstrates
checking a replacement certificate before selecting it locally. It checks
that the certificate matches the existing key and that a client can verify
it through a temporary NGINX server. It also checks the presented certificate
and response before selecting the candidate. This is a sample workflow, not a
production renewal or deployment.

To try it separately, use the fixture variables from section 4 and provide:

- A traditional certificate that matches `$MTC_KEY`.
- An existing MTC that matches the same key. Both files must contain only
  certificate PEM blocks, with no private key or `CERTIFICATE PROPERTIES`.
- A new output path, so the example does not change an existing `current` link.

```bash
export CLASSIC_CERT="$TRADITIONAL_CERT"
export RENEWAL_CANDIDATE="$PWD/mtc-runtime/renewal-candidate.pem"
export RENEWAL_OUTPUT="$PWD/mtc-runtime/renewal-output"
"$CLIENT" x509 -in "$MTC_CERT" -out "$RENEWAL_CANDIDATE"
```

The container must be able to read both certificate paths. The `x509` command
strips the MTC properties block and overwrites `RENEWAL_CANDIDATE`; choose a new,
writable path and do not overwrite a fixture or another file you want to keep.

First run a **dry run**:

```bash
python3 samples/nginx_mtc/renewal.py \
  --candidate "$RENEWAL_CANDIDATE" --classic-cert "$CLASSIC_CERT" --classic-key "$MTC_KEY" \
  --ca "$MTC_CA" --hostname "$MTC_HOST" --output "$RENEWAL_OUTPUT" \
  --client "$CLIENT" --openssl "$CLIENT" --provider-config "$PROVIDER_CONFIG" \
  --container mtc-al2023 --library-dir "$PWD/lib" \
  --host-root "$HOST_ROOT" --container-root "$CONTAINER_ROOT"
ls -l "$RENEWAL_OUTPUT"
```

The JSON should say `"verified": true` and `"activated": false`. A
`candidate-*` directory contains the staged certificates and `verified.json`,
but there is no `current` link in this fresh output directory.

Now verify again and select the new candidate locally:

```bash
python3 samples/nginx_mtc/renewal.py \
  --candidate "$RENEWAL_CANDIDATE" --classic-cert "$CLASSIC_CERT" --classic-key "$MTC_KEY" \
  --ca "$MTC_CA" --hostname "$MTC_HOST" --output "$RENEWAL_OUTPUT" \
  --client "$CLIENT" --openssl "$CLIENT" --provider-config "$PROVIDER_CONFIG" \
  --container mtc-al2023 --library-dir "$PWD/lib" \
  --host-root "$HOST_ROOT" --container-root "$CONTAINER_ROOT" \
  --activate
readlink "$RENEWAL_OUTPUT/current"
cat "$RENEWAL_OUTPUT/current/verified.json"
```

The JSON should say `"activated": true`; `readlink` shows the selected
`candidate-*` directory. This second run stages a **new** candidate directory;
it does not activate the directory from the dry run. The link is only a local
demonstration: it does not change a production certificate or reload NGINX.

To run only the offline renewal tests instead:

```bash
python3 -m unittest discover -s tests/nginx_mtc -p 'test_renewal.py' -v
```

Those tests simulate issuance and verification, and their temporary
directories are removed after the tests. They do not leave a link to inspect.

For issuance instead of an existing `--candidate`, the sample requires an
HTTPS ACME directory, a contact, HTTP-01 webroot and lego v4.28.0. It uses
an external CSR and reads the key in place. The tests above do not establish
that a live ACME service will issue a certificate.

| `renewal.py` option | Purpose |
| --- | --- |
| `--candidate` | Existing certificate-only PEM; skips ACME issuance. |
| `--classic-cert`, `--classic-key` | Traditional certificate and its existing key, also required to match the candidate. |
| `--ca`, `--hostname`, `--client` | MTC trust, expected hostname and MTC-capable client for verification. |
| `--output` | Private renewal state and candidate directory; separate from the integration JSON report. |
| `--library-dir`, `--provider-config` | Connector libraries and OpenSSL provider configuration. |
| `--container`, `--nginx`, `--openssl` | Optional local Podman container, NGINX executable and OpenSSL executable. Defaults: no container, `/usr/sbin/nginx`, `openssl`. |
| `--host-root`, `--container-root` | Optional paired absolute mount roots. Omit both for identical host/container paths. |
| `--activate` | Publish the verified candidate to the local `current` symlink. |
| `--keep-failed`, `--keep-dry-run` | Retain up to the specified number of each candidate type; default 5 each. |
| `--lego`, `--directory`, `--email`, `--webroot` | lego executable, HTTPS ACME directory, contact and HTTP-01 webroot for issuance without `--candidate`. |
| `--cert-timeout` | Seconds lego polls for the certificate; default 300. |

## 8. Additional offline and connector tests

```bash
python3 -m unittest discover -s tests/nginx_mtc -p 'test_*.py'
# Also check behavior with Python assertions disabled:
python3 -O -m unittest discover -s tests/nginx_mtc -p 'test_*.py'
```

These tests check the code used by the integration and renewal tests. Most
replace external programs with simulated responses; they do not establish a
real TLS connection or request a certificate from an ACME server.

- `test_local_fixtures.py`: Checks the generated traditional certificate, manual-server
  options and cleanup, missing verification evidence, and non-MTC certificates.
  It also checks how the negative test corrupts a proof and rejects an empty proof.
- `test_isolated_nginx.py`: Checks that the test helper waits for its own
  server to start and stops it safely. It covers occupied ports, incomplete
  process-ID files, unrelated processes and timeouts.
- `test_pidfile_race_checks.py`: Checks that the separate PID-file race
  test's safety checks still run with `python -O`.
- `test_renewal.py`: Checks that a new certificate is published only after
  verification, matches the existing key, and contains only certificates.
  It also checks failed-candidate cleanup, certificate-request and ACME
  options, timeouts, private account files and redacted error logs.
  Certificate issuance and TLS verification are simulated in these tests.

Build and run the connector C tests:

```bash
podman exec mtc-al2023 cmake -S tests/nginx_mtc -B mtc-runtime/ctest-build \
  -DCONNECTOR_LIB_DIR="$CONTAINER_ROOT/lib" \
  -DOPENSSL_INCLUDE_DIR="$CONTAINER_ROOT/thirdparty/openssl-3.5.0/include" \
  -DPROVIDER_CONFIG="$CONTAINER_ROOT/samples/nginx_mtc/openssl.cnf" \
  -DEXPECT_0RTT=ON
podman exec mtc-al2023 cmake --build mtc-runtime/ctest-build --parallel 4
podman exec mtc-al2023 ctest --test-dir mtc-runtime/ctest-build --output-on-failure
```

`CONNECTOR_LIB_DIR` selects the built connector libraries, `OPENSSL_INCLUDE_DIR`
their matching OpenSSL headers, and `PROVIDER_CONFIG` the checked-in file above.
Use a fresh CMake build directory when changing the container mount path because
CMake caches absolute paths.
Set `EXPECT_0RTT` to match the build: `ON` for the build in section 1, or `OFF`
if built without 0-RTT. These tests link the connector, not system libssl:

| C test | What it checks |
| --- | --- |
| `quic_unsupported` | QUIC-related API stubs and certificate compression report unsupported rather than pretending to work. |
| `early_data_policy` | Early-data setters and getters, including behavior when 0-RTT is disabled. |
| `ticket_policy` | Native ticket counts and ticket-disable options before a ClientHello. It does not complete a handshake. |

## Script options

The examples above show the usual options. All options are also listed by
running each script with `--help`.

| `local_integration.py` option | Purpose |
| --- | --- |
| `--container`, `--library-dir` | Local Podman container and connector library directory. |
| `--host-root`, `--container-root` | Optional paired mount roots; omit both for identical host/container paths. |
| `--fixture-cert`, `--fixture-key`, `--hostname` | Server certificate, matching key and DNS hostname. |
| `--landmark-cert` | Optional landmark-relative certificate; adds current, stale, missing, and invalid metadata selection cases to automated mode. |
| `--runtime-dir` | Parent directory for private per-run files and logs. |
| `--client`, `--ca`, `--output` | MTC client, trusted CA and JSON report; required for automated tests. |
| `--early-data` | Add the two ticket/early-data tests for a 0-RTT build. |
| `--manual`, `--port` | Start only a manual server; optional port is 1-65535, otherwise automatically selected. |
| `--additional-cert` | Add a certificate using `--fixture-key`; repeatable in manual mode only. |

Manual mode does not accept `--client`, `--ca`, `--output`, `--early-data` or `--landmark-cert`;
`--port` and `--additional-cert` are only for manual mode. For `pidfile_race_integration.py`, all
options in its example are required except the paired mount roots when paths
are identical: `--certificate` and `--key` identify the server files, and
`--output` is its JSON report.

