# MTC Example Build and Run Guide

> **Note:** Run all commands from the root of the repository.

## CMake Options

| Option                            | Description                                  | Default |
|-----------------------------------|----------------------------------------------|---------|
| `ENABLE_MTC`                      | Build with MTC support                       | `OFF`   |

> For common build options (e.g., `BUILD_SAMPLES`), see [`GUIDE.md`](../../GUIDE.md).

## MTC Example Usage

**Build**
```bash
cmake -DBUILD_SAMPLES=ON -DENABLE_MTC=ON -B build -S .
cmake --build build
```

**Run**

### 1. Help

For a list of all available options and their descriptions, run the MTC example with the `--help` flag:

```bash
export LD_LIBRARY_PATH=lib/:$LD_LIBRARY_PATH
./samples/bin/mtc_example --help
```

### 2. MTC Example Validation

This command loads in the MTC CA configuration and loops over the provided identities. Each iteration of the loop attempts to update the landmark(s) and validate the identity, outputting the validation status to the terminal. It runs continuously until interrupted (Ctrl+C).

Client command:
```bash
export LD_LIBRARY_PATH=lib/:$LD_LIBRARY_PATH
./samples/bin/mtc_example --ca_cert ${CA_CERT_FILE} \
--alias alias \
--cert ${CERT_FILE} \
--key ${KEY_FILE}
```

Expected output: MTC validation status of the alias is output to the terminal.

## MTC Generation Options

### Open Source
For generating MTC CA and leaf certificates
- **merkle-tree-certs**: [Github Repository](https://github.com/ietf-plants-wg/merkle-tree-certs)

