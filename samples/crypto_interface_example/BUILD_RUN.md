# Crypto Interface Example Build and Run Guide

## CMake Options

| Option                            | Description                                       | Default |
|-----------------------------------|---------------------------------------------------|---------|
| `BUILD_SAMPLES`                   | Build Samples including the CI Example            | `OFF`   |
| `ENABLE_CI_EXAMPLE`               | Build the supporting libraries for the CI example | `OFF`   |
| `ENABLE_TPM2`                     | Enable TAP/TPM2 for the CI Example                | `OFF`   |
| `ENABLE_PKCS11_SOFTHSM`           | Enable TAP/SOFTHSM2 for the CI Example            | `OFF`   |

> **Note:** Build commands are from the root of the repository.

## Prerequisites

- CMake 3.16 or newer.
- Python 3 available to CMake.
- A native C/C++ compiler toolchain.

### 1. Basic Example Build

```bash
cmake -DBUILD_SAMPLES=ON -DENABLE_CI_EXAMPLE=ON -B build -S .
cmake --build build --target crypto_interface_example
```

### 2. Optional TAP Builds

These integrations are not required for the basic example. TPM2 and PKCS#11/SOFTHSM builds require their corresponding external dependencies and configuration.

#### With TAP/TPM2

```bash
cmake -DBUILD_SAMPLES=ON -DENABLE_CI_EXAMPLE=ON -DENABLE_TPM2=ON -B build -S .
cmake --build build
```

#### With TAP/PKCS11/SOFTHSM2

```bash
cmake -DBUILD_SAMPLES=ON -DENABLE_CI_EXAMPLE=ON -DENABLE_PKCS11_SOFTHSM=ON -B build -S .
cmake --build build
```

If running a TAP-enabled build, place required configuration files in `/etc/digicert` with appropriate user access.

### 3. Run the Example

Run from the `src` directory, which contains the sample keys and certificates:

```bash
cd samples/crypto_interface_example/src/
# Linux only:
export LD_LIBRARY_PATH=../../../lib/:$LD_LIBRARY_PATH
./../../bin/crypto_interface_example
```

On macOS, skip the Linux-only export line. The executable uses its build-tree runtime path; no loader setting is required.

### macOS Validation

Tested on macOS 26.7.3 (arm64), with CMake 3.31.2, Apple Clang 21.0.0, and Python 3.13.1. The configure and targeted build commands above succeeded.

