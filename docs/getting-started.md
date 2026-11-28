---
layout: default
---

[🏠 Home](./) | [Next: Basic Usage >](./basic-usage.html)
<hr>

# Getting Started

To use `cpp-quic`, include the `cppquic.hpp` header in your project. It depends on `cpp-udpnet` (which transitively depends on `cpp-pubsub` and `cpp-asyncworker`) and on a TLS 1.3 library that provides the QUIC API: LibreSSL (built by default) or a QUIC-capable OpenSSL.

## Integration

### 1. CMake: `FetchContent` (Recommended)

You can have CMake automatically download and integrate `cpp-quic` and all its dependencies.

```cmake
include(FetchContent)

FetchContent_Declare(
  cppquic
  GIT_REPOSITORY https://github.com/jonoton/cpp-quic.git
  GIT_TAG main
)
FetchContent_MakeAvailable(cppquic)

target_link_libraries(your_target PRIVATE cppquic::cppquic)
```

By default this also downloads LibreSSL 4.4.1 (checked against a pinned SHA-256) and builds it as a static library. The following cache options adjust the build:

| Option | Default | Description |
|--------|---------|-------------|
| `CPPQUIC_USE_LIBRESSL` | `ON` | Build LibreSSL from source. Set `OFF` to use the system library via `find_package(OpenSSL)`. |
| `CPPQUIC_LIBRESSL_VERSION` | `4.4.1` | LibreSSL version to download. |
| `CPPQUIC_LIBRESSL_SHA256` | *(empty)* | SHA-256 of the LibreSSL archive. Recommended when overriding the version; the default version is always checked. |
| `CPPQUIC_UDPNET_TAG` | `main` | Git tag or branch of `cpp-udpnet`. |
| `CPPQUIC_BUILD_EXAMPLES` | `ON` when top-level | Build the programs in `examples/`. |
| `CPPQUIC_BUILD_TESTS` | `ON` when top-level | Build the GoogleTest suite in `tests/`. |

> [!NOTE]
> With `CPPQUIC_USE_LIBRESSL=OFF`, the TLS library must provide the QUIC TLS API (`SSL_CTX_set_quic_method`, `SSL_provide_quic_data`, and related calls), as LibreSSL, BoringSSL and quictls do. Stock OpenSSL does not provide this API.

### 2. Manual Include

Since `cpp-quic` is a header-only library, you can simply copy `cppquic.hpp` into your project. You will also need `cppudpnet.hpp`, `cpppubsub.hpp`, and `cppasyncworker.hpp` from their respective repositories, and you must link a QUIC-capable TLS library (`ssl` and `crypto`).

## Prerequisites

- **C++17** or later
- **CMake 3.10+** (for CMake-based integration)
- **TLS library:** LibreSSL (fetched and built automatically) or another library with the QUIC TLS API
- **Platform:** Windows, Linux, or macOS

### Platform-Specific Notes

- **Windows:** The library automatically links against `ws2_32.lib` and `bcrypt.lib`, and initializes Winsock2.
- **Linux/macOS:** Standard POSIX socket APIs are used. Only the TLS library is needed, and CMake builds it by default.
- **Windows + LibreSSL:** Assembly is disabled (`ENABLE_ASM=OFF`), and `posix_win.c` is patched at configure time to avoid a Debug CRT assertion.

## Dependencies

| Dependency | Purpose |
|-----------|---------|
| [cpp-udpnet](https://github.com/jonoton/cpp-udpnet) | UDP transport layer |
| [cpp-pubsub](https://github.com/jonoton/cpp-pubsub) | Event-driven publish/subscribe messaging |
| [cpp-asyncworker](https://github.com/jonoton/cpp-asyncworker) | Thread pool and asynchronous worker management |
| [LibreSSL](https://www.libressl.org/) | TLS 1.3 handshake (QUIC API), AEAD and header-protection ciphers |
| [GoogleTest](https://github.com/google/googletest) (tests only) | Unit test framework (v1.18.0) |

All dependencies are automatically fetched by CMake's `FetchContent` when using the recommended integration method.

## Building and Running Tests

```bash
cmake -S . -B build
cmake --build build -j
ctest --test-dir build
```

<hr>
[🏠 Home](./) | [Next: Basic Usage >](./basic-usage.html)
