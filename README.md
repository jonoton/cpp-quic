# cpp-quic

`cpp-quic` is a cross-platform, header-only C++17 library that implements the QUIC transport protocol. Built on top of [`cpp-udpnet`](https://github.com/jonoton/cpp-udpnet) for UDP transport, it provides multiplexed streams, reliable delivery, and connection management over UDP.

## Features
- **Header-Only:** Include `cppquic.hpp` in your project.
- **Cross-Platform:** Native support for Windows (`Winsock2`) and POSIX (`poll`).
- **TLS 1.3 Encryption:** Mandatory TLS handshake, ALPN negotiation, transport parameters exchange, AES-GCM (128/256-bit) packet encryption with AAD and header protection using LibreSSL (default) or a QUIC-capable OpenSSL, and RFC 9001 §6 1-RTT key updates.
- **Certificate Verification:** Clients verify the server's certificate chain and hostname/IP by default (`ClientTlsConfig`); servers auto-generate a self-signed ECDSA (or RSA) certificate or load your own.
- **QUIC Protocol:** Configurable-length connection IDs, packet number encoding/decoding (RFC 9000 Appendix A), RFC 9000 compliant ACK ranges (sparse ACKs), retransmission, HANDSHAKE_DONE confirmation, `MAX_STREAMS`, connection ID issuance and rotation (`NEW_CONNECTION_ID` / `RETIRE_CONNECTION_ID`), validated transport parameters, path validation, and stateless resets.
- **Multiplexed Streams:** Multiple bidirectional or unidirectional streams over a single connection.
- **Reliable Delivery:** Packet-level ACK tracking with time-based retransmission.
- **ALPN Negotiation:** Set custom application protocol identifiers (e.g., `"h3"`) on clients and servers.
- **Ordered Byte Streams:** Out-of-order packet reassembly for in-order stream delivery.
- **Flow Control:** Stream- and connection-level limits in both directions; the peer's transport parameters and stream limits are honored.
- **Congestion Control:** Support for multiple congestion control algorithms (`Cubic` (default), `NewReno`, `ConstantWindow`) to adjust the congestion window and pace transmissions.
- **Connection Lifecycle:** Handshake, idle timeout, keep-alive PING, and graceful CONNECTION_CLOSE.
- **Event-Driven:** Uses `cpp-pubsub` for connection and stream lifecycle events.
- **Built-in Thread Pool:** Leverages `cpp-asyncworker` via `cpp-udpnet` for concurrent processing.
- **Performance Metrics:** Track bytes/packets sent/received, streams, retransmissions, and throughput.
- **QUIC Profiles:** Built-in performance preset profiles (`HighThroughput`, `HighLatency`, `LowBandwidth`, `ReliableLAN`, default) for automated congestion control, flow control windows, and socket buffer tuning.
- **Dynamic Port Discovery:** Bind to port `0` for OS-assigned ephemeral ports.

## Integration

Requires C++17, CMake 3.10+, and a TLS library with the QUIC API. By default CMake downloads and builds LibreSSL (4.4.1) for you, along with `cpp-udpnet`, `cpp-pubsub`, and `cpp-asyncworker`.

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

| CMake option | Default | Description |
|---|---|---|
| `CPPQUIC_USE_LIBRESSL` | `ON` | Build LibreSSL from source. Set `OFF` to use `find_package(OpenSSL)`; that library must provide the QUIC API (`SSL_CTX_set_quic_method`). |
| `CPPQUIC_LIBRESSL_VERSION` | `4.4.1` | LibreSSL version to download. |
| `CPPQUIC_LIBRESSL_SHA256` | *(empty)* | SHA-256 of the LibreSSL archive. The default version is always checked against a pinned hash. |
| `CPPQUIC_UDPNET_TAG` | `main` | Git tag or branch of `cpp-udpnet`. |
| `CPPQUIC_BUILD_EXAMPLES` / `CPPQUIC_BUILD_TESTS` | `ON` when top-level | Build the examples and the GoogleTest suite. |

## Quick Start (Server)

```cpp
#include "cppquic.hpp"
#include <iostream>

int main() {
    cppquic::QuicServer server(4433);

    server.SetStreamDataHandler(
        [&server](std::shared_ptr<cppquic::QuicConnection> conn,
                  uint64_t stream_id, const std::vector<uint8_t>& data, bool fin) {
            std::string text(data.begin(), data.end());
            std::cout << "Stream " << stream_id << ": " << text << std::endl;
            server.SendOnStream(conn, stream_id, "Echo: " + text, fin);
        });

    server.Start();
    std::cout << "QUIC Server running. Press Enter to stop." << std::endl;
    std::cin.get();
    server.Stop();
    return 0;
}
```

## Quick Start (Client)

```cpp
#include "cppquic.hpp"
#include <iostream>

int main() {
    cppquic::QuicClient client;
    // The server above uses an auto-generated self-signed certificate.
    // Clients verify certificates by default, so turn that off for local testing.
    client.SetAllowSelfSigned(true);

    client.SetStreamDataHandler(
        [](uint64_t stream_id, const std::vector<uint8_t>& data, bool fin) {
            std::string text(data.begin(), data.end());
            std::cout << "Response: " << text << std::endl;
        });

    client.Start();
    if (client.Connect("127.0.0.1", 4433)) {
        uint64_t stream_id = client.OpenStream(true);
        client.SendOnStream(stream_id, "Hello QUIC!");
        std::cin.get();
        client.Disconnect();
    }
    client.Stop();
    return 0;
}
```

## TLS Certificates

Clients verify the server's certificate and hostname by default. In production, give the server a real certificate and point the client at the CA that issued it:

```cpp
server.SetCertificate("server.crt", "server.key");

cppquic::ClientTlsConfig tls;
tls.ca_file = "ca.pem";                 // or ca_path; system defaults if both empty
tls.server_name = "quic.example.com";   // SNI / verification name (defaults to the Connect host)
cppquic::QuicClient client(tls);
```

## QUIC Profiles

Easily optimize stream flow control windows, congestion control algorithms, datagram size, and UDP socket options using preset profiles:

```cpp
// High Throughput Profile (Cubic, 128 MB windows, HighThroughput UDP socket buffer)
server.SetQuicProfile(cppquic::QuicProfile::HighThroughput());
client.SetQuicProfile(cppquic::QuicProfile::HighThroughput());

// Other available presets:
// - QuicProfile::HighLatency()   (optimized for long-fat pipes)
// - QuicProfile::LowBandwidth()   (NewReno, conservative 2 MB window limits)
// - QuicProfile::ReliableLAN()    (1450-byte MTU, 32 MB max data)
```

## Building and Testing

```bash
cmake -S . -B build
cmake --build build -j
ctest --test-dir build
```

## Documentation

Full documentation is available at [https://jonoton.github.io/cpp-quic/](https://jonoton.github.io/cpp-quic/)

## License

MIT License - see [LICENSE](LICENSE) for details.