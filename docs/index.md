---
layout: default
---

# cpp-quic

`cpp-quic` is a cross-platform, header-only C++17 library implementing the QUIC transport protocol. Built on top of `cpp-udpnet` for UDP transport, it provides multiplexed streams, reliable delivery, connection management, and flow control over UDP.

### Key Features
- **Cross-Platform:** Works natively on Windows (`Winsock2`) and Linux/macOS (`POSIX`).
- **TLS 1.3 Encryption:** Mandatory TLS handshake, ALPN negotiation, transport parameters exchange, AES-GCM (128/256-bit) packet encryption with AAD and header protection using LibreSSL (default) or a QUIC-capable OpenSSL, and RFC 9001 §6 1-RTT key updates.
- **Certificate Verification:** Clients verify the server's certificate chain and hostname/IP by default (`ClientTlsConfig`); servers auto-generate a self-signed ECDSA (or RSA) certificate or load your own.
- **QUIC Protocol:** Configurable-length connection IDs, packet number encoding/decoding (RFC 9000 Appendix A), RFC 9000 compliant ACK ranges (sparse ACKs), retransmission, HANDSHAKE_DONE confirmation, `MAX_STREAMS`, connection ID issuance and rotation (`NEW_CONNECTION_ID` / `RETIRE_CONNECTION_ID`), validated transport parameters, path validation, and stateless resets.
- **ALPN Negotiation:** Set custom application protocol identifiers (e.g., `"h3"`) on clients and servers.
- **Multiplexed Streams:** Multiple bidirectional or unidirectional streams over a single connection.
- **Reliable Delivery:** Packet-level ACK tracking with time-based retransmission and loss detection.
- **Ordered Byte Streams:** Out-of-order packet reassembly ensures in-order stream data delivery.
- **Flow Control:** Stream- and connection-level limits in both directions; the peer's transport parameters and stream limits are honored.
- **Congestion Control:** `Cubic` (default), `NewReno`, and `ConstantWindow`, with packet pacing.
- **Connection Lifecycle:** TLS 1.3 handshake, idle timeout, keep-alive PING, and graceful CONNECTION_CLOSE.
- **Event-Driven:** Uses `cpp-pubsub` for connection and stream lifecycle events.
- **Built-in Thread Pool:** Leverages `cpp-asyncworker` via `cpp-udpnet` for concurrent datagram processing with peer affinity.
- **Dynamic Port Discovery:** Bind to port `0` and use `GetLocalPort()` to discover OS-assigned ports.
- **Performance Metrics:** Track bytes/packets sent/received, streams opened/closed, retransmissions, and sliding-window throughput.
- **QUIC Profiles:** Pre-configured performance profiles (`HighThroughput`, `HighLatency`, `LowBandwidth`, `ReliableLAN`) for flow control, congestion control, and transport tuning.
- **Robust Error Handling:** Synchronous setup methods throw exceptions; asynchronous errors use callbacks and PubSub events.

### Documentation

| Page | Description |
|------|-------------|
| [Getting Started](./getting-started.html) | Installation & integration guide |
| [Basic Usage](./basic-usage.html) | `QuicServer` — accepting connections & handling streams |
| [Advanced Usage](./advanced-usage.html) | `QuicClient` — connecting, TLS verification, multi-stream, flow control, key updates, profiles |
| [Performance Metrics](./performance-metrics.html) | Stats tracking & throughput monitoring |
| [Architecture & Examples](./architecture-and-examples.html) | Protocol design, threading model & example programs |
