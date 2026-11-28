---
layout: default
---

[< Previous: Basic Usage](./basic-usage.html) | [🏠 Home](./) | [Next: Performance Metrics >](./performance-metrics.html)
<hr>

# Advanced Usage (Client & Multi-Stream)

`cpp-quic` provides the `QuicClient` class for connecting to servers, and supports multiplexed bidirectional and unidirectional streams over a single connection.

## Using QuicClient

A typical client connects to a server, opens streams, and sends/receives data.

```cpp
#include "cppquic.hpp"
#include <iostream>
#include <string>

int main() {
    cppquic::QuicClient client;
    // Needed only when the server uses a self-signed certificate (e.g. local testing)
    client.SetAllowSelfSigned(true);

    client.SetStreamDataHandler(
        [](uint64_t stream_id, const std::vector<uint8_t>& data, bool fin) {
            std::string text(data.begin(), data.end());
            std::cout << "Stream " << stream_id << " response: " << text
                      << (fin ? " [FIN]" : "") << std::endl;
        });

    try {
        client.Start();

        if (!client.Connect("127.0.0.1", 4433)) {
            std::cerr << "Handshake failed." << std::endl;
            return 1;
        }

        uint64_t stream_id = client.OpenStream(true);
        client.SendOnStream(stream_id, "Hello QUIC Server!");

        std::cout << "Sent message. Press Enter to exit." << std::endl;
        std::cin.get();

        client.Disconnect();
        client.Stop();
    } catch (const std::exception& e) {
        std::cerr << "Failed: " << e.what() << std::endl;
    }

    return 0;
}
```

### ALPN Configuration
You can configure the application-layer protocols offered by the client during the TLS handshake (default: `{"h3"}`).

```cpp
client.SetAlpnProtos({"h3", "h3-29"});
```

## TLS Configuration & Certificate Verification

`QuicClient` verifies the server's certificate chain **and** its name by default. The name is the `Connect()` host unless `server_name` is set. DNS names are sent as SNI and checked against the certificate. IP addresses (IPv4 or IPv6, with or without `[...]` brackets) are checked against the certificate's IP SAN and are not sent as SNI. The handshake fails, and `Connect()` returns `false`, if verification fails.

`ClientTlsConfig` controls verification:

| Field | Default | Description |
|-------|---------|-------------|
| `verify_peer` | `true` | Verify the server certificate and hostname/IP |
| `ca_file` | *(empty)* | PEM file of trusted CA certificates. The constructor and `SetTlsConfig()` throw `std::runtime_error` if it can't be loaded. |
| `ca_path` | *(empty)* | Directory of trusted CA certificates (hashed names, as made by `openssl rehash`). Certificates are looked up during verification, so a wrong directory is not reported up front. If both `ca_file` and `ca_path` are empty, the system default trust store is used. |
| `server_name` | *(empty)* | Name to send as SNI and verify against. Defaults to the `Connect()` host. |

```cpp
cppquic::ClientTlsConfig tls;
tls.ca_file = "/etc/myapp/ca.pem";
tls.server_name = "quic.example.com";   // e.g. when connecting by IP address

cppquic::QuicClient client(tls);        // or: client.SetTlsConfig(tls);
client.Start();
client.Connect("203.0.113.10", 4433);
```

For local development against a server's auto-generated self-signed certificate, turn verification off:

```cpp
client.SetAllowSelfSigned(true);   // same as verify_peer = false
client.SetAllowSelfSigned(false);  // turns verification back on and reloads the trust store
```

Each call to `SetTlsConfig()` builds a fresh trust store, so CAs from an earlier configuration stop being trusted.

> [!WARNING]
> With verification disabled, the connection is encrypted but not authenticated, so anyone in the network path can impersonate the server. Do not do this in production.

Clients can also present a certificate for client authentication with `client.SetCertificate(cert_path, key_path)`. Like the server, the client uses TLS 1.3 only, with the AES-GCM cipher suites.

## Multi-Stream Transfer

One of QUIC's key advantages is multiplexed streams — multiple independent byte streams within a single connection, avoiding head-of-line blocking.

```cpp
// Open multiple bidirectional streams
std::vector<uint64_t> stream_ids;
for (int i = 0; i < 4; ++i) {
    stream_ids.push_back(client.OpenStream(true));
}

// Send data on each stream concurrently
std::vector<uint8_t> chunk(1000, 'A');
for (auto id : stream_ids) {
    client.SendOnStream(id, chunk, false);
}
```

Each stream maintains independent ordering — data on stream A does not block delivery of data on stream B.

## Unidirectional Streams

You can open unidirectional streams for one-way data flow:

```cpp
uint64_t uni_stream = client.OpenStream(false);  // unidirectional
client.SendOnStream(uni_stream, "One-way data", true);
```

## Flow Control

`cpp-quic` supports stream-level and connection-level flow control in both directions to prevent buffer overflow and memory exhaustion.

### Receive Window (Receiver Side)

You can configure the receive window size (the amount of data we are willing to buffer for the peer). For new streams, this is configured on the connection:

```cpp
// On the connection (affects new streams)
auto conn = client.GetConnection();
conn->SetRecvWindowSize(131072);  // 128 KB per stream
```

### Send Limits (Sender Side)

The library automatically respects the limits the peer advertises, first in its transport parameters during the handshake and later in `MAX_DATA`, `MAX_STREAM_DATA`, and `MAX_STREAMS` frames:
*   **Stream Send Limit**: A stream buffers writes beyond its send offset limit. The limit starts at the peer's `initial_max_stream_data_*` transport parameter for that stream type (64 KB until the parameters arrive) and grows when a `MAX_STREAM_DATA` frame is received.
*   **Connection Send Limit**: Stream writes that would exceed the connection-wide limit are held back. The limit starts at the peer's `initial_max_data` (1 MB until the parameters arrive) and grows when a `MAX_DATA` frame is received.
*   **Stream Count Limit**: `OpenStream()` throws `std::runtime_error` once the peer's stream limit is reached. The limit starts at `initial_max_streams_bidi` / `initial_max_streams_uni` (100 until the parameters arrive) and grows when a `MAX_STREAMS` frame arrives.

In the other direction, a peer that breaks the rules gets the connection closed with the RFC 9000 transport error code:

| Violation | Error |
|-----------|-------|
| Data beyond the stream or connection receive window, or an offset above 2^62-1 | `FLOW_CONTROL_ERROR` (0x03) |
| Opening more streams than we advertised | `STREAM_LIMIT_ERROR` (0x04) |
| Sending on (or resetting) a stream we opened as unidirectional, or one of our streams we haven't opened yet | `STREAM_STATE_ERROR` (0x05) |
| Data beyond a stream's final size, a FIN or `RESET_STREAM` that changes it, or a final size below data already received | `FINAL_SIZE_ERROR` (0x06) |
| `MAX_STREAMS` above 2^60, or a `NEW_CONNECTION_ID` with `retire_prior_to` above its sequence number | `FRAME_ENCODING_ERROR` (0x07) |
| Malformed, duplicate, missing or invalid transport parameters (see below) | `TRANSPORT_PARAMETER_ERROR` (0x08) |
| More active connection IDs than our `active_connection_id_limit` | `CONNECTION_ID_LIMIT_ERROR` (0x09) |
| Reused connection-ID sequence numbers, retiring an ID never issued or the one in use, `HANDSHAKE_DONE` sent by a client | `PROTOCOL_VIOLATION` (0x0a) |

`RESET_STREAM` final sizes count against connection-level flow control, like stream data.

### Transport Parameter Validation

Each side checks the other's transport parameters when the handshake finishes, and closes with `TRANSPORT_PARAMETER_ERROR` instead of completing the handshake if they are wrong (RFC 9000 §7.3, §7.4, §18.2):

- The parameters must be present, well formed, and contain no duplicates.
- `initial_source_connection_id` must match the source connection ID of the peer's first Initial packet. A server must echo the client's first destination connection ID in `original_destination_connection_id`. Because both are protected by the TLS handshake, this authenticates the connection IDs.
- A client must not send server-only parameters (`original_destination_connection_id`, `stateless_reset_token`, `preferred_address`, `retry_source_connection_id`). A server must not send `retry_source_connection_id`, since Retry is not used.
- Values must be in range: `max_udp_payload_size` ≥ 1200, `ack_delay_exponent` ≤ 20, `max_ack_delay` < 2^14, `active_connection_id_limit` ≥ 2, `initial_max_streams_*` ≤ 2^60.

Automatic flow control (on by default) consumes received data and sends `MAX_DATA` / `MAX_STREAM_DATA` updates as the receive windows drain. Turn it off with `client.SetAutoFlowControl(false)` to manage reads yourself.

You can inspect the connection-level flow control limits:

```cpp
auto conn = client.GetConnection();
if (conn) {
    uint64_t max_send = conn->GetMaxSendData();
    uint64_t total_sent = conn->GetTotalStreamBytesSent();
    std::cout << "Flow control: " << total_sent << " / " << max_send << " bytes sent." << std::endl;
}
```

### Backpressure Detection (Client Side)

To prevent application code from queuing more stream data than the current stream-level or connection-level flow-control windows allow, `QuicClient` provides a public, non-blocking method `CanSendOnStream(stream_id, bytes)`:

```cpp
// Check if the stream and connection windows can accommodate 1200 bytes
if (client.CanSendOnStream(stream_id, 1200)) {
    client.SendOnStream(stream_id, data);
} else {
    // Backpressure: window is full. Yield or integrate with an async event loop.
    std::this_thread::yield();
}
```

To be notified asynchronously when the flow control window opens up (e.g. after receiving `MAX_DATA` or `MAX_STREAM_DATA` updates from the server), you can register a flow control callback:

```cpp
client.SetFlowControlHandler([&]() {
    // Notify your sending thread or resume sending
    std::lock_guard<std::mutex> lock(client_mutex);
    flow_control_cv.notify_all();
});
```


## Stream Lifecycle

Streams transition through the following states:

| State | Description |
|-------|-------------|
| `Open` | Both directions are open for data |
| `HalfClosedLocal` | Local side sent FIN; can still receive |
| `HalfClosedRemote` | Remote side sent FIN; can still send |
| `Closed` | Both directions closed |

## Connection Handshake

QUIC connections are established with a TLS 1.3 handshake carried in CRYPTO frames:

1. **Client** sends its `ClientHello` in an Initial packet, padded to at least 1200 bytes (RFC 9000 §14.1), with its source connection ID and transport parameters.
2. **Server** responds with Initial (`ServerHello`) and Handshake (certificate, `Finished`) packets containing its own connection ID and transport parameters.
3. **Client** verifies the certificate (see [TLS Configuration](#tls-configuration--certificate-verification)) and sends its `Finished`.
4. **Server** marks the handshake confirmed and sends a `HANDSHAKE_DONE` frame. Both sides apply the peer's transport parameters and move to `Connected`.

```cpp
// Connect with a custom timeout (default 5 seconds)
bool ok = client.Connect("server.example.com", 4433, 10000);
```

### Sending Before the Handshake Completes (no 0-RTT)

0-RTT (early data) is **not supported**. Real 0-RTT keys come from TLS session resumption, and LibreSSL, the default TLS library, does not implement TLS 1.3 resumption or early data (its `pre_shared_key` extension and `SSL_write_early_data` are stubs). Outgoing 0-RTT packets are refused and incoming 0-RTT packets are discarded.

You can still call `SendOnStream()` while the connection is `Handshaking`. The data is queued and sent in 1-RTT packets once the handshake has produced 1-RTT keys:

```cpp
uint64_t stream_id = client.OpenStream(true);
client.SendOnStream(stream_id, "queued until 1-RTT keys are ready");
```

Handshake and 1-RTT packets are never protected with the Initial keys, which anyone can derive from the connection ID, and packets protected that way are not accepted. If a packet can't be protected (missing keys or an encryption failure), it is dropped rather than sent in plaintext. A `CONNECTION_CLOSE` sent before the handshake completes uses Handshake keys (or Initial keys if there are none yet), since the peer may not have 1-RTT keys yet (RFC 9000 §10.2.3).

## Connection Migration & Path Validation

`cpp-quic` supports Connection ID Routing and client-initiated Connection Migration, allowing a connection to survive changes in the client's IP address or source port.

### Connection ID Routing

The server routes incoming UDP datagrams to active connections based on the packet's Destination Connection ID (DCID), rather than the client's source IP and port. Any of the connection's active connection IDs routes to it.

### Connection IDs and Rotation

Once the handshake completes, each side issues the other spare connection IDs with `NEW_CONNECTION_ID` frames, up to the peer's `active_connection_id_limit` (default 2, capped at 8). Each one carries a stateless reset token: the server derives it from its reset secret, so a restarted server can still reset connections that use it.

Switching to a fresh connection ID stops on-path observers from linking traffic before and after a network change (RFC 9000 §9.5). The old ID is retired with `RETIRE_CONNECTION_ID`, and the peer replaces it with a new one:

```cpp
// After the client's network changes
if (!client.RotateConnectionId()) {
    // The server hasn't supplied a spare connection ID (yet)
}

// The server can rotate a connection too
server.RotateConnectionId(conn);
```

Received `NEW_CONNECTION_ID` frames are checked (no reused sequence numbers or IDs, at most `active_connection_id_limit` active IDs), and `retire_prior_to` is honoured. Retired IDs are confirmed with `RETIRE_CONNECTION_ID`, and if the ID in use is retired, the connection switches to the next one. Retransmitted frames for IDs already retired are ignored.

A stateless reset is accepted only with the token of a connection ID the client has actually used and not retired (RFC 9000 §10.3.1). A reset the server sends for a late packet on a just-retired ID therefore doesn't close a healthy connection. The client also ignores 1-RTT packets that aren't addressed to one of its active connection IDs.

### Path Validation

Before a connection migrates to a new path, the client validates the path by sending a `PATH_CHALLENGE` containing 8 random bytes. The server receives the challenge and responds with a `PATH_RESPONSE` containing the same 8 bytes sent to the client's new path. Once the matching response is received, the client updates the connection's active peer address to the new path.

To initiate path validation:

```cpp
auto conn = client.GetConnection();
if (conn) {
    cppudpnet::PeerAddress new_path{"127.0.0.1", 55555};
    conn->InitiatePathValidation(new_path);
}
```

## Key Updates

Once the handshake is complete, either endpoint can rotate its 1-RTT packet protection keys (RFC 9001 §6). The Key Phase bit in the short header flips, the next secrets are derived with HKDF-Expand-Label `"quic ku"` (RFC 9001 §6.1), and the previous read keys are kept briefly to decrypt reordered packets. The peer's key updates are detected and followed automatically.

```cpp
// Rotate keys and send a PING protected with the new keys (default)
if (client.InitiateKeyUpdate()) {
    std::cout << "Key phase: " << client.GetKeyPhase()
              << ", updates: " << client.GetKeyUpdateCount() << std::endl;
}
```

`InitiateKeyUpdate()` returns `false` if the handshake is not complete or a previous key update has not been acknowledged yet (see `QuicConnection::IsKeyUpdatePendingAck()`). On the server, use `server.InitiateKeyUpdate(conn)`.

## Stateless Resets

Under RFC 9000 §10.3, if a node receives a packet for an unknown Connection ID (e.g., after a server crash and restart) and the packet is not an Initial packet, it replies with a **Stateless Reset** packet containing random bytes ending with a 16-byte Stateless Reset Token.

`cpp-quic` automatically generates Stateless Resets for unknown connection IDs, and the client uses them to cleanly terminate connections. Tokens are derived with HKDF from the connection ID and a private 32-byte server secret (see `QuicServer::SetStatelessResetSecret`), so they cannot be guessed from the connection ID alone.

The server advertises each connection's token in the `stateless_reset_token` transport parameter (RFC 9000 §18.2). The client accepts a reset only if the datagram ends with exactly that token (compared in constant time), so a client that never received a token ignores all resets. Resets are rate-limited and are always smaller than the packet that triggered them, which prevents reset loops and amplification.

All random values (connection IDs, path challenges, reset secrets and padding) come from the TLS library's CSPRNG (`RAND_bytes`).

## Congestion Control

`cpp-quic` supports multiple congestion control algorithms to adjust data transmission rates according to network congestion and packet loss.

The following algorithms are available via the `CongestionControlAlgorithm` enum:
- `CongestionControlAlgorithm::Cubic` (Default): Implements CUBIC congestion control using a cubic window growth function, clamped to the profile's `max_cwnd`.
- `CongestionControlAlgorithm::NewReno`: Implements standard QUIC congestion control and packet pacing (RFC 9002).
- `CongestionControlAlgorithm::ConstantWindow`: Disables dynamic pacing by maintaining a large fixed congestion window (useful for benchmarks or controlled high-speed networks).

### Setting Congestion Control

You can specify the default congestion control algorithm on `QuicClient` and `QuicServer` before establishing connections:

```cpp
// Configure client to use CUBIC
client.SetCongestionControlAlgorithm(cppquic::CongestionControlAlgorithm::Cubic);

// Configure server to use ConstantWindow
server.SetCongestionControlAlgorithm(cppquic::CongestionControlAlgorithm::ConstantWindow);
```

### Inspecting Congestion Controller State

For debugging or metrics collection, you can query congestion window details from an active connection:

```cpp
auto conn = client.GetConnection();
if (conn) {
    auto* cc = conn->GetCongestionController();
    if (cc) {
        std::cout << "CC Algorithm: " << cc->GetName() << "\n"
                  << "Congestion Window: " << cc->GetCongestionWindow() << " bytes\n"
                  << "Bytes in Flight: " << cc->GetBytesInFlight() << " bytes" << std::endl;
    }
}
```

## QUIC Profiles & Performance Tuning

`QuicProfile` encapsulates protocol flow control limits, congestion control algorithms, datagram MTU settings, stream limits, and underlying UDP transport socket profiles (`cppudpnet::UdpProfile`).

### Profile Parameters

| Field | Type | Description | Default |
|-------|------|-------------|---------|
| `cc_algorithm` | `CongestionControlAlgorithm` | Congestion control algorithm (`Cubic`, `NewReno`, `ConstantWindow`) | `Cubic` |
| `initial_cwnd` | `size_t` | Initial congestion window size (bytes) | `10 * 1200` (12 KB) |
| `max_cwnd` | `size_t` | Maximum congestion window cap (bytes) | `16 MB` |
| `max_datagram_size` | `size_t` | Maximum datagram payload size (bytes) | `1200` |
| `initial_max_data` | `uint64_t` | Initial connection-level flow control receive window | `1 MB` |
| `initial_max_stream_data` | `uint64_t` | Initial stream-level flow control receive window | `64 KB` |
| `max_streams_bidi` | `uint64_t` | Initial limit on concurrent bidirectional streams | `100` |
| `max_streams_uni` | `uint64_t` | Initial limit on concurrent unidirectional streams | `100` |
| `ack_delay_exponent` | `uint64_t` | Exponent used to decode ACK Delay field | `3` |
| `ack_packet_tolerance` | `uint64_t` | Delayed ACK threshold (number of packets received before sending an ACK) | `2` |
| `active_connection_id_limit` | `uint64_t` | Limit on active destination connection IDs | `2` |
| `pacing_burst_packets` | `size_t` | Number of packets to send in a burst before applying pacing delay | `8` |
| `pacing_delay_us` | `uint64_t` | Microseconds of pacing delay applied after each burst | `50` |
| `udp_profile` | `cppudpnet::UdpProfile` | Underneath socket buffer & I/O profile | Default UDP profile |

### Preset Profiles

`cpp-quic` provides factory methods for common networking environments:

1. **`QuicProfile::HighThroughput()`**
   - Ideal for high-speed local networks, bulk file transfers, and benchmarks.
   - Initial CWND: `64 * 1200` (~76.8 KB), Max CWND: `128 MB`, Initial Max Data / Stream Data: `128 MB`.
   - Max Streams: `1000` bidi / `1000` uni.
   - Pacing: Burst `8` packets, delay `50` us.
   - ACK Tolerance: `10` packets.
   - UDP Profile: `cppudpnet::UdpProfile::HighThroughput()`.

2. **`QuicProfile::HighLatency()`**
   - Tuned for long-fat pipes (satellites, WANs, inter-datacenter links with high RTT).
   - Datagram size: `1400` bytes, Initial CWND: `20 * 1400` (28 KB), Max CWND: `32 MB`.
   - Initial Max Data / Stream Data: `64 MB`.
   - Pacing: Burst `8` packets, delay `100` us.
   - ACK Tolerance: `4` packets.
   - UDP Profile: `cppudpnet::UdpProfile::HighLatency()`.

3. **`QuicProfile::LowBandwidth()`**
   - Designed for constrained, low-throughput, or cellular networks.
   - Congestion Control: `NewReno`, Initial CWND: `4 * 1200` (4.8 KB), Max CWND: `2 MB`.
   - Initial Max Data: `2 MB`, Initial Max Stream Data: `1 MB`, Max Streams: `10`.
   - Pacing: Burst `4` packets, delay `150` us.
   - ACK Tolerance: `2` packets.
   - UDP Profile: `cppudpnet::UdpProfile::LowBandwidth()`.

4. **`QuicProfile::ReliableLAN()`**
   - Optimized for low-loss local area networks with high MTU.
   - Datagram size: `1450` bytes, Initial CWND: `16 * 1450` (23.2 KB), Max CWND: `16 MB`.
   - Initial Max Data: `32 MB`, Initial Max Stream Data: `16 MB`.
   - Pacing: Burst `16` packets, delay `20` us.
   - ACK Tolerance: `10` packets.
   - UDP Profile: `cppudpnet::UdpProfile::ReliableLAN()`.

### Applying Profiles

Profiles can be configured on the server, client, or an active connection:

```cpp
// Set profile on server (applies to all future accepted connections)
server.SetQuicProfile(cppquic::QuicProfile::HighThroughput());

// Set profile on client (applies to connections initiated by this client)
client.SetQuicProfile(cppquic::QuicProfile::HighThroughput());

// Apply or update profile dynamically on an active QuicConnection
auto conn = client.GetConnection();
if (conn) {
    conn->ApplyProfile(cppquic::QuicProfile::ReliableLAN());
}
```

### Custom Profiles

You can construct and customize a `QuicProfile` struct manually:

```cpp
cppquic::QuicProfile custom;
custom.cc_algorithm = cppquic::CongestionControlAlgorithm::Cubic;
custom.initial_cwnd = 32 * 1200;
custom.max_cwnd = 64 * 1024 * 1024;
custom.initial_max_data = 64 * 1024 * 1024;
custom.initial_max_stream_data = 16 * 1024 * 1024;
custom.pacing_burst_packets = 16;
custom.pacing_delay_us = 10;

client.SetQuicProfile(custom);
```

## Graceful Close

To close a connection gracefully:

```cpp
client.Disconnect();  // Sends CONNECTION_CLOSE frame
```

The server can also close connections, which will be received by the client and trigger state transitions. Transport-level closes (frame type `0x1c`) and application-level closes (frame type `0x1d`) are kept separate on the wire.

<hr>
[< Previous: Basic Usage](./basic-usage.html) | [🏠 Home](./) | [Next: Performance Metrics >](./performance-metrics.html)
