---
layout: default
---

[< Previous: Getting Started](./getting-started.html) | [🏠 Home](./) | [Next: Advanced Usage >](./advanced-usage.html)
<hr>

# Basic Usage (Server)

The `QuicServer` class accepts incoming QUIC connections and dispatches stream data to handlers.

## Starting the Server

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
            // Echo back on the same stream
            server.SendOnStream(conn, stream_id, "Echo: " + text, fin);
        });

    try {
        server.Start();
        std::cout << "Server running. Press Enter to stop." << std::endl;
        std::cin.get();
        server.Stop();
    } catch (const std::exception& e) {
        std::cerr << "Failed: " << e.what() << std::endl;
    }

    return 0;
}
```

## Dynamic Port Discovery

Bind to port `0` to let the OS assign a port, then discover it:

```cpp
cppquic::QuicServer server(0);
server.Start();

uint16_t port = server.GetLocalPort();
std::cout << "Server listening on port: " << port << std::endl;
```

## Connection Handler

You can register a handler that fires whenever a new QUIC connection is established:

```cpp
server.SetConnectionHandler(
    [](std::shared_ptr<cppquic::QuicConnection> conn) {
        std::cout << "New connection from " << conn->GetPeer().ToString()
                  << " [" << conn->GetLocalConnectionId().ToHex() << "]" << std::endl;
    });
```

## Error Handling

`cpp-quic` splits error handling into two categories:

1. **Synchronous Errors**: Methods like `Start()` throw `std::runtime_error` on failure.
2. **Asynchronous Errors**: Background errors are dispatched via the error handler callback.

```cpp
server.SetErrorHandler([](int error_code, const std::string& message) {
    std::cerr << "Error [" << error_code << "]: " << message << std::endl;
});
```

## Connection Lifecycle Events

Subscribe to connection events using the PubSub broker:

```cpp
cpppubsub::Worker worker;
auto sub = server.GetEventBroker()
    .Subscribe<cppquic::ConnectionEvent>("connection_events");

worker.AddSubscription<cppquic::ConnectionEvent>(
    sub, [](const cppquic::ConnectionEvent& event) {
        if (event.state == cppquic::ConnectionState::Connected) {
            std::cout << "Connected: " << event.peer.ToString() << std::endl;
        } else {
            std::cout << "Closed: " << event.peer.ToString() << std::endl;
        }
    });

worker.Start();
```

## Logging

Configure a global logger callback:

```cpp
cppquic::SetLogger([](cppquic::LogSeverity severity, const std::string& className,
                      const std::string& message) {
    std::string sevStr;
    switch (severity) {
        case cppquic::LogSeverity::Debug: sevStr = "DEBUG"; break;
        case cppquic::LogSeverity::Info:  sevStr = "INFO"; break;
        case cppquic::LogSeverity::Warn:  sevStr = "WARN"; break;
        case cppquic::LogSeverity::Error: sevStr = "ERROR"; break;
    }
    std::cout << "[" << sevStr << "] " << className << ": " << message << std::endl;
});
```

## Server Configuration

### TLS Certificate
On construction the server generates a self-signed certificate (ECDSA prime256v1 by default) so it works out of the box. Clients verify certificates by default, so they must call `SetAllowSelfSigned(true)` to connect to it (see [Advanced Usage](./advanced-usage.html#tls-configuration--certificate-verification)).

```cpp
// Bind address and self-signed certificate type can be chosen at construction
cppquic::QuicServer server(4433, "0.0.0.0", cppquic::SelfSignedCertType::RSA);

// For production, load a real certificate chain and private key (PEM).
// Throws std::runtime_error if a file cannot be loaded or the key does not match.
server.SetCertificate("server.crt", "server.key");
```

The server negotiates TLS 1.3 only, with the `TLS_AES_128_GCM_SHA256` and `TLS_AES_256_GCM_SHA384` cipher suites.

### ALPN Configuration
Configure the application-layer protocols supported by the server (default: `{"h3"}`). Call this before `Start()`; afterwards it throws `std::runtime_error`.

```cpp
server.SetAlpnProtos({"h3", "h3-29"});
```

### QUIC Profile Configuration
Apply optimized profile settings for transport parameters, congestion control, datagram limits, and underlying UDP listener profiles.

```cpp
// Apply high-throughput preset to server
server.SetQuicProfile(cppquic::QuicProfile::HighThroughput());

// Inspect active profile parameters
const auto& profile = server.GetQuicProfile();
std::cout << "Max stream data: " << profile.initial_max_stream_data << std::endl;
```

### Idle Timeout
Connections idle longer than the specified duration are automatically closed.

```cpp
server.SetIdleTimeout(std::chrono::seconds(60));  // Default: 60s
```

### Socket Buffer Sizes
Configure the kernel socket receive and send buffers.

```cpp
server.SetRecvBufferSize(262144);  // 256 KB
server.SetSendBufferSize(262144);  // 256 KB
```

### Connection IDs
Locally issued connection IDs are 8 bytes by default. Any length from 1 to 20 bytes can be used; other values fall back to 8.

```cpp
server.SetLocalCidLength(16);
```

### Stateless Reset Secret
Stateless reset tokens are derived from the connection ID and a private 32-byte secret, which is random by default. Each connection's token is sent to the client in the `stateless_reset_token` transport parameter. Set a fixed secret if a restarted server, or another server in a cluster, needs to produce the same tokens. Keep the secret private.

```cpp
server.SetStatelessResetSecret(my_32_byte_secret);
```

Stateless resets are rate-limited (at most one every 20 ms) and are never larger than the packet that triggered them.

### Flow Control
Automatic flow control is on by default: received stream data is consumed and `MAX_DATA` / `MAX_STREAM_DATA` updates are sent as the windows drain. You can also be told when the peer opens up more send credit:

```cpp
server.SetAutoFlowControl(true);  // default

server.SetFlowControlHandler([](std::shared_ptr<cppquic::QuicConnection> conn) {
    // The peer raised a send limit on this connection: resume sending
});
```

## Inspecting Connections

```cpp
size_t n = server.GetActiveConnectionCount();
for (const auto& conn : server.GetConnections()) {
    std::cout << conn->GetPeer().ToString() << std::endl;
}
auto conn = server.GetConnection(connection_id);  // look up by connection ID
```

## Key Updates
After the handshake completes, either side can rotate 1-RTT packet protection keys (RFC 9001 §6). By default, a PING protected with the new keys is sent right away so the peer rotates too. The call returns `false` if the handshake has not finished or the previous update has not been acknowledged yet.

```cpp
bool rotated = server.InitiateKeyUpdate(conn);       // sends a PING
bool rotated2 = server.InitiateKeyUpdate(conn, false); // rotate without a PING
std::cout << "Key phase: " << conn->GetKeyPhase()
          << ", updates: " << conn->GetKeyUpdateCount() << std::endl;
```

<hr>
[< Previous: Getting Started](./getting-started.html) | [🏠 Home](./) | [Next: Advanced Usage >](./advanced-usage.html)
