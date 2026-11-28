---
layout: default
---

[< Previous: Performance Metrics](./performance-metrics.html) | [🏠 Home](./)
<hr>

# Architecture & Examples

`cpp-quic` is designed as a layered protocol implementation, with the QUIC layer sitting cleanly on top of `cpp-udpnet`'s UDP transport.

## Protocol Stack

```
┌─────────────────────────────────────────┐
│        Application (Your Code)          │
├─────────────────────────────────────────┤
│      QuicServer / QuicClient            │
│  (Connection mgmt, stream dispatch)     │
├─────────────────────────────────────────┤
│         QuicConnection                  │
│  (Handshake, ACKs, retransmission,      │
│   packet numbers, stream mux)           │
├─────────────────────────────────────────┤
│           QuicStream                    │
│  (Ordered byte-stream, flow control,    │
│   FIN handling, reassembly)             │
├─────────────────────────────────────────┤
│  QuicPacket (Serialization/Deser)       │
├─────────────────────────────────────────┤
│     cpp-udpnet (UdpListener/Sender)     │
│  (UDP transport, socket mgmt, polling)  │
├─────────────────────────────────────────┤
│          OS UDP Sockets                 │
└─────────────────────────────────────────┘
```

## Threading Model & Event Loop

`cpp-quic` is built around an event-driven architecture powered by `cpp-pubsub` and `cpp-asyncworker` to maximize performance and avoid blocking:

1. **I/O Polling Loop** (via `cpp-udpnet`): A background thread polls the UDP socket, reads incoming packets, processes the QUIC protocol layer, and publishes events (e.g., connection events, stream data events) to an internal event broker.
2. **Event Worker Thread** (via `cpp-pubsub`): A background thread monitors the event broker, dispatches events to subscribers, and drives the protocol's maintenance ticks (running every 10ms to handle packet retransmissions, pacing, idle timeouts, and connection cleanup).
3. **Asynchronous Callback Dispatch** (via `cpp-asyncworker`): Application-level callbacks (such as the connection handler, stream data handler, and flow control handler) are enqueued to an internal thread pool. This ensures that user code does not block the time-critical I/O or protocol maintenance loops.

> [!WARNING]
> Because application callbacks run asynchronously on thread pool threads, your callback code must be thread-safe when accessing shared application state.

### Packet Pipeline

When a datagram arrives at the server:

1. `UdpListener` receives the raw bytes from the UDP socket.
2. The QUIC layer deserializes the bytes into a `QuicPacket`.
3. The packet's connection ID is used to look up the `QuicConnection`.
4. Each frame in the packet is processed:
   - **CRYPTO** → Reassemble crypto fragments in order per encryption level (RFC 9000 §7.4) and feed the data into TLS to drive the handshake.
   - **STREAM** → Deliver data to the target `QuicStream`, send ACK in the corresponding packet number space.
   - **ACK** → Process RFC 9000-compliant ACK ranges (gaps and lengths) and remove acknowledged packets from the retransmission queue.
   - **PING** → Touch connection activity, send ACK
   - **CONNECTION_CLOSE** → Transition connection to Closed
   - **RESET_STREAM** → Reset the target stream
   - **PATH_CHALLENGE** → Respond with a PATH_RESPONSE frame
   - **PATH_RESPONSE** → Validate path and update active path status
   - **STOP_SENDING** → Reset stream and send a RESET_STREAM frame
   - **MAX_DATA** / **MAX_STREAM_DATA** → Update flow control send limits and trigger queued packet generation
   - **MAX_STREAMS** → Raise the peer's stream-count limit
   - **NEW_CONNECTION_ID** → Store a spare peer connection ID and its reset token, retiring IDs below `retire_prior_to`
   - **RETIRE_CONNECTION_ID** → Stop routing one of our connection IDs and issue a replacement
   - **HANDSHAKE_DONE** → Confirm client connection handshake completion (sent by the server once the handshake is confirmed)

Before frames are processed, short-header packets are checked for a flipped Key Phase bit. If it has flipped, the next 1-RTT keys are derived and tried (RFC 9001 §6). Coalesced datagrams are split into their individual packets, and parsing stops at trailing padding.

## Built-in Safety Limits

The protocol layer bounds resources that a peer could otherwise grow without limit:

- Expanded ACK ranges are capped (65,536 packets per ACK frame) and received-packet history is trimmed (1,024 per packet number space).
- 1-RTT packets that arrive before keys are ready are buffered, up to 64 packets / 128 KB.
- Overlapping STREAM and CRYPTO data is trimmed during reassembly to prevent stalls, and closed streams and retired connection-ID mappings are cleaned up.
- Peer stream limits, stream directionality, final sizes, flow-control bounds, connection-ID limits and transport parameters are enforced. Violations close the connection with the matching transport error, and no further frames in that packet are processed.
- 0-RTT packets are discarded, and 1-RTT data is never protected with Initial keys or sent in plaintext.

## Included Examples

The `examples/` directory contains several complete, buildable programs:

- **`server.cpp`**: Demonstrates setting up a `QuicServer`, accepting connections, handling stream data with echo logic, and subscribing to connection events.
- **`client.cpp`**: Shows how to use `QuicClient` to connect to a server, open a bidirectional stream, and send/receive data. It calls `SetAllowSelfSigned(true)` because the example server uses a self-signed certificate.
- **`stream_transfer.cpp`**: Demonstrates multi-stream concurrent data transfer with performance metrics.
- **`throughput.cpp`**: Measures QUIC throughput using `QuicProfile::HighThroughput()` with detailed metrics including retransmissions, peak/average throughput, backpressure mode, and packet counts.

To build the examples, configure CMake from the project root:

```bash
cmake -S . -B build
cmake --build build -j
```

Executables are written to `build/examples/` (`quic_server`, `quic_client`, `quic_stream_transfer`, `quic_throughput`). Run `ctest --test-dir build` to run the unit tests.

<hr>
[< Previous: Performance Metrics](./performance-metrics.html) | [🏠 Home](./)
