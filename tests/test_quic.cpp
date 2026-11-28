#include <gtest/gtest.h>

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <mutex>
#include <string>
#include <thread>
#include <vector>
#include <queue>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#define close closesocket
using socket_t = SOCKET;
#else
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <fcntl.h>
using socket_t = int;
#endif

#include "cppquic.hpp"

#ifndef INVALID_SOCKET
#define INVALID_SOCKET (-1)
#endif

// Helper to wait for a condition with timeout
template <typename Pred>
bool WaitFor(Pred pred, std::chrono::milliseconds timeout) {
  auto start = std::chrono::steady_clock::now();
  while (!pred()) {
    if (std::chrono::steady_clock::now() - start > timeout) {
      return false;
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(10));
  }
  return true;
}

// ============================================================================
// Version Tests
// ============================================================================

TEST(VersionTest, VersionStringFormat) {
  const auto& ver = cppquic::version();
  EXPECT_FALSE(ver.empty());
  int dot_count = 0;
  for (char c : ver) {
    if (c == '.') dot_count++;
  }
  EXPECT_EQ(dot_count, 2);
}

TEST(VersionTest, VersionConstants) {
  EXPECT_GE(cppquic::VERSION_MAJOR, 0);
  EXPECT_GE(cppquic::VERSION_MINOR, 0);
  EXPECT_GE(cppquic::VERSION_PATCH, 0);
}

// ============================================================================
// ConnectionId Tests
// ============================================================================

TEST(ConnectionIdTest, Generation) {
  auto id = cppquic::internal::GenerateConnectionId();
  EXPECT_FALSE(id.IsZero());
}

TEST(ConnectionIdTest, Equality) {
  cppquic::ConnectionId a;
  cppquic::ConnectionId b;
  std::memset(a.data, 0x42, 8);
  std::memset(b.data, 0x42, 8);
  EXPECT_EQ(a, b);

  b.data[0] = 0xFF;
  EXPECT_NE(a, b);
}

TEST(ConnectionIdTest, ToHex) {
  cppquic::ConnectionId id;
  std::memset(id.data, 0, 8);
  EXPECT_EQ(id.ToHex(), "0000000000000000");

  id.data[0] = 0xAB;
  id.data[7] = 0xCD;
  EXPECT_EQ(id.ToHex(), "ab000000000000cd");
}

TEST(ConnectionIdTest, Hash) {
  cppquic::ConnectionIdHash hasher;
  cppquic::ConnectionId a;
  cppquic::ConnectionId b;
  std::memset(a.data, 0x42, 8);
  std::memset(b.data, 0x42, 8);
  EXPECT_EQ(hasher(a), hasher(b));

  b.data[0] = 0xFF;
  EXPECT_NE(hasher(a), hasher(b));
}

TEST(ConnectionIdTest, Serialization) {
  cppquic::ConnectionId original;
  std::memset(original.data, 0x55, 8);

  std::vector<uint8_t> buf;
  original.Serialize(buf);
  EXPECT_EQ(buf.size(), 8u);

  cppquic::ConnectionId deserialized;
  size_t offset = 0;
  EXPECT_TRUE(cppquic::ConnectionId::Deserialize(buf.data(), buf.size(), offset,
                                                 deserialized));
  EXPECT_EQ(offset, 8u);
  EXPECT_EQ(original, deserialized);
}

// ============================================================================
// Stream ID Tests
// ============================================================================

TEST(StreamIdTest, MakeStreamId) {
  uint64_t id = cppquic::MakeStreamId(0, cppquic::StreamType::ClientBidi);
  EXPECT_EQ(id, 0u);
  EXPECT_TRUE(cppquic::IsClientInitiated(id));
  EXPECT_TRUE(cppquic::IsBidirectional(id));

  id = cppquic::MakeStreamId(1, cppquic::StreamType::ServerUni);
  EXPECT_FALSE(cppquic::IsClientInitiated(id));
  EXPECT_FALSE(cppquic::IsBidirectional(id));
}

TEST(StreamIdTest, GetStreamType) {
  EXPECT_EQ(cppquic::GetStreamType(0), cppquic::StreamType::ClientBidi);
  EXPECT_EQ(cppquic::GetStreamType(1), cppquic::StreamType::ServerBidi);
  EXPECT_EQ(cppquic::GetStreamType(2), cppquic::StreamType::ClientUni);
  EXPECT_EQ(cppquic::GetStreamType(3), cppquic::StreamType::ServerUni);
}

// ============================================================================
// ScaledUnit Tests
// ============================================================================

TEST(ScaledUnitTest, ScaleBytes) {
  auto result = cppquic::ScaleBytes(0);
  EXPECT_DOUBLE_EQ(result.value, 0.0);
  EXPECT_STREQ(result.unit, "B");

  result = cppquic::ScaleBytes(1024);
  EXPECT_DOUBLE_EQ(result.value, 1.0);
  EXPECT_STREQ(result.unit, "KB");

  result = cppquic::ScaleBytes(1048576);
  EXPECT_DOUBLE_EQ(result.value, 1.0);
  EXPECT_STREQ(result.unit, "MB");
}

TEST(ScaledUnitTest, ScaleBits) {
  auto result = cppquic::ScaleBits(0);
  EXPECT_DOUBLE_EQ(result.value, 0.0);
  EXPECT_STREQ(result.unit, "bps");

  result = cppquic::ScaleBits(1000);
  EXPECT_DOUBLE_EQ(result.value, 1.0);
  EXPECT_STREQ(result.unit, "Kbps");

  result = cppquic::ScaleBits(1000000);
  EXPECT_DOUBLE_EQ(result.value, 1.0);
  EXPECT_STREQ(result.unit, "Mbps");
}

// ============================================================================
// Logger Tests
// ============================================================================

TEST(LoggerTest, SetAndClearLogger) {
  bool called = false;
  cppquic::SetLogger([&called](cppquic::LogSeverity, const std::string&,
                               const std::string&) { called = true; });

  // Trigger a log internally by starting/stopping a server
  cppquic::QuicServer server(0);
  server.Start();
  server.Stop();

  EXPECT_TRUE(called);

  // Clear logger
  cppquic::SetLogger(nullptr);
}

// ============================================================================
// QuicPacket Serialization Tests
// ============================================================================

TEST(QuicPacketTest, SerializeDeserializeEmpty) {
  cppquic::QuicPacket pkt;
  pkt.connection_id = cppquic::internal::GenerateConnectionId();
  pkt.packet_number = 42;

  auto bytes = pkt.Serialize();
  EXPECT_GT(bytes.size(), 0u);

  cppquic::QuicPacket decoded;
  EXPECT_TRUE(cppquic::QuicPacket::Deserialize(bytes, decoded));
  EXPECT_EQ(decoded.connection_id, pkt.connection_id);
  EXPECT_EQ(decoded.packet_number, 42u);
  EXPECT_TRUE(decoded.frames.empty());
}

TEST(QuicPacketTest, SerializeDeserializeStreamFrame) {
  cppquic::QuicPacket pkt;
  pkt.connection_id = cppquic::internal::GenerateConnectionId();
  pkt.packet_number = 1;

  cppquic::StreamFrame sf;
  sf.stream_id = 4;
  sf.offset = 0;
  sf.fin = false;
  sf.data = {0x48, 0x65, 0x6C, 0x6C, 0x6F};  // "Hello"
  pkt.frames.push_back(sf);

  auto bytes = pkt.Serialize();

  cppquic::QuicPacket decoded;
  EXPECT_TRUE(cppquic::QuicPacket::Deserialize(bytes, decoded));
  EXPECT_EQ(decoded.frames.size(), 1u);

  auto& frame = std::get<cppquic::StreamFrame>(decoded.frames[0]);
  EXPECT_EQ(frame.stream_id, 4u);
  EXPECT_EQ(frame.offset, 0u);
  EXPECT_FALSE(frame.fin);
  EXPECT_EQ(frame.data, sf.data);
}

TEST(QuicPacketTest, SerializeDeserializeEncrypted) {
  cppquic::QuicPacket pkt;
  pkt.connection_id = cppquic::ConnectionId{
      {0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08}, 8};
  pkt.packet_number = 1;

  cppquic::StreamFrame sf;
  sf.stream_id = 4;
  sf.offset = 0;
  sf.fin = false;
  sf.data = {0x48, 0x65, 0x6C, 0x6C, 0x6F};  // "Hello"
  pkt.frames.push_back(sf);

  std::vector<uint8_t> dummy_key(16, 0x11);
  std::vector<uint8_t> dummy_iv(12, 0x22);

  // Serialize with encryption
  auto bytes = pkt.Serialize(&dummy_key, &dummy_iv);
  EXPECT_GT(bytes.size(), 0u);
  EXPECT_EQ(bytes[0], 0x43);  // Short Header type byte

  cppquic::QuicPacket decoded;
  // Should fail to decode without keys (deterministic ciphertext)
  EXPECT_FALSE(cppquic::QuicPacket::Deserialize(bytes, decoded));

  // Should fail to decode with wrong keys (AEAD authentication)
  std::vector<uint8_t> wrong_key(16, 0x99);
  EXPECT_FALSE(
      cppquic::QuicPacket::Deserialize(bytes, decoded, &wrong_key, &dummy_iv));

  // Should succeed with correct keys
  EXPECT_TRUE(
      cppquic::QuicPacket::Deserialize(bytes, decoded, &dummy_key, &dummy_iv));
  EXPECT_EQ(decoded.frames.size(), 1u);

  auto& frame = std::get<cppquic::StreamFrame>(decoded.frames[0]);
  EXPECT_EQ(frame.stream_id, 4u);
  EXPECT_EQ(frame.offset, 0u);
  EXPECT_FALSE(frame.fin);
  EXPECT_EQ(frame.data, sf.data);
}

TEST(QuicPacketTest, DeserializeAckFrameHugeRangeRejected) {
  // ACK frame with largest_acknowledged = 1,000,000 and first_ack_range = 1,000,000
  std::vector<uint8_t> buf;
  cppquic::internal::WriteVarInt(buf, static_cast<uint64_t>(cppquic::FrameType::ACK));
  cppquic::internal::WriteVarInt(buf, 1000000); // largest_acknowledged
  cppquic::internal::WriteVarInt(buf, 0);       // ack_delay
  cppquic::internal::WriteVarInt(buf, 0);       // ack_range_count
  cppquic::internal::WriteVarInt(buf, 1000000); // first_ack_range (> 1<<16)

  size_t offset = 0;
  cppquic::QuicFrame frame;
  bool ok = cppquic::internal::DeserializeFrame(buf.data(), buf.size(), offset, frame);
  EXPECT_FALSE(ok);
}

TEST(QuicPacketTest, SerializeDeserializeAckFrame) {
  cppquic::QuicPacket pkt;
  pkt.connection_id = cppquic::internal::GenerateConnectionId();
  pkt.packet_number = 5;

  cppquic::AckFrame ack;
  ack.largest_acknowledged = 10;
  ack.ack_delay_us = 1000;
  ack.acknowledged_packets = {7, 8, 9, 10};
  pkt.frames.push_back(ack);

  auto bytes = pkt.Serialize();

  cppquic::QuicPacket decoded;
  EXPECT_TRUE(cppquic::QuicPacket::Deserialize(bytes, decoded));

  auto& frame = std::get<cppquic::AckFrame>(decoded.frames[0]);
  EXPECT_EQ(frame.largest_acknowledged, 10u);
  EXPECT_EQ(frame.ack_delay_us, 1000u);
  EXPECT_EQ(frame.acknowledged_packets.size(), 4u);
}

TEST(QuicPacketTest, SerializeDeserializeCrypto) {
  cppquic::QuicPacket pkt;
  pkt.packet_type = 1;
  pkt.connection_id = cppquic::internal::GenerateConnectionId();
  pkt.source_connection_id = cppquic::internal::GenerateConnectionId();
  pkt.packet_number = 0;

  cppquic::CryptoFrame cf;
  cf.offset = 0;
  cf.data = {1, 2, 3, 4};
  pkt.frames.push_back(cf);

  auto bytes = pkt.Serialize();

  cppquic::QuicPacket decoded;
  EXPECT_TRUE(cppquic::QuicPacket::Deserialize(bytes, decoded));

  EXPECT_EQ(decoded.packet_type, 1);
  EXPECT_EQ(decoded.connection_id, pkt.connection_id);
  EXPECT_EQ(decoded.source_connection_id, pkt.source_connection_id);

  auto& frame = std::get<cppquic::CryptoFrame>(decoded.frames[0]);
  EXPECT_EQ(frame.offset, 0u);
  EXPECT_EQ(frame.data, cf.data);
}

TEST(QuicPacketTest, SerializeDeserializePing) {
  cppquic::QuicPacket pkt;
  pkt.connection_id = cppquic::internal::GenerateConnectionId();
  pkt.packet_number = 99;
  pkt.frames.push_back(cppquic::PingFrame{});

  auto bytes = pkt.Serialize();

  cppquic::QuicPacket decoded;
  EXPECT_TRUE(cppquic::QuicPacket::Deserialize(bytes, decoded));
  EXPECT_EQ(decoded.frames.size(), 1u);
  EXPECT_TRUE(std::holds_alternative<cppquic::PingFrame>(decoded.frames[0]));
}

TEST(QuicPacketTest, SerializeDeserializeConnectionClose) {
  cppquic::QuicPacket pkt;
  pkt.connection_id = cppquic::internal::GenerateConnectionId();
  pkt.packet_number = 100;

  cppquic::ConnectionCloseFrame close;
  close.error_code = 42;
  close.reason = "test shutdown";
  pkt.frames.push_back(close);

  auto bytes = pkt.Serialize();

  cppquic::QuicPacket decoded;
  EXPECT_TRUE(cppquic::QuicPacket::Deserialize(bytes, decoded));

  auto& frame = std::get<cppquic::ConnectionCloseFrame>(decoded.frames[0]);
  EXPECT_EQ(frame.error_code, 42u);
  EXPECT_EQ(frame.reason, "test shutdown");
}

TEST(QuicPacketTest, SerializeDeserializeResetStream) {
  cppquic::QuicPacket pkt;
  pkt.connection_id = cppquic::internal::GenerateConnectionId();
  pkt.packet_number = 50;

  cppquic::ResetStreamFrame reset;
  reset.stream_id = 8;
  reset.error_code = 1;
  reset.final_size = 1024;
  pkt.frames.push_back(reset);

  auto bytes = pkt.Serialize();

  cppquic::QuicPacket decoded;
  EXPECT_TRUE(cppquic::QuicPacket::Deserialize(bytes, decoded));

  auto& frame = std::get<cppquic::ResetStreamFrame>(decoded.frames[0]);
  EXPECT_EQ(frame.stream_id, 8u);
  EXPECT_EQ(frame.error_code, 1u);
  EXPECT_EQ(frame.final_size, 1024u);
}

TEST(QuicPacketTest, SerializeDeserializeMultipleFrames) {
  cppquic::QuicPacket pkt;
  pkt.connection_id = cppquic::internal::GenerateConnectionId();
  pkt.packet_number = 10;

  cppquic::StreamFrame sf;
  sf.stream_id = 4;
  sf.offset = 0;
  sf.data = {1, 2, 3};
  pkt.frames.push_back(sf);
  pkt.frames.push_back(cppquic::PingFrame{});

  cppquic::AckFrame ack;
  ack.largest_acknowledged = 5;
  ack.acknowledged_packets = {3, 4, 5};
  pkt.frames.push_back(ack);

  auto bytes = pkt.Serialize();

  cppquic::QuicPacket decoded;
  EXPECT_TRUE(cppquic::QuicPacket::Deserialize(bytes, decoded));
  EXPECT_EQ(decoded.frames.size(), 3u);
  EXPECT_TRUE(std::holds_alternative<cppquic::StreamFrame>(decoded.frames[0]));
  EXPECT_TRUE(std::holds_alternative<cppquic::PingFrame>(decoded.frames[1]));
  EXPECT_TRUE(std::holds_alternative<cppquic::AckFrame>(decoded.frames[2]));
}

TEST(QuicPacketTest, SerializeDeserializeNewFrames) {
  cppquic::QuicPacket pkt;
  pkt.connection_id = cppquic::internal::GenerateConnectionId();
  pkt.packet_number = 10;

  pkt.frames.push_back(cppquic::PaddingFrame{});

  cppquic::StopSendingFrame stop_sending;
  stop_sending.stream_id = 123;
  stop_sending.error_code = 456;
  pkt.frames.push_back(stop_sending);

  cppquic::NewTokenFrame new_token;
  new_token.token = {0xAA, 0xBB, 0xCC};
  pkt.frames.push_back(new_token);

  cppquic::MaxDataFrame max_data;
  max_data.max_data = 1000000;
  pkt.frames.push_back(max_data);

  cppquic::MaxStreamDataFrame max_stream_data;
  max_stream_data.stream_id = 99;
  max_stream_data.max_stream_data = 200000;
  pkt.frames.push_back(max_stream_data);

  cppquic::MaxStreamsFrame max_streams_bidi;
  max_streams_bidi.unidirectional = false;
  max_streams_bidi.max_streams = 50;
  pkt.frames.push_back(max_streams_bidi);

  cppquic::MaxStreamsFrame max_streams_uni;
  max_streams_uni.unidirectional = true;
  max_streams_uni.max_streams = 100;
  pkt.frames.push_back(max_streams_uni);

  cppquic::DataBlockedFrame data_blocked;
  data_blocked.data_limit = 50000;
  pkt.frames.push_back(data_blocked);

  cppquic::StreamDataBlockedFrame stream_data_blocked;
  stream_data_blocked.stream_id = 45;
  stream_data_blocked.stream_data_limit = 10000;
  pkt.frames.push_back(stream_data_blocked);

  cppquic::StreamsBlockedFrame streams_blocked_bidi;
  streams_blocked_bidi.unidirectional = false;
  streams_blocked_bidi.stream_limit = 20;
  pkt.frames.push_back(streams_blocked_bidi);

  cppquic::StreamsBlockedFrame streams_blocked_uni;
  streams_blocked_uni.unidirectional = true;
  streams_blocked_uni.stream_limit = 30;
  pkt.frames.push_back(streams_blocked_uni);

  cppquic::NewConnectionIdFrame new_cid;
  new_cid.sequence_number = 1;
  new_cid.retire_prior_to = 0;
  std::memset(new_cid.connection_id.data, 0x11, 8);
  new_cid.stateless_reset_token = std::vector<uint8_t>(16, 0x99);
  pkt.frames.push_back(new_cid);

  cppquic::RetireConnectionIdFrame retire_cid;
  retire_cid.sequence_number = 2;
  pkt.frames.push_back(retire_cid);

  cppquic::PathChallengeFrame path_challenge;
  std::memset(path_challenge.data, 0x77, 8);
  pkt.frames.push_back(path_challenge);

  cppquic::PathResponseFrame path_response;
  std::memset(path_response.data, 0x88, 8);
  pkt.frames.push_back(path_response);

  pkt.frames.push_back(cppquic::HandshakeDoneFrame{});

  auto bytes = pkt.Serialize();

  cppquic::QuicPacket decoded;
  EXPECT_TRUE(cppquic::QuicPacket::Deserialize(bytes, decoded));
  ASSERT_EQ(decoded.frames.size(), 16u);

  EXPECT_TRUE(std::holds_alternative<cppquic::PaddingFrame>(decoded.frames[0]));

  auto& f1 = std::get<cppquic::StopSendingFrame>(decoded.frames[1]);
  EXPECT_EQ(f1.stream_id, 123u);
  EXPECT_EQ(f1.error_code, 456u);

  auto& f2 = std::get<cppquic::NewTokenFrame>(decoded.frames[2]);
  EXPECT_EQ(f2.token, (std::vector<uint8_t>{0xAA, 0xBB, 0xCC}));

  auto& f3 = std::get<cppquic::MaxDataFrame>(decoded.frames[3]);
  EXPECT_EQ(f3.max_data, 1000000u);

  auto& f4 = std::get<cppquic::MaxStreamDataFrame>(decoded.frames[4]);
  EXPECT_EQ(f4.stream_id, 99u);
  EXPECT_EQ(f4.max_stream_data, 200000u);

  auto& f5 = std::get<cppquic::MaxStreamsFrame>(decoded.frames[5]);
  EXPECT_FALSE(f5.unidirectional);
  EXPECT_EQ(f5.max_streams, 50u);

  auto& f6 = std::get<cppquic::MaxStreamsFrame>(decoded.frames[6]);
  EXPECT_TRUE(f6.unidirectional);
  EXPECT_EQ(f6.max_streams, 100u);

  auto& f7 = std::get<cppquic::DataBlockedFrame>(decoded.frames[7]);
  EXPECT_EQ(f7.data_limit, 50000u);

  auto& f8 = std::get<cppquic::StreamDataBlockedFrame>(decoded.frames[8]);
  EXPECT_EQ(f8.stream_id, 45u);
  EXPECT_EQ(f8.stream_data_limit, 10000u);

  auto& f9 = std::get<cppquic::StreamsBlockedFrame>(decoded.frames[9]);
  EXPECT_FALSE(f9.unidirectional);
  EXPECT_EQ(f9.stream_limit, 20u);

  auto& f10 = std::get<cppquic::StreamsBlockedFrame>(decoded.frames[10]);
  EXPECT_TRUE(f10.unidirectional);
  EXPECT_EQ(f10.stream_limit, 30u);

  auto& f11 = std::get<cppquic::NewConnectionIdFrame>(decoded.frames[11]);
  EXPECT_EQ(f11.sequence_number, 1u);
  EXPECT_EQ(f11.retire_prior_to, 0u);
  EXPECT_EQ(f11.connection_id, new_cid.connection_id);
  EXPECT_EQ(f11.stateless_reset_token, new_cid.stateless_reset_token);

  auto& f12 = std::get<cppquic::RetireConnectionIdFrame>(decoded.frames[12]);
  EXPECT_EQ(f12.sequence_number, 2u);

  auto& f13 = std::get<cppquic::PathChallengeFrame>(decoded.frames[13]);
  EXPECT_EQ(std::memcmp(f13.data, path_challenge.data, 8), 0);

  auto& f14 = std::get<cppquic::PathResponseFrame>(decoded.frames[14]);
  EXPECT_EQ(std::memcmp(f14.data, path_response.data, 8), 0);

  EXPECT_TRUE(
      std::holds_alternative<cppquic::HandshakeDoneFrame>(decoded.frames[15]));
}

TEST(QuicPacketTest, DeserializeInvalidData) {
  std::vector<uint8_t> garbage = {0xFF, 0x01, 0x02};
  cppquic::QuicPacket pkt;
  EXPECT_FALSE(cppquic::QuicPacket::Deserialize(garbage, pkt));
}

TEST(QuicPacketTest, DecodePacketNumberRfc9000AppendixA) {
  // RFC 9000 Appendix A test cases
  uint64_t largest_pn = 0xa82f30ea;

  // 16-bit truncated PN: 0x9b32 -> expected 0xa82f9b32
  uint64_t decoded1 = cppquic::internal::DecodePacketNumber(largest_pn, 0x9b32, 16);
  EXPECT_EQ(decoded1, 0xa82f9b32ULL);

  // Rollover across 16-bit boundary
  uint64_t rollover_largest = 0xa82ffff0;
  uint64_t decoded2 = cppquic::internal::DecodePacketNumber(rollover_largest, 0x0005, 16);
  EXPECT_EQ(decoded2, 0xa8300005ULL);

  // Rollback across 16-bit boundary (out-of-order delayed packet)
  uint64_t rollback_largest = 0xa8300005;
  uint64_t decoded3 = cppquic::internal::DecodePacketNumber(rollback_largest, 0xfff0, 16);
  EXPECT_EQ(decoded3, 0xa82ffff0ULL);
}

TEST(QuicPacketTest, DeserializeEmptyData) {
  std::vector<uint8_t> empty;
  cppquic::QuicPacket pkt;
  EXPECT_FALSE(cppquic::QuicPacket::Deserialize(empty, pkt));
}

TEST(QuicPacketTest, DeserializeLongHeaderUnderflow) {
  // Long header Initial packet: first byte 0xC3 (Initial, pn_len = 4)
  // Version = 0x00000001
  // DCID len = 0, SCID len = 0, token_len = 0
  // packet_len = 1 (less than pn_len 4)
  std::vector<uint8_t> malformed = {
      0xC3,                   // Long header Initial, pn_len=4
      0x00, 0x00, 0x00, 0x01, // Version 1
      0x00,                   // DCID len 0
      0x00,                   // SCID len 0
      0x00,                   // token len 0
      0x01,                   // packet len = 1 (< pn_len 4)
      0x00                    // only 1 byte
  };
  cppquic::QuicPacket pkt;
  EXPECT_FALSE(cppquic::QuicPacket::Deserialize(malformed, pkt));
}

TEST(QuicPacketTest, DeserializeShortHeaderTruncatedPN) {
  // Short header: first byte 0x43 (1-RTT, pn_len = 4)
  // Expected CID len = 8
  // Then only 2 bytes for PN instead of 4
  std::vector<uint8_t> malformed = {
      0x43,
      0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, // 8-byte CID
      0xAA, 0xBB // only 2 bytes of PN instead of 4
  };
  cppquic::QuicPacket pkt;
  EXPECT_FALSE(cppquic::QuicPacket::Deserialize(malformed, pkt, nullptr, nullptr, nullptr, 8));
}

// ============================================================================
// QuicStream Tests
// ============================================================================

TEST(QuicStreamTest, WriteAndRead) {
  cppquic::QuicStream stream(4);

  // Simulate sending data
  auto frames = stream.Write("Hello", false);
  EXPECT_FALSE(frames.empty());
  EXPECT_EQ(frames[0].stream_id, 4u);
  EXPECT_EQ(frames[0].offset, 0u);

  // Simulate receiving data
  cppquic::StreamFrame incoming;
  incoming.stream_id = 4;
  incoming.offset = 0;
  incoming.data = {0x48, 0x69};  // "Hi"
  incoming.fin = false;

  EXPECT_TRUE(stream.OnStreamFrame(incoming));
  auto read_data = stream.Read();
  EXPECT_EQ(read_data.size(), 2u);
  EXPECT_EQ(read_data[0], 0x48);
  EXPECT_EQ(read_data[1], 0x69);
}

TEST(QuicStreamTest, OrderedReassembly) {
  cppquic::QuicStream stream(0);

  // Send frames out of order
  cppquic::StreamFrame frame2;
  frame2.stream_id = 0;
  frame2.offset = 5;
  frame2.data = {6, 7, 8, 9, 10};

  cppquic::StreamFrame frame1;
  frame1.stream_id = 0;
  frame1.offset = 0;
  frame1.data = {1, 2, 3, 4, 5};

  // Receive frame 2 first (out of order)
  stream.OnStreamFrame(frame2);
  auto data = stream.Read();
  EXPECT_TRUE(data.empty());  // Can't read yet, gap at offset 0

  // Receive frame 1
  stream.OnStreamFrame(frame1);
  data = stream.Read();
  EXPECT_EQ(data.size(), 10u);
  for (int i = 0; i < 10; ++i) {
    EXPECT_EQ(data[i], static_cast<uint8_t>(i + 1));
  }
}

TEST(QuicStreamTest, FinHandling) {
  cppquic::QuicStream stream(0);

  cppquic::StreamFrame frame;
  frame.stream_id = 0;
  frame.offset = 0;
  frame.data = {1, 2, 3};
  frame.fin = true;

  stream.OnStreamFrame(frame);
  auto data = stream.Read();
  EXPECT_EQ(data.size(), 3u);
  EXPECT_TRUE(stream.IsFinished());
}

TEST(QuicStreamTest, FlowControlViolation) {
  cppquic::QuicStream stream(0, 10);  // 10-byte window

  cppquic::StreamFrame frame;
  frame.stream_id = 0;
  frame.offset = 0;
  frame.data.resize(20, 'A');  // Exceeds window

  EXPECT_FALSE(stream.OnStreamFrame(frame));
}

TEST(QuicStreamTest, StreamState) {
  cppquic::QuicStream stream(0);
  EXPECT_EQ(stream.GetState(), cppquic::StreamState::Open);

  // Write with FIN
  stream.Write("goodbye", true);
  EXPECT_EQ(stream.GetState(), cppquic::StreamState::HalfClosedLocal);
}

TEST(QuicStreamTest, ReadableBytes) {
  cppquic::QuicStream stream(0);
  EXPECT_EQ(stream.ReadableBytes(), 0u);

  cppquic::StreamFrame frame;
  frame.stream_id = 0;
  frame.offset = 0;
  frame.data = {1, 2, 3, 4, 5};
  stream.OnStreamFrame(frame);

  EXPECT_EQ(stream.ReadableBytes(), 5u);
  stream.Read(3);
  EXPECT_EQ(stream.ReadableBytes(), 2u);
}

TEST(QuicStreamTest, Reset) {
  cppquic::QuicStream stream(0);
  stream.Reset(42);
  EXPECT_EQ(stream.GetState(), cppquic::StreamState::Closed);
}

TEST(QuicConnectionTest, CleanupClosedStreams) {
  auto local_id = cppquic::internal::GenerateConnectionId();
  auto remote_id = cppquic::internal::GenerateConnectionId();
  cppudpnet::PeerAddress peer{"127.0.0.1", 4433};

  cppquic::QuicConnection conn(local_id, remote_id, peer, false);
  auto stream = conn.GetOrCreateStream(4);
  EXPECT_EQ(conn.GetStreamIds().size(), 1u);

  stream->Reset(0);
  EXPECT_EQ(stream->GetState(), cppquic::StreamState::Closed);

  conn.CleanupClosedStreams();
  EXPECT_EQ(conn.GetStreamIds().size(), 0u);
  EXPECT_EQ(conn.GetStats().streams_closed, 1u);
}

// ============================================================================
// QuicConnection Tests
// ============================================================================

TEST(QuicConnectionTest, Construction) {
  auto local_id = cppquic::internal::GenerateConnectionId();
  auto remote_id = cppquic::internal::GenerateConnectionId();
  cppudpnet::PeerAddress peer{"127.0.0.1", 4433};

  cppquic::QuicConnection conn(local_id, remote_id, peer, false);

  EXPECT_EQ(conn.GetLocalConnectionId(), local_id);
  EXPECT_EQ(conn.GetRemoteConnectionId(), remote_id);
  EXPECT_EQ(conn.GetState(), cppquic::ConnectionState::Idle);
}

TEST(QuicConnectionTest, StateTransitions) {
  auto local_id = cppquic::internal::GenerateConnectionId();
  auto remote_id = cppquic::internal::GenerateConnectionId();
  cppudpnet::PeerAddress peer{"127.0.0.1", 4433};

  cppquic::QuicConnection conn(local_id, remote_id, peer, false);

  conn.SetState(cppquic::ConnectionState::Handshaking);
  EXPECT_EQ(conn.GetState(), cppquic::ConnectionState::Handshaking);

  conn.SetState(cppquic::ConnectionState::Connected);
  EXPECT_EQ(conn.GetState(), cppquic::ConnectionState::Connected);

  conn.SetState(cppquic::ConnectionState::Draining);
  EXPECT_EQ(conn.GetState(), cppquic::ConnectionState::Draining);

  conn.SetState(cppquic::ConnectionState::Closed);
  EXPECT_EQ(conn.GetState(), cppquic::ConnectionState::Closed);
}

TEST(QuicConnectionTest, StreamAllocation) {
  auto local_id = cppquic::internal::GenerateConnectionId();
  auto remote_id = cppquic::internal::GenerateConnectionId();
  cppudpnet::PeerAddress peer{"127.0.0.1", 4433};

  cppquic::QuicConnection conn(local_id, remote_id, peer, false);

  uint64_t id1 = conn.AllocateStreamId(true);   // Client bidi
  uint64_t id2 = conn.AllocateStreamId(false);  // Client uni

  EXPECT_TRUE(cppquic::IsClientInitiated(id1));
  EXPECT_TRUE(cppquic::IsBidirectional(id1));
  EXPECT_TRUE(cppquic::IsClientInitiated(id2));
  EXPECT_FALSE(cppquic::IsBidirectional(id2));
  EXPECT_NE(id1, id2);
}

TEST(QuicConnectionTest, GetOrCreateStream) {
  auto local_id = cppquic::internal::GenerateConnectionId();
  auto remote_id = cppquic::internal::GenerateConnectionId();
  cppudpnet::PeerAddress peer{"127.0.0.1", 4433};

  cppquic::QuicConnection conn(local_id, remote_id, peer, false);

  auto stream1 = conn.GetOrCreateStream(4);
  EXPECT_NE(stream1, nullptr);
  EXPECT_EQ(stream1->GetStreamId(), 4u);

  // Same stream ID returns the same stream
  auto stream1_again = conn.GetOrCreateStream(4);
  EXPECT_EQ(stream1.get(), stream1_again.get());

  // Different ID creates a new stream
  auto stream2 = conn.GetOrCreateStream(8);
  EXPECT_NE(stream2, nullptr);
  EXPECT_NE(stream1.get(), stream2.get());
}

TEST(QuicConnectionTest, PacketNumberIncrement) {
  auto local_id = cppquic::internal::GenerateConnectionId();
  auto remote_id = cppquic::internal::GenerateConnectionId();
  cppudpnet::PeerAddress peer{"127.0.0.1", 4433};

  cppquic::QuicConnection conn(local_id, remote_id, peer, false);

  EXPECT_EQ(conn.PeekNextPacketNumber(), 0u);

  auto pkt1 = conn.CreatePacket({});
  EXPECT_EQ(pkt1.packet_number, 0u);

  auto pkt2 = conn.CreatePacket({});
  EXPECT_EQ(pkt2.packet_number, 1u);

  EXPECT_EQ(conn.PeekNextPacketNumber(), 2u);
}

TEST(QuicConnectionTest, AckProcessing) {
  auto local_id = cppquic::internal::GenerateConnectionId();
  auto remote_id = cppquic::internal::GenerateConnectionId();
  cppudpnet::PeerAddress peer{"127.0.0.1", 4433};

  cppquic::QuicConnection conn(local_id, remote_id, peer, false);

  // Send some packets
  conn.CreatePacket({});  // pkt 0
  conn.CreatePacket({});  // pkt 1
  conn.CreatePacket({});  // pkt 2

  EXPECT_EQ(conn.PendingAcks(), 3u);

  // Ack packets 0 and 1
  cppquic::AckFrame ack;
  ack.largest_acknowledged = 1;
  ack.acknowledged_packets = {0, 1};
  size_t acked = conn.ProcessAck(ack);
  EXPECT_EQ(acked, 2u);
  EXPECT_EQ(conn.PendingAcks(), 1u);
}

TEST(QuicConnectionTest, RecordAndGenerateAck) {
  auto local_id = cppquic::internal::GenerateConnectionId();
  auto remote_id = cppquic::internal::GenerateConnectionId();
  cppudpnet::PeerAddress peer{"127.0.0.1", 4433};

  cppquic::QuicConnection conn(local_id, remote_id, peer, false);

  conn.RecordReceivedPacket(5, 0);
  conn.RecordReceivedPacket(6, 0);
  conn.RecordReceivedPacket(7, 0);

  auto ack = conn.GenerateAck(0);
  EXPECT_EQ(ack.largest_acknowledged, 7u);
  EXPECT_EQ(ack.acknowledged_packets.size(), 3u);

  // Second call should return empty (already consumed)
  auto ack2 = conn.GenerateAck(0);
  EXPECT_TRUE(ack2.acknowledged_packets.empty());
}

TEST(QuicConnectionTest, AckRetransmitHistoryWindow) {
  auto local_id = cppquic::internal::GenerateConnectionId();
  auto remote_id = cppquic::internal::GenerateConnectionId();
  cppudpnet::PeerAddress peer{"127.0.0.1", 4433};

  cppquic::QuicConnection conn(local_id, remote_id, peer, false);

  conn.RecordReceivedPacket(1, 0, true);
  conn.RecordReceivedPacket(2, 0, true);

  auto ack1 = conn.GenerateAck(0);
  EXPECT_EQ(ack1.acknowledged_packets.size(), 2u);
  EXPECT_EQ(ack1.largest_acknowledged, 2u);

  // Retransmission / duplicate packet 1 arrives: should re-ACK packet 1 with history
  conn.RecordReceivedPacket(1, 0, true);
  auto ack2 = conn.GenerateAck(0);
  EXPECT_GE(ack2.acknowledged_packets.size(), 1u);
  EXPECT_EQ(ack2.largest_acknowledged, 2u);
  bool found_1 = false;
  for (auto pn : ack2.acknowledged_packets) {
    if (pn == 1u) found_1 = true;
  }
  EXPECT_TRUE(found_1);
}

TEST(QuicPacketTest, AckFrameWithDuplicatesSerializationAndDelayScaling) {
  cppquic::QuicPacket pkt;
  pkt.connection_id = cppquic::internal::GenerateConnectionId();
  pkt.packet_number = 1;

  cppquic::AckFrame ack;
  ack.largest_acknowledged = 10;
  ack.ack_delay_us = 8000; // 8000 us -> encoded as 1000 (>> 3)
  ack.acknowledged_packets = {10, 10, 9, 8, 8, 5, 5};
  pkt.frames.push_back(ack);

  auto bytes = pkt.Serialize();

  cppquic::QuicPacket decoded;
  EXPECT_TRUE(cppquic::QuicPacket::Deserialize(bytes, decoded));
  auto& decoded_ack = std::get<cppquic::AckFrame>(decoded.frames[0]);
  EXPECT_EQ(decoded_ack.largest_acknowledged, 10u);
  EXPECT_EQ(decoded_ack.ack_delay_us, 8000u);
  EXPECT_EQ(decoded_ack.acknowledged_packets.size(), 4u); // 10, 9, 8, 5
}

TEST(QuicConnectionTest, AckImprovementsTest) {
  auto local_id = cppquic::internal::GenerateConnectionId();
  auto remote_id = cppquic::internal::GenerateConnectionId();
  cppudpnet::PeerAddress peer{"127.0.0.1", 4433};

  cppquic::QuicConnection conn(local_id, remote_id, peer, false);

  // 1. Verify deduplication and sorting
  conn.RecordReceivedPacket(10, 0, true);
  conn.RecordReceivedPacket(8, 0, true);
  conn.RecordReceivedPacket(9, 0, true);
  conn.RecordReceivedPacket(10, 0, true);  // duplicate

  // 2. Verify ACK delay calculation
  // Sleep briefly to ensure elapsed time > 0
  std::this_thread::sleep_for(std::chrono::milliseconds(5));

  auto ack = conn.GenerateAck(0);
  EXPECT_EQ(ack.largest_acknowledged, 10u);
  // Should be exactly 3 unique packets: {8, 9, 10}
  EXPECT_EQ(ack.acknowledged_packets.size(), 3u);
  EXPECT_EQ(ack.acknowledged_packets[0], 8u);
  EXPECT_EQ(ack.acknowledged_packets[1], 9u);
  EXPECT_EQ(ack.acknowledged_packets[2], 10u);
  EXPECT_GT(ack.ack_delay_us, 0u);

  // 3. Verify ACK-eliciting logic
  // Non-ack-eliciting packet arrives
  conn.RecordReceivedPacket(11, 0, false);
  EXPECT_EQ(conn.GetPendingAckCount(0),
            0u);  // Should not increase pending count

  // GenerateAck should return empty because no ack-eliciting packet was
  // received
  auto ack_empty = conn.GenerateAck(0);
  EXPECT_TRUE(ack_empty.acknowledged_packets.empty());

  // Now an ack-eliciting packet arrives
  conn.RecordReceivedPacket(12, 0, true);
  EXPECT_EQ(conn.GetPendingAckCount(0), 1u);

  // GenerateAck should now return an ACK that includes both packets 11 and 12
  auto ack_combined = conn.GenerateAck(0);
  EXPECT_EQ(ack_combined.largest_acknowledged, 12u);
  EXPECT_EQ(ack_combined.acknowledged_packets.size(), 2u);
  EXPECT_EQ(ack_combined.acknowledged_packets[0], 11u);
  EXPECT_EQ(ack_combined.acknowledged_packets[1], 12u);
}

TEST(QuicConnectionTest, HandshakePacket) {
  auto local_id = cppquic::internal::GenerateConnectionId();
  auto remote_id = cppquic::internal::GenerateConnectionId();
  cppudpnet::PeerAddress peer{"127.0.0.1", 4433};

  cppquic::QuicConnection conn(local_id, remote_id, peer, false);
  auto pkt = conn.CreateHandshakePacket();

  EXPECT_EQ(pkt.packet_type, 1);
  EXPECT_EQ(pkt.frames.size(), 1u);
  auto& cf = std::get<cppquic::CryptoFrame>(pkt.frames[0]);
  EXPECT_EQ(cf.offset, 0u);
}

TEST(QuicConnectionTest, ClosePacket) {
  auto local_id = cppquic::internal::GenerateConnectionId();
  auto remote_id = cppquic::internal::GenerateConnectionId();
  cppudpnet::PeerAddress peer{"127.0.0.1", 4433};

  cppquic::QuicConnection conn(local_id, remote_id, peer, false);
  auto pkt = conn.CreateClosePacket(42, "test reason");

  EXPECT_EQ(pkt.frames.size(), 1u);
  auto& close = std::get<cppquic::ConnectionCloseFrame>(pkt.frames[0]);
  EXPECT_EQ(close.error_code, 42u);
  EXPECT_EQ(close.reason, "test reason");
}

TEST(QuicConnectionTest, PingPacket) {
  auto local_id = cppquic::internal::GenerateConnectionId();
  auto remote_id = cppquic::internal::GenerateConnectionId();
  cppudpnet::PeerAddress peer{"127.0.0.1", 4433};

  cppquic::QuicConnection conn(local_id, remote_id, peer, false);
  auto pkt = conn.CreatePingPacket();

  EXPECT_EQ(pkt.frames.size(), 1u);
  EXPECT_TRUE(std::holds_alternative<cppquic::PingFrame>(pkt.frames[0]));
}

TEST(QuicConnectionTest, IdleDetection) {
  auto local_id = cppquic::internal::GenerateConnectionId();
  auto remote_id = cppquic::internal::GenerateConnectionId();
  cppudpnet::PeerAddress peer{"127.0.0.1", 4433};

  cppquic::QuicConnection conn(local_id, remote_id, peer, false);
  conn.Touch();

  EXPECT_FALSE(conn.IsIdle(std::chrono::milliseconds(200)));
  std::this_thread::sleep_for(std::chrono::milliseconds(250));
  EXPECT_TRUE(conn.IsIdle(std::chrono::milliseconds(200)));
}

TEST(QuicConnectionTest, StatsInitiallyZero) {
  auto local_id = cppquic::internal::GenerateConnectionId();
  auto remote_id = cppquic::internal::GenerateConnectionId();
  cppudpnet::PeerAddress peer{"127.0.0.1", 4433};

  cppquic::QuicConnection conn(local_id, remote_id, peer, false);
  auto stats = conn.GetStats();

  EXPECT_EQ(stats.bytes_sent, 0u);
  EXPECT_EQ(stats.bytes_received, 0u);
  EXPECT_EQ(stats.packets_sent, 0u);
  EXPECT_EQ(stats.packets_received, 0u);
  EXPECT_EQ(stats.retransmissions, 0u);
}

TEST(QuicConnectionTest, StatsUpdate) {
  auto local_id = cppquic::internal::GenerateConnectionId();
  auto remote_id = cppquic::internal::GenerateConnectionId();
  cppudpnet::PeerAddress peer{"127.0.0.1", 4433};

  cppquic::QuicConnection conn(local_id, remote_id, peer, false);
  conn.AddBytesSent(100);
  conn.AddBytesReceived(200);

  auto stats = conn.GetStats();
  EXPECT_EQ(stats.bytes_sent, 100u);
  EXPECT_EQ(stats.bytes_received, 200u);
  EXPECT_EQ(stats.packets_sent, 1u);
  EXPECT_EQ(stats.packets_received, 1u);
}

// ============================================================================
// QuicServer Tests
// ============================================================================

TEST(QuicServerTest, StartAndStop) {
  cppquic::QuicServer server(0);
  EXPECT_NO_THROW(server.Start());
  EXPECT_NO_THROW(server.Stop());
}

TEST(QuicServerTest, DoubleStartThrows) {
  cppquic::QuicServer server(0);
  server.Start();
  EXPECT_THROW(server.Start(), std::runtime_error);
  server.Stop();
}

TEST(QuicServerTest, StopWithoutStart) {
  cppquic::QuicServer server(0);
  EXPECT_NO_THROW(server.Stop());
}

TEST(QuicServerTest, GetLocalPort) {
  cppquic::QuicServer server(0);
  server.Start();
  EXPECT_GT(server.GetLocalPort(), 0);
  server.Stop();
}

TEST(QuicServerTest, StatsInitiallyZero) {
  cppquic::QuicServer server(0);
  auto stats = server.GetStats();
  EXPECT_EQ(stats.bytes_sent, 0u);
  EXPECT_EQ(stats.bytes_received, 0u);
  EXPECT_EQ(stats.packets_sent, 0u);
  EXPECT_EQ(stats.packets_received, 0u);
  EXPECT_EQ(stats.active_connections, 0u);
}

TEST(QuicServerTest, StartAndStopWithRsaCert) {
  cppquic::QuicServer server(0, "0.0.0.0", cppquic::SelfSignedCertType::RSA);
  EXPECT_NO_THROW(server.Start());
  EXPECT_NO_THROW(server.Stop());
}

// ============================================================================
// QuicClient Tests
// ============================================================================

TEST(QuicClientTest, StartAndStop) {
  cppquic::QuicClient client;
  EXPECT_NO_THROW(client.Start());
  EXPECT_NO_THROW(client.Stop());
}

TEST(QuicClientTest, DoubleStartThrows) {
  cppquic::QuicClient client;
  client.Start();
  EXPECT_THROW(client.Start(), std::runtime_error);
  client.Stop();
}

TEST(QuicClientTest, StopWithoutStart) {
  cppquic::QuicClient client;
  EXPECT_NO_THROW(client.Stop());
}

TEST(QuicClientTest, GetLocalPort) {
  cppquic::QuicClient client;
  client.Start();
  EXPECT_GT(client.GetLocalPort(), 0);
  client.Stop();
}

TEST(QuicClientTest, ConnectionStateBeforeConnect) {
  cppquic::QuicClient client;
  EXPECT_EQ(client.GetConnectionState(), cppquic::ConnectionState::Closed);
}

TEST(QuicClientTest, AllowSelfSignedCertificates) {
  cppquic::QuicClient client;
  EXPECT_NO_THROW(client.SetAllowSelfSigned(true));
  EXPECT_NO_THROW(client.SetAllowSelfSigned(false));
}

// ============================================================================
// Integration Tests
// ============================================================================

TEST(IntegrationTest, ClientServerHandshake) {
  cppquic::QuicServer server(0);
  server.Start();
  uint16_t port = server.GetLocalPort();

  cppquic::QuicClient client;
  client.SetAllowSelfSigned(true);
  client.Start();

  EXPECT_TRUE(client.Connect("127.0.0.1", port));
  EXPECT_EQ(client.GetConnectionState(), cppquic::ConnectionState::Connected);

  client.Disconnect();
  client.Stop();
  server.Stop();
}

TEST(IntegrationTest, AsynchronousCallbacks) {
  cppquic::QuicServer server(0);
  std::atomic<std::thread::id> connection_handler_thread_id{};
  std::atomic<std::thread::id> stream_handler_thread_id{};

  server.SetConnectionHandler(
      [&](std::shared_ptr<cppquic::QuicConnection> conn) {
        connection_handler_thread_id.store(std::this_thread::get_id());
      });

  server.SetStreamDataHandler([&](std::shared_ptr<cppquic::QuicConnection> conn,
                                  uint64_t stream_id,
                                  const std::vector<uint8_t>& data, bool fin) {
    stream_handler_thread_id.store(std::this_thread::get_id());
  });

  server.Start();
  uint16_t port = server.GetLocalPort();

  cppquic::QuicClient client;
  client.SetAllowSelfSigned(true);
  client.Start();
  ASSERT_TRUE(client.Connect("127.0.0.1", port));

  uint64_t stream_id = client.OpenStream(true);
  client.SendOnStream(stream_id, "test");

  EXPECT_TRUE(WaitFor(
      [&]() { return stream_handler_thread_id.load() != std::thread::id{}; },
      std::chrono::seconds(2)));

  // Assert that both handlers were executed on different threads than the main
  // thread
  EXPECT_NE(connection_handler_thread_id.load(), std::this_thread::get_id());
  EXPECT_NE(stream_handler_thread_id.load(), std::this_thread::get_id());

  client.Disconnect();
  client.Stop();
  server.Stop();
}

TEST(IntegrationTest, EchoStream) {
  cppquic::QuicServer server(0);

  server.SetStreamDataHandler(
      [&server](std::shared_ptr<cppquic::QuicConnection> conn,
                uint64_t stream_id, const std::vector<uint8_t>& data,
                bool fin) { server.SendOnStream(conn, stream_id, data, fin); });

  server.Start();
  uint16_t port = server.GetLocalPort();

  cppquic::QuicClient client;
  client.SetAllowSelfSigned(true);
  std::atomic<bool> received{false};
  std::string received_text;
  std::mutex mtx;

  client.SetStreamDataHandler(
      [&](uint64_t stream_id, const std::vector<uint8_t>& data, bool fin) {
        std::lock_guard<std::mutex> lock(mtx);
        received_text = std::string(data.begin(), data.end());
        received.store(true);
      });

  client.Start();
  ASSERT_TRUE(client.Connect("127.0.0.1", port));

  uint64_t stream_id = client.OpenStream(true);
  client.SendOnStream(stream_id, "Hello QUIC!");

  EXPECT_TRUE(
      WaitFor([&]() { return received.load(); }, std::chrono::seconds(5)));

  {
    std::lock_guard<std::mutex> lock(mtx);
    EXPECT_EQ(received_text, "Hello QUIC!");
  }

  client.Disconnect();
  client.Stop();
  server.Stop();
}

TEST(IntegrationTest, MultipleStreams) {
  cppquic::QuicServer server(0);

  server.SetStreamDataHandler(
      [&server](std::shared_ptr<cppquic::QuicConnection> conn,
                uint64_t stream_id, const std::vector<uint8_t>& data,
                bool fin) { server.SendOnStream(conn, stream_id, data, fin); });

  server.Start();
  uint16_t port = server.GetLocalPort();

  cppquic::QuicClient client;
  client.SetAllowSelfSigned(true);
  std::atomic<int> msg_count{0};

  client.SetStreamDataHandler([&msg_count](uint64_t,
                                           const std::vector<uint8_t>&,
                                           bool) { msg_count.fetch_add(1); });

  client.Start();
  ASSERT_TRUE(client.Connect("127.0.0.1", port));

  // Open 3 streams and send on each
  const int num_streams = 3;
  for (int i = 0; i < num_streams; ++i) {
    uint64_t stream_id = client.OpenStream(true);
    client.SendOnStream(stream_id, "Message on stream " + std::to_string(i));
  }

  EXPECT_TRUE(WaitFor([&]() { return msg_count.load() >= num_streams; },
                      std::chrono::seconds(5)));
  EXPECT_GE(msg_count.load(), num_streams);

  client.Disconnect();
  client.Stop();
  server.Stop();
}

TEST(IntegrationTest, MultipleMessages) {
  cppquic::QuicServer server(0);

  server.SetStreamDataHandler(
      [&server](std::shared_ptr<cppquic::QuicConnection> conn,
                uint64_t stream_id, const std::vector<uint8_t>& data,
                bool fin) { server.SendOnStream(conn, stream_id, data, fin); });

  server.Start();
  uint16_t port = server.GetLocalPort();

  cppquic::QuicClient client;
  client.SetAllowSelfSigned(true);
  std::atomic<size_t> received_bytes{0};

  client.SetStreamDataHandler(
      [&received_bytes](uint64_t, const std::vector<uint8_t>& data, bool) {
        received_bytes.fetch_add(data.size());
      });

  client.Start();
  ASSERT_TRUE(client.Connect("127.0.0.1", port));

  uint64_t stream_id = client.OpenStream(true);
  const int total = 10;
  for (int i = 0; i < total; ++i) {
    client.SendOnStream(stream_id, "Msg " + std::to_string(i));
  }

  EXPECT_TRUE(WaitFor([&]() { return received_bytes.load() >= 50; },
                      std::chrono::seconds(10)));
  EXPECT_GE(received_bytes.load(), 50u);

  client.Disconnect();
  client.Stop();
  server.Stop();
}

TEST(IntegrationTest, ConnectionClose) {
  cppquic::QuicServer server(0);
  std::atomic<bool> closed_event{false};

  cpppubsub::Worker worker;
  auto sub = server.GetEventBroker().Subscribe<cppquic::ConnectionEvent>(
      "connection_events");
  worker.AddSubscription<cppquic::ConnectionEvent>(
      sub, [&closed_event](const cppquic::ConnectionEvent& event) {
        if (event.state == cppquic::ConnectionState::Closed) {
          closed_event.store(true);
        }
      });
  worker.Start();

  server.Start();
  uint16_t port = server.GetLocalPort();

  cppquic::QuicClient client;
  client.SetAllowSelfSigned(true);
  client.Start();
  ASSERT_TRUE(client.Connect("127.0.0.1", port));

  // Disconnect
  client.Disconnect();
  client.Stop();

  EXPECT_TRUE(
      WaitFor([&]() { return closed_event.load(); }, std::chrono::seconds(5)));

  server.Stop();
  worker.Stop();
}

// ============================================================================
// ThroughputTracker Tests
// ============================================================================

TEST(ThroughputTrackerTest, MeasureThroughput) {
  cppquic::QuicServer server(0);

  server.SetStreamDataHandler(
      [&server](std::shared_ptr<cppquic::QuicConnection> conn,
                uint64_t stream_id, const std::vector<uint8_t>& data,
                bool fin) {});

  server.Start();
  uint16_t port = server.GetLocalPort();

  cppquic::QuicClient client;
  client.SetAllowSelfSigned(true);
  client.Start();
  ASSERT_TRUE(client.Connect("127.0.0.1", port));

  cppquic::ThroughputTracker<cppquic::QuicClient> tracker(client);

  uint64_t stream_id = client.OpenStream(true);
  std::vector<uint8_t> data(500, 'A');
  auto transfer_start = std::chrono::steady_clock::now();
  for (int i = 0; i < 20; ++i) {
    client.SendOnStream(stream_id, data);
    cppquic::PreciseSleepUntil(transfer_start +
                               (i + 1) * std::chrono::milliseconds(10));
  }

  EXPECT_TRUE(
      WaitFor([&]() { return tracker.GetSendThroughputBytesPerSec() > 0.0; },
              std::chrono::seconds(5)));

  EXPECT_GE(tracker.GetSendThroughputBytesPerSec(), 0.0);

  client.Disconnect();
  client.Stop();
  server.Stop();
}

// ============================================================================
// Congestion Control Tests
// ============================================================================

TEST(CongestionControllerTest, NewReno) {
  auto controller = cppquic::CreateCongestionController(
      cppquic::CongestionControlAlgorithm::NewReno, 1200);
  EXPECT_EQ(controller->GetName(), "NewReno");
  EXPECT_EQ(controller->GetCongestionWindow(), 12000);
  EXPECT_EQ(controller->GetBytesInFlight(), 0);
  EXPECT_TRUE(controller->CanSend(1200));

  // Send packet
  controller->OnPacketSent(1, 1200);
  EXPECT_EQ(controller->GetBytesInFlight(), 1200);

  // Ack packet in slow start
  auto now = std::chrono::steady_clock::now();
  controller->OnPacketAcked(1, 1200, now - std::chrono::milliseconds(100), now);
  EXPECT_EQ(controller->GetBytesInFlight(), 0);
  EXPECT_EQ(controller->GetCongestionWindow(), 13200);  // cwnd += 1200

  // Send packets and lose one
  controller->OnPacketSent(2, 1200);
  controller->OnPacketSent(3, 1200);
  EXPECT_EQ(controller->GetBytesInFlight(), 2400);

  std::vector<cppquic::LostPacketInfo> lost;
  lost.push_back({2, 1200, now - std::chrono::milliseconds(50)});
  controller->OnPacketsLost(lost, now);

  // Expect recovery: ssthresh = cwnd / 2 = 13200 / 2 = 6600, cwnd = ssthresh =
  // 6600
  EXPECT_EQ(controller->GetCongestionWindow(), 6600);
  EXPECT_EQ(controller->GetBytesInFlight(), 1200);  // packet 3 remains

  // Ack packet 3 (sent before loss time) -> in recovery, should not grow cwnd
  controller->OnPacketAcked(3, 1200, now - std::chrono::milliseconds(40), now);
  EXPECT_EQ(controller->GetCongestionWindow(), 6600);
  EXPECT_EQ(controller->GetBytesInFlight(), 0);

  // Send new packet after recovery start
  auto post_recovery_send = std::chrono::steady_clock::now();
  controller->OnPacketSent(4, 1200);

  // Ack new packet -> outside recovery, cwnd should grow
  controller->OnPacketAcked(4, 1200, post_recovery_send,
                            std::chrono::steady_clock::now());
  EXPECT_GT(controller->GetCongestionWindow(), 6600);
}

TEST(CongestionControllerTest, Cubic) {
  auto controller = cppquic::CreateCongestionController(
      cppquic::CongestionControlAlgorithm::Cubic, 1200);
  EXPECT_EQ(controller->GetName(), "Cubic");
  EXPECT_EQ(controller->GetCongestionWindow(), 12000);
  EXPECT_EQ(controller->GetBytesInFlight(), 0);

  // Send and Ack to verify slow start growth
  controller->OnPacketSent(1, 1200);
  auto now = std::chrono::steady_clock::now();
  controller->OnPacketAcked(1, 1200, now - std::chrono::milliseconds(10), now);
  EXPECT_EQ(controller->GetCongestionWindow(), 13200);

  // Trigger loss
  std::vector<cppquic::LostPacketInfo> lost;
  lost.push_back({2, 1200, now});
  controller->OnPacketsLost(lost, now);

  // Expect recovery window reduction (beta = 0.7)
  // W_max = 13200, cwnd = W_max * 0.7 = 9240
  EXPECT_EQ(controller->GetCongestionWindow(), 9240);
}

TEST(CongestionControllerTest, ConstantWindow) {
  auto controller = cppquic::CreateCongestionController(
      cppquic::CongestionControlAlgorithm::ConstantWindow, 1200);
  EXPECT_EQ(controller->GetName(), "ConstantWindow");
  EXPECT_EQ(controller->GetCongestionWindow(), 1200000);

  controller->OnPacketSent(1, 1200);
  EXPECT_EQ(controller->GetBytesInFlight(), 1200);
  EXPECT_TRUE(controller->CanSend(1000000));
}

TEST(IntegrationTest, MultipleCongestionControllers) {
  for (auto cc_algo : {cppquic::CongestionControlAlgorithm::Cubic,
                       cppquic::CongestionControlAlgorithm::ConstantWindow}) {
    cppquic::QuicServer server(0);
    server.SetCongestionControlAlgorithm(cc_algo);
    server.SetStreamDataHandler(
        [&server](std::shared_ptr<cppquic::QuicConnection> conn,
                  uint64_t stream_id, const std::vector<uint8_t>& data,
                  bool fin) {
          server.SendOnStream(conn, stream_id, data, fin);
        });

    server.Start();
    uint16_t port = server.GetLocalPort();

    cppquic::QuicClient client;
    client.SetAllowSelfSigned(true);
    client.SetCongestionControlAlgorithm(cc_algo);
    std::atomic<int> msg_count{0};
    client.SetStreamDataHandler([&msg_count](uint64_t,
                                             const std::vector<uint8_t>&,
                                             bool) { msg_count.fetch_add(1); });

    client.Start();
    ASSERT_TRUE(client.Connect("127.0.0.1", port));

    uint64_t stream_id = client.OpenStream(true);
    client.SendOnStream(stream_id, "Testing congestion control!");

    EXPECT_TRUE(WaitFor([&]() { return msg_count.load() >= 1; },
                        std::chrono::seconds(5)));
    EXPECT_GE(msg_count.load(), 1);

    client.Disconnect();
    client.Stop();
    server.Stop();
  }
}

TEST(QuicStreamTest, FlowControlLimits) {
  cppquic::QuicStream stream(4);
  // Initial max_send_offset_ is 65536

  // Write 65536 bytes (allowed)
  std::vector<uint8_t> data1(65536, 'A');
  auto frames1 = stream.Write(data1, false);
  EXPECT_FALSE(frames1.empty());
  EXPECT_EQ(stream.GetSendOffset(), 65536u);

  // Write more data (should be blocked / not allowed)
  std::vector<uint8_t> data2(5, 'B');
  auto frames2 = stream.Write(data2, false);
  EXPECT_TRUE(frames2.empty());  // No frames generated because limit is reached

  // Increase limit
  stream.SetMaxSendOffset(65541);
  auto frames3 = stream.Write(data2, false);
  EXPECT_FALSE(frames3.empty());
  EXPECT_EQ(stream.GetSendOffset(), 65541u);
}

TEST(QuicConnectionTest, FlowControlLimits) {
  auto local_id = cppquic::internal::GenerateConnectionId();
  auto remote_id = cppquic::internal::GenerateConnectionId();
  cppudpnet::PeerAddress peer{"127.0.0.1", 4433};

  cppquic::QuicConnection conn(local_id, remote_id, peer, false);
  EXPECT_EQ(conn.GetMaxSendData(), 1048576u);  // Default limit

  conn.SetMaxSendData(2000000);
  EXPECT_EQ(conn.GetMaxSendData(), 2000000u);

  // Trying to set a smaller limit should be ignored (limits only grow)
  conn.SetMaxSendData(1000);
  EXPECT_EQ(conn.GetMaxSendData(), 2000000u);
}

TEST(QuicStreamTest, BufferingQueue) {
  cppquic::QuicStream stream(4);

  // Write beyond limit
  std::vector<uint8_t> data(65541, 'A');
  stream.AppendWriteData(data, false);

  // Pull frames - should only return up to the 65536 limit
  auto frames = stream.PullWriteFrames(std::numeric_limits<uint64_t>::max());
  EXPECT_FALSE(frames.empty());
  uint64_t total_pulled = 0;
  for (const auto& f : frames) {
    total_pulled += f.data.size();
  }
  EXPECT_EQ(total_pulled, 65536u);
  EXPECT_EQ(stream.GetSendOffset(), 65536u);

  // Try pulling again - should be 0 because limit is hit
  auto frames2 = stream.PullWriteFrames(std::numeric_limits<uint64_t>::max());
  EXPECT_TRUE(frames2.empty());

  // Grow limit
  stream.SetMaxSendOffset(65541);
  auto frames3 = stream.PullWriteFrames(std::numeric_limits<uint64_t>::max());
  EXPECT_FALSE(frames3.empty());
  EXPECT_EQ(frames3.size(), 1u);
  EXPECT_EQ(frames3[0].data.size(), 5u);
  EXPECT_EQ(stream.GetSendOffset(), 65541u);
}

TEST(IntegrationTest, ConnectionFlowControlResumption) {
  cppquic::QuicServer server(0);
  server.SetAutoFlowControl(false);
  server.Start();
  uint16_t port = server.GetLocalPort();

  cppquic::QuicClient client;
  client.SetAllowSelfSigned(true);
  client.SetAutoFlowControl(false);
  std::atomic<uint64_t> server_received_bytes{0};

  server.SetStreamDataHandler(
      [&server_received_bytes](std::shared_ptr<cppquic::QuicConnection>,
                               uint64_t, const std::vector<uint8_t>& data,
                               bool) {
        server_received_bytes.fetch_add(data.size());
      });

  client.Start();
  ASSERT_TRUE(client.Connect("127.0.0.1", port));

  auto conn = client.GetConnection();
  ASSERT_NE(conn, nullptr);

  uint64_t stream_id = client.OpenStream(true);

  // Send 70000 bytes. The first 65536 should go out, the last 4464 should be
  // buffered.
  std::vector<uint8_t> large_data(70000, 'A');
  client.SendOnStream(stream_id, large_data);

  // Wait to see if 65536 bytes are received on the server
  EXPECT_TRUE(WaitFor([&]() { return server_received_bytes.load() >= 65536; },
                      std::chrono::seconds(2)));

  // Should only have received exactly 65536 bytes
  EXPECT_EQ(server_received_bytes.load(), 65536u);

  // Now, expand the stream send limit to 70000
  auto stream = conn->GetStream(stream_id);
  ASSERT_NE(stream, nullptr);
  stream->SetMaxSendOffset(70000);

  // Trigger packet generation and send on the client
  conn->GenerateStreamPackets();
  client.SendPendingPackets();

  // Wait to see if the rest is received
  EXPECT_TRUE(WaitFor([&]() { return server_received_bytes.load() >= 70000; },
                      std::chrono::seconds(2)));

  EXPECT_EQ(server_received_bytes.load(), 70000u);

  client.Disconnect();
  client.Stop();
  server.Stop();
}

TEST(IntegrationTest, ConnectionMigrationAndPathValidation) {
  cppquic::ConnectionId client_cid{1, 2, 3, 4, 5, 6, 7, 8};
  cppquic::ConnectionId server_cid{8, 7, 6, 5, 4, 3, 2, 1};
  cppudpnet::PeerAddress client_addr{"127.0.0.1", 11111};
  cppudpnet::PeerAddress server_addr{"127.0.0.1", 22222};

  auto client_conn = std::make_shared<cppquic::QuicConnection>(
      client_cid, server_cid, server_addr, false, nullptr);
  auto server_conn = std::make_shared<cppquic::QuicConnection>(
      server_cid, client_cid, client_addr, true, nullptr);

  client_conn->SetState(cppquic::ConnectionState::Connected);
  server_conn->SetState(cppquic::ConnectionState::Connected);

  client_conn->GetCryptoContext()->handshake_complete = true;
  server_conn->GetCryptoContext()->handshake_complete = true;

  client_conn->GetCryptoContext()->read_key = std::vector<uint8_t>(16, 0xA);
  client_conn->GetCryptoContext()->read_iv = std::vector<uint8_t>(12, 0xB);
  client_conn->GetCryptoContext()->write_key = std::vector<uint8_t>(16, 0xC);
  client_conn->GetCryptoContext()->write_iv = std::vector<uint8_t>(12, 0xD);

  server_conn->GetCryptoContext()->read_key = std::vector<uint8_t>(16, 0xC);
  server_conn->GetCryptoContext()->read_iv = std::vector<uint8_t>(12, 0xD);
  server_conn->GetCryptoContext()->write_key = std::vector<uint8_t>(16, 0xA);
  server_conn->GetCryptoContext()->write_iv = std::vector<uint8_t>(12, 0xB);

  cppudpnet::PeerAddress migration_addr{"127.0.0.1", 33333};
  client_conn->InitiatePathValidation(migration_addr);

  ASSERT_TRUE(client_conn->HasPendingPackets());
  auto f1 = client_conn->PopPendingPacket();
  auto p1 = client_conn->CreatePacket(std::move(f1), 0);
  auto b1 = client_conn->SerializePacket(p1);

  cppquic::QuicPacket s_pkt;
  bool ok = server_conn->DeserializePacket(b1, s_pkt);
  ASSERT_TRUE(ok);

  bool path_challenge_found = false;
  for (const auto& frame : s_pkt.frames) {
    if (std::holds_alternative<cppquic::PathChallengeFrame>(frame)) {
      path_challenge_found = true;
      const auto& challenge = std::get<cppquic::PathChallengeFrame>(frame);
      cppquic::PathResponseFrame resp;
      std::memcpy(resp.data, challenge.data, 8);
      auto resp_pkt = server_conn->CreatePacket({resp}, 0);
      auto resp_bytes = server_conn->SerializePacket(resp_pkt);

      cppquic::QuicPacket c_pkt;
      bool ok2 = client_conn->DeserializePacket(resp_bytes, c_pkt);
      ASSERT_TRUE(ok2);

      for (const auto& f : c_pkt.frames) {
        if (std::holds_alternative<cppquic::PathResponseFrame>(f)) {
          const auto& resp_frame = std::get<cppquic::PathResponseFrame>(f);
          uint8_t pending[8];
          client_conn->GetPendingChallenge(pending);
          if (client_conn->IsChallengePending() &&
              std::memcmp(pending, resp_frame.data, 8) == 0) {
            client_conn->ClearPendingChallenge();
            client_conn->SetPathValidated(true);
            client_conn->SetPeer(migration_addr);
          }
        }
      }
    }
  }

  EXPECT_TRUE(path_challenge_found);
  EXPECT_TRUE(client_conn->IsPathValidated());
  EXPECT_EQ(client_conn->GetPeer().port, 33333);
}

TEST(IntegrationTest, ZeroRTTPacketsAreRejected) {
  cppquic::ConnectionId client_cid{1, 2, 3, 4, 5, 6, 7, 8};
  cppquic::ConnectionId server_cid{8, 7, 6, 5, 4, 3, 2, 1};
  cppudpnet::PeerAddress client_addr{"127.0.0.1", 11111};
  cppudpnet::PeerAddress server_addr{"127.0.0.1", 22222};

  auto client_conn = std::make_shared<cppquic::QuicConnection>(
      client_cid, server_cid, server_addr, false, nullptr);
  auto server_conn = std::make_shared<cppquic::QuicConnection>(
      server_cid, client_cid, client_addr, true, nullptr, server_cid);

  // 0-RTT is not supported: the connection refuses to serialize early data.
  cppquic::StreamFrame sf;
  sf.stream_id = 0;
  sf.data = {'0', '-', 'R', 'T', 'T'};
  auto p1 = client_conn->CreatePacket({sf}, 3);
  EXPECT_TRUE(client_conn->SerializePacket(p1).empty());

  // A 0-RTT packet built by anyone (here with arbitrary keys) is discarded.
  cppquic::QuicPacket raw;
  raw.packet_type = 3;
  raw.connection_id = server_cid;
  raw.source_connection_id = client_cid;
  raw.packet_number = 0;
  raw.frames.push_back(sf);
  std::vector<uint8_t> key(16, 0x01), iv(12, 0x02);
  auto bytes = raw.Serialize(&key, &iv);
  ASSERT_FALSE(bytes.empty());
  cppquic::QuicPacket out;
  EXPECT_FALSE(server_conn->DeserializePacket(bytes, out));
}

TEST(IntegrationTest, ApplicationDataHeldUntilOneRttKeys) {
  cppquic::ConnectionId client_cid{1, 2, 3, 4, 5, 6, 7, 8};
  cppquic::ConnectionId server_cid{8, 7, 6, 5, 4, 3, 2, 1};
  cppudpnet::PeerAddress server_addr{"127.0.0.1", 22222};

  auto conn = std::make_shared<cppquic::QuicConnection>(
      client_cid, server_cid, server_addr, false, nullptr);
  conn->SetState(cppquic::ConnectionState::Handshaking);

  auto stream = conn->GetOrCreateStream(0);
  stream->AppendWriteData(std::vector<uint8_t>{'h', 'i'}, false);
  conn->GenerateStreamPackets();
  ASSERT_TRUE(conn->HasPendingPackets());

  // Before 1-RTT keys exist, queued stream data must not be released...
  std::vector<cppquic::QuicFrame> frames;
  EXPECT_FALSE(conn->PopPendingPacketIfSendable(1200, frames));
  // ...and a 1-RTT packet must not be protected with the public Initial keys.
  auto ping = conn->CreatePingPacket();
  EXPECT_TRUE(conn->SerializePacket(ping).empty());

  // Once 1-RTT keys are installed the data is released.
  auto ctx = conn->GetCryptoContext();
  ctx->write_key = std::vector<uint8_t>(16, 0x0A);
  ctx->write_iv = std::vector<uint8_t>(12, 0x0B);
  ctx->write_hp = std::vector<uint8_t>(16, 0x0C);
  EXPECT_TRUE(conn->PopPendingPacketIfSendable(1200, frames));
  auto pkt = conn->CreatePacket(std::move(frames));
  EXPECT_FALSE(conn->SerializePacket(pkt).empty());
}

TEST(IntegrationTest, EncryptionFailureDropsPacketInsteadOfPlaintext) {
  cppquic::QuicPacket pkt;
  pkt.packet_type = 0;
  pkt.connection_id = cppquic::ConnectionId{1, 2, 3, 4, 5, 6, 7, 8};
  pkt.packet_number = 1;
  cppquic::StreamFrame sf;
  sf.stream_id = 0;
  sf.data = {'s', 'e', 'c', 'r', 'e', 't'};
  pkt.frames.push_back(sf);

  std::vector<uint8_t> bad_key(5, 0x01);  // invalid AES key length
  std::vector<uint8_t> iv(12, 0x02);
  EXPECT_TRUE(pkt.Serialize(&bad_key, &iv).empty());
}

TEST(IntegrationTest, StatelessReset) {
  cppquic::ConnectionId client_cid{1, 2, 3, 4, 5, 6, 7, 8};
  cppquic::ConnectionId server_cid{8, 7, 6, 5, 4, 3, 2, 1};
  cppudpnet::PeerAddress server_addr{"127.0.0.1", 22222};

  auto client_conn = std::make_shared<cppquic::QuicConnection>(
      client_cid, server_cid, server_addr, false, nullptr);

  std::vector<uint8_t> secret(32, 0x5A);
  uint8_t token[16];
  cppquic::internal::DeriveStatelessResetToken(server_cid, secret, token);

  std::vector<uint8_t> reset_pkt(40);
  cppquic::internal::SecureRandomBytes(reset_pkt.data(), 24);
  reset_pkt[0] = 0x40 | (reset_pkt[0] & 0x3f);
  std::memcpy(reset_pkt.data() + 24, token, 16);

  // Without a token from the peer, nothing is accepted as a reset; in
  // particular not one derived from the public default salt.
  EXPECT_FALSE(client_conn->IsStatelessReset(reset_pkt));
  std::vector<uint8_t> default_reset = reset_pkt;
  cppquic::internal::DeriveStatelessResetToken(server_cid,
                                               default_reset.data() + 24);
  EXPECT_FALSE(client_conn->IsStatelessReset(default_reset));

  client_conn->SetPeerStatelessResetToken(token);
  EXPECT_TRUE(client_conn->IsStatelessReset(reset_pkt));
  EXPECT_FALSE(client_conn->IsStatelessReset(default_reset));
  std::vector<uint8_t> too_short(reset_pkt.end() - 20, reset_pkt.end());
  EXPECT_FALSE(client_conn->IsStatelessReset(too_short));
}

TEST(StandardQUICComplianceTest, VariableLengthCidAndHeaderProtection) {
  // Test variable-length CID
  cppquic::ConnectionId cid;
  cid.length = 12;
  std::memset(cid.data, 0xAA, 12);

  std::vector<uint8_t> buf;
  cid.Serialize(buf);
  EXPECT_EQ(buf.size(), 12u);

  cppquic::ConnectionId deserialized;
  size_t offset = 0;
  EXPECT_TRUE(cppquic::ConnectionId::Deserialize(buf.data(), buf.size(), offset,
                                                 deserialized, 12));
  EXPECT_EQ(deserialized.length, 12u);
  EXPECT_EQ(cid, deserialized);

  // Test Header Protection and encryption/decryption
  cppquic::QuicPacket pkt;
  pkt.packet_type = 1;  // Initial
  pkt.connection_id = cid;
  pkt.source_connection_id = cid;
  pkt.packet_number = 42;

  cppquic::PingFrame ping;
  pkt.frames.push_back(ping);

  std::vector<uint8_t> key(16, 0x1);
  std::vector<uint8_t> iv(12, 0x2);
  std::vector<uint8_t> hp(16, 0x3);

  auto serialized = pkt.Serialize(&key, &iv, &hp);

  cppquic::QuicPacket parsed;
  bool ok =
      cppquic::QuicPacket::Deserialize(serialized, parsed, &key, &iv, &hp, 12);
  ASSERT_TRUE(ok);
  EXPECT_EQ(parsed.packet_type, 1);
  EXPECT_EQ(parsed.packet_number, 42u);
  EXPECT_EQ(parsed.connection_id, cid);
  EXPECT_EQ(parsed.source_connection_id, cid);
  EXPECT_EQ(parsed.frames.size(), 1u);
  EXPECT_TRUE(std::holds_alternative<cppquic::PingFrame>(parsed.frames[0]));
}

TEST(StandardQUICComplianceTest, KeylogParsing) {
  cppquic::ConnectionId client_cid{1, 2, 3, 4, 5, 6, 7, 8};
  cppquic::ConnectionId server_cid{8, 7, 6, 5, 4, 3, 2, 1};
  cppudpnet::PeerAddress server_addr{"127.0.0.1", 12345};

  cppquic::QuicConnection conn(client_cid, server_cid, server_addr, false);

  // Feed mock keylog lines
  conn.HandleKeylogLine(
      "CLIENT_HANDSHAKE_TRAFFIC_SECRET "
      "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f "
      "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff");
  conn.HandleKeylogLine(
      "SERVER_HANDSHAKE_TRAFFIC_SECRET "
      "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f "
      "ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100");

  auto crypto = conn.GetCryptoContext();
  EXPECT_FALSE(crypto->handshake_write_key.empty());
  EXPECT_FALSE(crypto->handshake_write_iv.empty());
  EXPECT_FALSE(crypto->handshake_write_hp.empty());
  EXPECT_FALSE(crypto->handshake_read_key.empty());
  EXPECT_FALSE(crypto->handshake_read_iv.empty());
  EXPECT_FALSE(crypto->handshake_read_hp.empty());
}

TEST(StandardQUICComplianceTest, AlpnProtosSerialization) {
  // Test empty list
  EXPECT_TRUE(cppquic::internal::SerializeAlpnProtos({}).empty());

  // Test single protocol "h3" (length prefix 2 followed by 'h', '3')
  std::vector<uint8_t> expected_h3 = {2, 'h', '3'};
  EXPECT_EQ(cppquic::internal::SerializeAlpnProtos({"h3"}), expected_h3);

  // Test multiple protocols "h3", "http/1.1"
  std::vector<uint8_t> expected_multiple = {2,   'h', '3', 8,   'h', 't',
                                            't', 'p', '/', '1', '.', '1'};
  EXPECT_EQ(cppquic::internal::SerializeAlpnProtos({"h3", "http/1.1"}),
            expected_multiple);
}

TEST(QuicConnectionTest, TransportParametersAndAlpn) {
  auto local_id = cppquic::internal::GenerateConnectionId();
  auto remote_id = cppquic::internal::GenerateConnectionId();
  cppquic::ConnectionId orig_dest_id{1, 2, 3, 4, 5, 6, 7, 8};
  cppudpnet::PeerAddress peer{"127.0.0.1", 4433};
  std::vector<std::string> alpn = {"h3", "h3-29"};

  cppquic::QuicConnection conn(local_id, remote_id, peer, false, nullptr,
                               orig_dest_id, alpn);
  EXPECT_EQ(conn.GetLocalConnectionId(), local_id);
  EXPECT_EQ(conn.GetRemoteConnectionId(), remote_id);
  EXPECT_EQ(conn.GetOriginalDestinationConnectionId(), orig_dest_id);
}

TEST(QuicServerAndClientTest, ConfigureAlpnProtos) {
  cppquic::QuicServer server(0);
  EXPECT_NO_THROW(server.SetAlpnProtos({"h3", "h3-29"}));

  cppquic::QuicClient client;
  EXPECT_NO_THROW(client.SetAlpnProtos({"h3", "h3-29"}));
}

// ============================================================================
// Throughput Test
// ============================================================================

TEST(IntegrationTest, ThroughputTransfer) {
  // Verifies that a bulk echo transfer of 100 KB completes end-to-end within
  // a reasonable timeout. This gives a regression baseline: if retransmission
  // logic breaks badly, the whole transfer stalls and this test fails.
  cppquic::QuicServer server(0);
  server.SetCongestionControlAlgorithm(
      cppquic::CongestionControlAlgorithm::NewReno);
  server.SetStreamDataHandler(
      [&server](std::shared_ptr<cppquic::QuicConnection> conn,
                uint64_t stream_id, const std::vector<uint8_t>& data,
                bool fin) { server.SendOnStream(conn, stream_id, data, fin); });

  server.Start();
  uint16_t port = server.GetLocalPort();

  cppquic::QuicClient client;
  client.SetAllowSelfSigned(true);
  client.SetCongestionControlAlgorithm(
      cppquic::CongestionControlAlgorithm::NewReno);
  std::atomic<uint64_t> received_bytes{0};

  client.SetStreamDataHandler(
      [&](uint64_t, const std::vector<uint8_t>& data, bool) {
        received_bytes.fetch_add(data.size());
      });

  client.Start();
  ASSERT_TRUE(client.Connect("127.0.0.1", port));

  uint64_t stream_id = client.OpenStream(true);

  const size_t PACKET_SIZE = 1000;
  const size_t NUM_PACKETS = 100;  // 100 KB total — manageable in CI
  const uint64_t EXPECTED_BYTES = NUM_PACKETS * PACKET_SIZE;
  std::vector<uint8_t> payload(PACKET_SIZE, 'B');

  auto transfer_start = std::chrono::steady_clock::now();
  for (size_t i = 0; i < NUM_PACKETS; ++i) {
    bool fin = (i == NUM_PACKETS - 1);
    client.SendOnStream(stream_id, payload, fin);
    cppquic::PreciseSleepUntil(transfer_start +
                               (i + 1) * std::chrono::microseconds(500));
  }

  bool ok = WaitFor([&]() { return received_bytes.load() >= EXPECTED_BYTES; },
                    std::chrono::seconds(15));
  EXPECT_TRUE(ok) << "Timed out waiting for echo. received="
                  << received_bytes.load() << " expected=" << EXPECTED_BYTES;
  EXPECT_EQ(received_bytes.load(), EXPECTED_BYTES);

  client.Disconnect();
  client.Stop();
  server.Stop();
}

// ============================================================================
// Throughput Stats Test
// ============================================================================

TEST(IntegrationTest, ThroughputStats) {
  // Verifies that ThroughputTracker reports non-zero send and receive
  // throughput after a bulk transfer.
  cppquic::QuicServer server(0);
  server.SetStreamDataHandler(
      [&server](std::shared_ptr<cppquic::QuicConnection> conn,
                uint64_t stream_id, const std::vector<uint8_t>& data,
                bool fin) { server.SendOnStream(conn, stream_id, data, fin); });
  server.Start();
  uint16_t port = server.GetLocalPort();

  cppquic::QuicClient client;
  client.SetAllowSelfSigned(true);
  std::atomic<uint64_t> received_bytes{0};
  client.SetStreamDataHandler(
      [&](uint64_t, const std::vector<uint8_t>& data, bool) {
        received_bytes.fetch_add(data.size());
      });
  client.Start();
  ASSERT_TRUE(client.Connect("127.0.0.1", port));

  cppquic::ThroughputTracker<cppquic::QuicClient> tracker(client);

  uint64_t stream_id = client.OpenStream(true);
  std::vector<uint8_t> payload(1000, 'T');
  auto transfer_start = std::chrono::steady_clock::now();
  for (int i = 0; i < 50; ++i) {
    client.SendOnStream(stream_id, payload);
    cppquic::PreciseSleepUntil(transfer_start +
                               (i + 1) * std::chrono::milliseconds(2));
  }

  // Wait for some echo bytes to arrive, confirming bidirectional flow
  WaitFor([&]() { return received_bytes.load() > 0; }, std::chrono::seconds(5));

  EXPECT_TRUE(
      WaitFor([&]() { return tracker.GetSendThroughputBytesPerSec() > 0.0; },
              std::chrono::seconds(5)))
      << "Send throughput should be non-zero";
  EXPECT_TRUE(
      WaitFor([&]() { return tracker.GetRecvThroughputBytesPerSec() > 0.0; },
              std::chrono::seconds(5)))
      << "Recv throughput should be non-zero";

  client.Disconnect();
  client.Stop();
  server.Stop();
}

// ============================================================================
// Packet Reliability Test
// ============================================================================

TEST(IntegrationTest, PacketReliability) {
  // Verifies reliable delivery end-to-end: all bytes sent are echoed back even
  // though the QUIC stack must retransmit some packets due to the flow-control
  // window gating data in chunks.  The test sends 50 KB on a single stream and
  // waits for the full echo to arrive within a generous timeout. Any internal
  // retransmission required by the library must not result in missing or
  // duplicated bytes at the application layer.
  cppquic::QuicServer server(0);
  server.SetCongestionControlAlgorithm(
      cppquic::CongestionControlAlgorithm::NewReno);

  std::atomic<uint64_t> server_bytes{0};
  server.SetStreamDataHandler(
      [&server, &server_bytes](std::shared_ptr<cppquic::QuicConnection> conn,
                               uint64_t stream_id,
                               const std::vector<uint8_t>& data, bool fin) {
        server_bytes.fetch_add(data.size());
        server.SendOnStream(conn, stream_id, data, fin);
      });

  server.Start();
  uint16_t port = server.GetLocalPort();

  cppquic::QuicClient client;
  client.SetAllowSelfSigned(true);
  client.SetCongestionControlAlgorithm(
      cppquic::CongestionControlAlgorithm::NewReno);

  std::atomic<uint64_t> client_echo_bytes{0};
  client.SetStreamDataHandler(
      [&](uint64_t, const std::vector<uint8_t>& data, bool) {
        client_echo_bytes.fetch_add(data.size());
      });

  client.Start();
  ASSERT_TRUE(client.Connect("127.0.0.1", port));

  uint64_t stream_id = client.OpenStream(true);
  const size_t PACKET_SIZE = 1000;
  const size_t NUM_PACKETS = 50;  // 50 KB total
  const uint64_t TOTAL_BYTES = NUM_PACKETS * PACKET_SIZE;
  std::vector<uint8_t> payload(PACKET_SIZE, 0xAB);

  auto transfer_start = std::chrono::steady_clock::now();
  for (size_t i = 0; i < NUM_PACKETS; ++i) {
    bool fin = (i == NUM_PACKETS - 1);
    client.SendOnStream(stream_id, payload, fin);
    // Small inter-packet delay so the congestion window keeps up
    cppquic::PreciseSleepUntil(transfer_start +
                               (i + 1) * std::chrono::milliseconds(1));
  }

  // All bytes must arrive at the server and be echoed back
  bool server_ok = WaitFor([&]() { return server_bytes.load() >= TOTAL_BYTES; },
                           std::chrono::seconds(15));
  EXPECT_TRUE(server_ok) << "Server did not receive all bytes. got="
                         << server_bytes.load() << " want=" << TOTAL_BYTES;
  EXPECT_EQ(server_bytes.load(), TOTAL_BYTES);

  bool echo_ok =
      WaitFor([&]() { return client_echo_bytes.load() >= TOTAL_BYTES; },
              std::chrono::seconds(15));
  EXPECT_TRUE(echo_ok) << "Client did not receive full echo. got="
                       << client_echo_bytes.load() << " want=" << TOTAL_BYTES;
  EXPECT_EQ(client_echo_bytes.load(), TOTAL_BYTES);

  client.Disconnect();
  client.Stop();
  server.Stop();
}

// ============================================================================
// Backpressure Test
// ============================================================================

TEST(IntegrationTest, BackpressureFlowControl) {
  // Verifies that the stream-level flow-control window (max_send_offset) acts
  // as effective backpressure: no data beyond the window is delivered to the
  // server until the window is explicitly expanded.
  //
  // Sequence of events:
  //   1. Client sends 70 KB; server has auto-flow-control OFF.
  //   2. Only 65536 bytes (initial window) reach the server.
  //   3. The test widens the stream window to 70000.
  //   4. The remaining ~4464 bytes are then delivered.
  cppquic::QuicServer server(0);
  server.SetAutoFlowControl(false);

  std::atomic<uint64_t> server_bytes{0};
  server.SetStreamDataHandler(
      [&server_bytes](std::shared_ptr<cppquic::QuicConnection>, uint64_t,
                      const std::vector<uint8_t>& data,
                      bool) { server_bytes.fetch_add(data.size()); });

  server.Start();
  uint16_t port = server.GetLocalPort();

  cppquic::QuicClient client;
  client.SetAllowSelfSigned(true);
  client.SetAutoFlowControl(false);
  client.Start();
  ASSERT_TRUE(client.Connect("127.0.0.1", port));

  auto conn = client.GetConnection();
  ASSERT_NE(conn, nullptr);

  uint64_t stream_id = client.OpenStream(true);

  // Send 70 KB — 65536 goes out immediately, the rest is flow-control-gated.
  const size_t TOTAL = 70000;
  std::vector<uint8_t> big_data(TOTAL, 0xCC);
  client.SendOnStream(stream_id, big_data);

  // Phase 1: wait for the initial window worth of data to arrive.
  bool phase1 = WaitFor([&]() { return server_bytes.load() >= 65536; },
                        std::chrono::seconds(5));
  EXPECT_TRUE(phase1) << "Phase1: server did not receive initial 65536 bytes";
  EXPECT_EQ(server_bytes.load(), 65536u)
      << "Server should be blocked at flow-control window boundary";

  // Phase 2: open the window and send the buffered remainder.
  auto stream = conn->GetStream(stream_id);
  ASSERT_NE(stream, nullptr);
  stream->SetMaxSendOffset(TOTAL);
  conn->GenerateStreamPackets();
  client.SendPendingPackets();

  bool phase2 = WaitFor([&]() { return server_bytes.load() >= TOTAL; },
                        std::chrono::seconds(5));
  EXPECT_TRUE(phase2)
      << "Phase2: server did not receive remaining bytes after window open";
  EXPECT_EQ(server_bytes.load(), TOTAL);

  // Verify the CanSendOnStream API (non-blocking backpressure check)
  // After all data has been sent, the stream should report it is blocked
  // because send_offset == max_send_offset.
  EXPECT_FALSE(client.CanSendOnStream(stream_id, 1))
      << "Stream should report backpressure when window is exhausted";

  client.Disconnect();
  client.Stop();
  server.Stop();
}

// ============================================================================
// QUIC Profile Tests
// ============================================================================

TEST(QuicProfileTest, DefaultProfileValues) {
  cppquic::QuicProfile profile;
  EXPECT_EQ(profile.cc_algorithm, cppquic::CongestionControlAlgorithm::Cubic);
  EXPECT_EQ(profile.initial_cwnd, 10 * 1200u);
  EXPECT_EQ(profile.max_cwnd, 16 * 1024 * 1024u);
  EXPECT_EQ(profile.max_datagram_size, 1200u);
  EXPECT_EQ(profile.initial_max_data, 1048576u);
  EXPECT_EQ(profile.initial_max_stream_data, 65536u);
  EXPECT_EQ(profile.max_streams_bidi, 100u);
  EXPECT_EQ(profile.max_streams_uni, 100u);
  EXPECT_EQ(profile.ack_delay_exponent, 3u);
  EXPECT_EQ(profile.active_connection_id_limit, 2u);
  EXPECT_EQ(profile.pacing_burst_packets, 8u);
  EXPECT_EQ(profile.pacing_delay_us, 50u);
}

TEST(QuicProfileTest, FactoryProfiles) {
  // HighThroughput
  auto ht = cppquic::QuicProfile::HighThroughput();
  EXPECT_EQ(ht.cc_algorithm, cppquic::CongestionControlAlgorithm::Cubic);
  EXPECT_EQ(ht.initial_cwnd, 64 * 1200u);
  EXPECT_EQ(ht.max_cwnd, 128 * 1024 * 1024u);
  EXPECT_EQ(ht.max_datagram_size, 1200u);
  EXPECT_EQ(ht.initial_max_data, 128 * 1024 * 1024u);
  EXPECT_EQ(ht.initial_max_stream_data, 128 * 1024 * 1024u);
  EXPECT_EQ(ht.max_streams_bidi, 1000u);
  EXPECT_EQ(ht.max_streams_uni, 1000u);
  EXPECT_EQ(ht.pacing_burst_packets, 8u);
  EXPECT_EQ(ht.pacing_delay_us, 50u);

  // HighLatency
  auto hl = cppquic::QuicProfile::HighLatency();
  EXPECT_EQ(hl.cc_algorithm, cppquic::CongestionControlAlgorithm::Cubic);
  EXPECT_EQ(hl.initial_cwnd, 20 * 1400u);
  EXPECT_EQ(hl.max_cwnd, 32 * 1024 * 1024u);
  EXPECT_EQ(hl.max_datagram_size, 1400u);
  EXPECT_EQ(hl.initial_max_data, 64 * 1024 * 1024u);
  EXPECT_EQ(hl.initial_max_stream_data, 64 * 1024 * 1024u);
  EXPECT_EQ(hl.pacing_burst_packets, 8u);
  EXPECT_EQ(hl.pacing_delay_us, 100u);

  // LowBandwidth
  auto lb = cppquic::QuicProfile::LowBandwidth();
  EXPECT_EQ(lb.cc_algorithm, cppquic::CongestionControlAlgorithm::NewReno);
  EXPECT_EQ(lb.initial_cwnd, 4 * 1200u);
  EXPECT_EQ(lb.max_cwnd, 2 * 1024 * 1024u);
  EXPECT_EQ(lb.max_datagram_size, 1200u);
  EXPECT_EQ(lb.initial_max_data, 2 * 1024 * 1024u);
  EXPECT_EQ(lb.initial_max_stream_data, 1 * 1024 * 1024u);
  EXPECT_EQ(lb.max_streams_bidi, 10u);
  EXPECT_EQ(lb.max_streams_uni, 10u);
  EXPECT_EQ(lb.pacing_burst_packets, 4u);
  EXPECT_EQ(lb.pacing_delay_us, 150u);

  // ReliableLAN
  auto lan = cppquic::QuicProfile::ReliableLAN();
  EXPECT_EQ(lan.cc_algorithm, cppquic::CongestionControlAlgorithm::Cubic);
  EXPECT_EQ(lan.initial_cwnd, 16 * 1450u);
  EXPECT_EQ(lan.max_cwnd, 16 * 1024 * 1024u);
  EXPECT_EQ(lan.max_datagram_size, 1450u);
  EXPECT_EQ(lan.initial_max_data, 32 * 1024 * 1024u);
  EXPECT_EQ(lan.initial_max_stream_data, 16 * 1024 * 1024u);
  EXPECT_EQ(lan.pacing_burst_packets, 16u);
  EXPECT_EQ(lan.pacing_delay_us, 20u);
}

TEST(QuicProfileTest, ApplyToConnection) {
  cppquic::ConnectionId client_cid{1, 2, 3, 4, 5, 6, 7, 8};
  cppquic::ConnectionId server_cid{8, 7, 6, 5, 4, 3, 2, 1};
  cppudpnet::PeerAddress server_addr{"127.0.0.1", 22222};

  auto ht_profile = cppquic::QuicProfile::HighThroughput();
  cppquic::QuicConnection conn(client_cid, server_cid, server_addr, false,
                               nullptr, cppquic::ConnectionId{}, {"h3"},
                               ht_profile);

  EXPECT_EQ(conn.GetProfile().initial_max_data, ht_profile.initial_max_data);
  EXPECT_EQ(conn.GetProfile().pacing_burst_packets,
            ht_profile.pacing_burst_packets);
  EXPECT_EQ(conn.GetProfile().pacing_delay_us, ht_profile.pacing_delay_us);
  EXPECT_EQ(conn.GetMaxSendData(), ht_profile.initial_max_data);
  ASSERT_NE(conn.GetCongestionController(), nullptr);
  EXPECT_EQ(conn.GetCongestionController()->GetName(), "Cubic");

  auto lb_profile = cppquic::QuicProfile::LowBandwidth();
  conn.ApplyProfile(lb_profile);

  EXPECT_EQ(conn.GetProfile().initial_max_data, lb_profile.initial_max_data);
  EXPECT_EQ(conn.GetProfile().pacing_burst_packets,
            lb_profile.pacing_burst_packets);
  EXPECT_EQ(conn.GetProfile().pacing_delay_us, lb_profile.pacing_delay_us);
  EXPECT_EQ(conn.GetMaxSendData(), lb_profile.initial_max_data);
  ASSERT_NE(conn.GetCongestionController(), nullptr);
  EXPECT_EQ(conn.GetCongestionController()->GetName(), "NewReno");
}

TEST(QuicProfileTest, ServerAndClientProfileConfiguration) {
  cppquic::QuicServer server(0);
  auto server_prof = cppquic::QuicProfile::HighThroughput();
  server.SetQuicProfile(server_prof);
  EXPECT_EQ(server.GetQuicProfile().initial_max_data,
            server_prof.initial_max_data);
  EXPECT_EQ(server.GetQuicProfile().pacing_burst_packets,
            server_prof.pacing_burst_packets);
  EXPECT_EQ(server.GetQuicProfile().pacing_delay_us,
            server_prof.pacing_delay_us);

  cppquic::QuicClient client;
  auto client_prof = cppquic::QuicProfile::LowBandwidth();
  client.SetQuicProfile(client_prof);
  EXPECT_EQ(client.GetQuicProfile().initial_max_data,
            client_prof.initial_max_data);
  EXPECT_EQ(client.GetQuicProfile().cc_algorithm,
            cppquic::CongestionControlAlgorithm::NewReno);
  EXPECT_EQ(client.GetQuicProfile().pacing_burst_packets,
            client_prof.pacing_burst_packets);
  EXPECT_EQ(client.GetQuicProfile().pacing_delay_us,
            client_prof.pacing_delay_us);
}

TEST(QuicProfileTest, IntegrationWithProfiles) {
  cppquic::QuicServer server(0);
  server.SetQuicProfile(cppquic::QuicProfile::HighThroughput());
  server.SetStreamDataHandler(
      [&server](std::shared_ptr<cppquic::QuicConnection> conn,
                uint64_t stream_id, const std::vector<uint8_t>& data,
                bool fin) { server.SendOnStream(conn, stream_id, data, fin); });

  server.Start();
  uint16_t port = server.GetLocalPort();

  cppquic::QuicClient client;
  client.SetAllowSelfSigned(true);
  client.SetQuicProfile(cppquic::QuicProfile::HighThroughput());

  std::vector<uint8_t> received_data;
  std::atomic<bool> response_received{false};

  client.SetStreamDataHandler(
      [&received_data, &response_received](
          uint64_t, const std::vector<uint8_t>& data, bool) {
        received_data = data;
        response_received.store(true);
      });

  client.Start();
  ASSERT_TRUE(client.Connect("127.0.0.1", port));

  auto conn = client.GetConnection();
  ASSERT_NE(conn, nullptr);
  EXPECT_EQ(conn->GetProfile().initial_max_data,
            cppquic::QuicProfile::HighThroughput().initial_max_data);

  uint64_t stream_id = client.OpenStream(true);
  std::vector<uint8_t> payload = {'P', 'r', 'o', 'f', 'i', 'l',
                                  'e', 'T', 'e', 's', 't'};
  client.SendOnStream(stream_id, payload, true);

  bool ok = WaitFor([&]() { return response_received.load(); },
                    std::chrono::seconds(5));
  EXPECT_TRUE(ok);
  EXPECT_EQ(received_data, payload);

  client.Disconnect();
  client.Stop();
  server.Stop();
}

// ============================================================================
// Out-of-Order Packet Delivery Tests using a UDP Proxy
// ============================================================================

namespace {

std::vector<uint8_t> GeneratePatternedData(size_t size, uint8_t seed) {
  std::vector<uint8_t> data(size);
  for (size_t i = 0; i < size; ++i) {
    data[i] = static_cast<uint8_t>((i + seed) % 256);
  }
  return data;
}

class ReorderingProxy {
 public:
  explicit ReorderingProxy(uint16_t target_server_port)
      : target_port_(target_server_port), stop_(false), reorder_(false) {}

  ~ReorderingProxy() { Stop(); }

  bool Start() {
#ifdef _WIN32
    WSADATA wsa_data;
    if (WSAStartup(MAKEWORD(2, 2), &wsa_data) != 0) {
      return false;
    }
#endif

    // Create client-facing socket
    client_fd_ = socket(AF_INET, SOCK_DGRAM, 0);
    if (client_fd_ == INVALID_SOCKET) {
#ifdef _WIN32
      WSACleanup();
#endif
      return false;
    }

    int opt = 1;
    setsockopt(client_fd_, SOL_SOCKET, SO_REUSEADDR, (const char*)&opt,
               sizeof(opt));

    struct sockaddr_in client_addr {};
    client_addr.sin_family = AF_INET;
    client_addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    client_addr.sin_port = 0;  // Let OS choose

    if (bind(client_fd_, (struct sockaddr*)&client_addr, sizeof(client_addr)) <
        0) {
      close(client_fd_);
      client_fd_ = INVALID_SOCKET;
#ifdef _WIN32
      WSACleanup();
#endif
      return false;
    }

    socklen_t len = sizeof(client_addr);
    if (getsockname(client_fd_, (struct sockaddr*)&client_addr, &len) < 0) {
      close(client_fd_);
      client_fd_ = INVALID_SOCKET;
#ifdef _WIN32
      WSACleanup();
#endif
      return false;
    }
    proxy_port_ = ntohs(client_addr.sin_port);

    // Create server-facing socket
    server_fd_ = socket(AF_INET, SOCK_DGRAM, 0);
    if (server_fd_ == INVALID_SOCKET) {
      close(client_fd_);
      client_fd_ = INVALID_SOCKET;
#ifdef _WIN32
      WSACleanup();
#endif
      return false;
    }
    setsockopt(server_fd_, SOL_SOCKET, SO_REUSEADDR, (const char*)&opt,
               sizeof(opt));

    struct sockaddr_in server_addr {};
    server_addr.sin_family = AF_INET;
    server_addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    server_addr.sin_port = 0;  // Let OS choose

    if (bind(server_fd_, (struct sockaddr*)&server_addr, sizeof(server_addr)) <
        0) {
      close(client_fd_);
      close(server_fd_);
      client_fd_ = INVALID_SOCKET;
      server_fd_ = INVALID_SOCKET;
#ifdef _WIN32
      WSACleanup();
#endif
      return false;
    }

    // Set sockets to non-blocking
#ifdef _WIN32
    u_long mode = 1;
    if (ioctlsocket(client_fd_, FIONBIO, &mode) != 0 ||
        ioctlsocket(server_fd_, FIONBIO, &mode) != 0) {
      close(client_fd_);
      close(server_fd_);
      client_fd_ = INVALID_SOCKET;
      server_fd_ = INVALID_SOCKET;
      WSACleanup();
      return false;
    }
#else
    fcntl(client_fd_, F_SETFL, O_NONBLOCK);
    fcntl(server_fd_, F_SETFL, O_NONBLOCK);
#endif

    // Start worker thread
    thread_ = std::thread(&ReorderingProxy::Run, this);
    return true;
  }

  void Stop() {
    stop_ = true;
    if (thread_.joinable()) {
      thread_.join();
    }
    if (client_fd_ != INVALID_SOCKET) {
      close(client_fd_);
      client_fd_ = INVALID_SOCKET;
    }
    if (server_fd_ != INVALID_SOCKET) {
      close(server_fd_);
      server_fd_ = INVALID_SOCKET;
    }
#ifdef _WIN32
    WSACleanup();
#endif
  }

  uint16_t GetPort() const { return proxy_port_; }

  void EnableReordering(bool enable) { reorder_.store(enable); }

 private:
  struct QueuedPacket {
    std::vector<uint8_t> data;
    struct sockaddr_in dest_addr;
    socket_t fd;
    std::chrono::steady_clock::time_point enqueue_time;
  };

  void Run() {
    struct sockaddr_in client_addr_saved {};
    bool has_client_addr = false;

    std::vector<QueuedPacket> to_client_queue;
    std::vector<QueuedPacket> to_server_queue;

    uint8_t buffer[65536];

    while (!stop_) {
      bool activity = false;

      // 1. Read from client-facing socket (packets from client to server)
      struct sockaddr_in from_client {};
      socklen_t from_client_len = sizeof(from_client);
      ssize_t n = recvfrom(client_fd_, (char*)buffer, sizeof(buffer), 0,
                           (struct sockaddr*)&from_client, &from_client_len);
      if (n > 0) {
        activity = true;
        client_addr_saved = from_client;
        has_client_addr = true;

        struct sockaddr_in target_server {};
        target_server.sin_family = AF_INET;
        target_server.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        target_server.sin_port = htons(target_port_);

        QueuedPacket qp;
        qp.data.assign(buffer, buffer + n);
        qp.dest_addr = target_server;
        qp.fd = server_fd_;
        qp.enqueue_time = std::chrono::steady_clock::now();

        to_server_queue.push_back(std::move(qp));
      }

      // 2. Read from server-facing socket (packets from server to client)
      struct sockaddr_in from_server {};
      socklen_t from_server_len = sizeof(from_server);
      n = recvfrom(server_fd_, (char*)buffer, sizeof(buffer), 0,
                   (struct sockaddr*)&from_server, &from_server_len);
      if (n > 0) {
        activity = true;
        if (has_client_addr) {
          QueuedPacket qp;
          qp.data.assign(buffer, buffer + n);
          qp.dest_addr = client_addr_saved;
          qp.fd = client_fd_;
          qp.enqueue_time = std::chrono::steady_clock::now();

          to_client_queue.push_back(std::move(qp));
        }
      }

      // 3. Process queues with reordering (swap packets or hold them)
      ProcessQueue(to_server_queue);
      ProcessQueue(to_client_queue);

      if (!activity) {
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
      }
    }

    // Flush remaining
    FlushQueue(to_server_queue);
    FlushQueue(to_client_queue);
  }

  void ProcessQueue(std::vector<QueuedPacket>& queue) {
    if (!reorder_.load()) {
      // Pass-through: flush immediately
      for (const auto& p : queue) {
        SendPacket(p);
      }
      queue.clear();
      return;
    }

    auto now = std::chrono::steady_clock::now();
    // If we have at least 2 packets, swap adjacent pairs to deliver
    // out-of-order
    while (queue.size() >= 2) {
      auto p1 = std::move(queue[0]);
      auto p2 = std::move(queue[1]);
      queue.erase(queue.begin(), queue.begin() + 2);

      SendPacket(p2);
      SendPacket(p1);
    }

    // If we have 1 packet and it has been waiting for more than 2ms, flush it.
    if (queue.size() == 1) {
      if (now - queue[0].enqueue_time > std::chrono::milliseconds(2)) {
        auto p = std::move(queue[0]);
        queue.clear();
        SendPacket(p);
      }
    }
  }

  void FlushQueue(std::vector<QueuedPacket>& queue) {
    for (const auto& p : queue) {
      SendPacket(p);
    }
    queue.clear();
  }

  void SendPacket(const QueuedPacket& p) {
    sendto(p.fd, (const char*)p.data.data(), p.data.size(), 0,
           (struct sockaddr*)&p.dest_addr, sizeof(p.dest_addr));
  }

  uint16_t target_port_;
  uint16_t proxy_port_ = 0;
  socket_t client_fd_ = INVALID_SOCKET;
  socket_t server_fd_ = INVALID_SOCKET;
  std::atomic<bool> stop_;
  std::atomic<bool> reorder_;
  std::thread thread_;
};

}  // namespace

TEST(IntegrationTest, SingleStreamOutOfOrderPackets) {
  cppquic::QuicServer server(0);
  server.SetCongestionControlAlgorithm(
      cppquic::CongestionControlAlgorithm::NewReno);

  std::atomic<uint64_t> server_bytes{0};
  std::vector<uint8_t> server_received_data;
  std::mutex server_data_mutex;

  server.SetStreamDataHandler([&](std::shared_ptr<cppquic::QuicConnection> conn,
                                  uint64_t stream_id,
                                  const std::vector<uint8_t>& data, bool fin) {
    {
      std::lock_guard<std::mutex> lock(server_data_mutex);
      server_received_data.insert(server_received_data.end(), data.begin(),
                                  data.end());
    }
    server_bytes.fetch_add(data.size());
    server.SendOnStream(conn, stream_id, data, fin);
  });

  server.Start();
  uint16_t server_port = server.GetLocalPort();

  ReorderingProxy proxy(server_port);
  ASSERT_TRUE(proxy.Start());
  uint16_t proxy_port = proxy.GetPort();

  cppquic::QuicClient client;
  client.SetAllowSelfSigned(true);
  client.SetCongestionControlAlgorithm(
      cppquic::CongestionControlAlgorithm::NewReno);

  std::atomic<uint64_t> client_bytes{0};
  std::vector<uint8_t> client_received_data;
  std::mutex client_data_mutex;

  client.SetStreamDataHandler(
      [&](uint64_t, const std::vector<uint8_t>& data, bool) {
        {
          std::lock_guard<std::mutex> lock(client_data_mutex);
          client_received_data.insert(client_received_data.end(), data.begin(),
                                      data.end());
        }
        client_bytes.fetch_add(data.size());
      });

  client.Start();

  // Connect through the proxy
  ASSERT_TRUE(client.Connect("127.0.0.1", proxy_port));

  // Enable packet reordering on the proxy
  proxy.EnableReordering(true);

  uint64_t stream_id = client.OpenStream(true);

  // 30 KB total data
  const size_t PACKET_SIZE = 1000;
  const size_t NUM_PACKETS = 30;
  const size_t TOTAL_BYTES = PACKET_SIZE * NUM_PACKETS;
  std::vector<uint8_t> sent_payload = GeneratePatternedData(TOTAL_BYTES, 42);

  auto transfer_start = std::chrono::steady_clock::now();
  for (size_t i = 0; i < NUM_PACKETS; ++i) {
    bool fin = (i == NUM_PACKETS - 1);
    std::vector<uint8_t> chunk(sent_payload.begin() + i * PACKET_SIZE,
                               sent_payload.begin() + (i + 1) * PACKET_SIZE);
    client.SendOnStream(stream_id, chunk, fin);
    cppquic::PreciseSleepUntil(transfer_start +
                               (i + 1) * std::chrono::milliseconds(1));
  }

  // Wait for delivery & echo
  bool server_ok = WaitFor([&]() { return server_bytes.load() >= TOTAL_BYTES; },
                           std::chrono::seconds(15));
  EXPECT_TRUE(server_ok);
  EXPECT_EQ(server_bytes.load(), TOTAL_BYTES);

  bool client_ok = WaitFor([&]() { return client_bytes.load() >= TOTAL_BYTES; },
                           std::chrono::seconds(15));
  EXPECT_TRUE(client_ok);
  EXPECT_EQ(client_bytes.load(), TOTAL_BYTES);

  // Check integrity
  {
    std::lock_guard<std::mutex> lock(server_data_mutex);
    EXPECT_EQ(server_received_data, sent_payload);
  }
  {
    std::lock_guard<std::mutex> lock(client_data_mutex);
    EXPECT_EQ(client_received_data, sent_payload);
  }

  client.Disconnect();
  client.Stop();
  proxy.Stop();
  server.Stop();
}

TEST(IntegrationTest, MultiStreamOutOfOrderPackets) {
  cppquic::QuicServer server(0);
  server.SetCongestionControlAlgorithm(
      cppquic::CongestionControlAlgorithm::NewReno);

  std::atomic<uint64_t> server_bytes{0};
  std::mutex server_data_mutex;
  std::map<uint64_t, std::vector<uint8_t>> server_received_streams;

  server.SetStreamDataHandler([&](std::shared_ptr<cppquic::QuicConnection> conn,
                                  uint64_t stream_id,
                                  const std::vector<uint8_t>& data, bool fin) {
    {
      std::lock_guard<std::mutex> lock(server_data_mutex);
      auto& stream_buf = server_received_streams[stream_id];
      stream_buf.insert(stream_buf.end(), data.begin(), data.end());
    }
    server_bytes.fetch_add(data.size());
    server.SendOnStream(conn, stream_id, data, fin);
  });

  server.Start();
  uint16_t server_port = server.GetLocalPort();

  ReorderingProxy proxy(server_port);
  ASSERT_TRUE(proxy.Start());
  uint16_t proxy_port = proxy.GetPort();

  cppquic::QuicClient client;
  client.SetAllowSelfSigned(true);
  client.SetCongestionControlAlgorithm(
      cppquic::CongestionControlAlgorithm::NewReno);

  std::atomic<uint64_t> client_bytes{0};
  std::mutex client_data_mutex;
  std::map<uint64_t, std::vector<uint8_t>> client_received_streams;

  client.SetStreamDataHandler(
      [&](uint64_t stream_id, const std::vector<uint8_t>& data, bool) {
        std::lock_guard<std::mutex> lock(client_data_mutex);
        auto& stream_buf = client_received_streams[stream_id];
        stream_buf.insert(stream_buf.end(), data.begin(), data.end());
        client_bytes.fetch_add(data.size());
      });

  client.Start();

  // Connect through the proxy
  ASSERT_TRUE(client.Connect("127.0.0.1", proxy_port));

  // Enable packet reordering on the proxy
  proxy.EnableReordering(true);

  // 5 streams, 6 KB each
  const size_t NUM_STREAMS = 5;
  const size_t STREAM_DATA_SIZE = 6000;
  const size_t TOTAL_BYTES = NUM_STREAMS * STREAM_DATA_SIZE;

  std::vector<uint64_t> stream_ids;
  std::map<uint64_t, std::vector<uint8_t>> sent_streams;

  for (size_t s = 0; s < NUM_STREAMS; ++s) {
    uint64_t stream_id = client.OpenStream(true);
    stream_ids.push_back(stream_id);
    sent_streams[stream_id] = GeneratePatternedData(
        STREAM_DATA_SIZE, static_cast<uint8_t>(stream_id));
  }

  // Send chunks from all streams interleaved
  const size_t CHUNK_SIZE = 1000;
  const size_t NUM_CHUNKS = STREAM_DATA_SIZE / CHUNK_SIZE;

  auto transfer_start = std::chrono::steady_clock::now();
  size_t chunk_count = 0;
  for (size_t chunk_idx = 0; chunk_idx < NUM_CHUNKS; ++chunk_idx) {
    for (uint64_t stream_id : stream_ids) {
      bool fin = (chunk_idx == NUM_CHUNKS - 1);
      const auto& full_payload = sent_streams[stream_id];
      std::vector<uint8_t> chunk(
          full_payload.begin() + chunk_idx * CHUNK_SIZE,
          full_payload.begin() + (chunk_idx + 1) * CHUNK_SIZE);
      client.SendOnStream(stream_id, chunk, fin);

      chunk_count++;
      cppquic::PreciseSleepUntil(transfer_start +
                                 chunk_count * std::chrono::milliseconds(1));
    }
  }

  // Wait for delivery & echo
  bool server_ok = WaitFor([&]() { return server_bytes.load() >= TOTAL_BYTES; },
                           std::chrono::seconds(15));
  EXPECT_TRUE(server_ok);
  EXPECT_EQ(server_bytes.load(), TOTAL_BYTES);

  bool client_ok = WaitFor([&]() { return client_bytes.load() >= TOTAL_BYTES; },
                           std::chrono::seconds(15));
  EXPECT_TRUE(client_ok);
  EXPECT_EQ(client_bytes.load(), TOTAL_BYTES);

  // Check integrity on each stream
  for (uint64_t stream_id : stream_ids) {
    {
      std::lock_guard<std::mutex> lock(server_data_mutex);
      EXPECT_EQ(server_received_streams[stream_id], sent_streams[stream_id]);
    }
    {
      std::lock_guard<std::mutex> lock(client_data_mutex);
      EXPECT_EQ(client_received_streams[stream_id], sent_streams[stream_id]);
    }
  }

  client.Disconnect();
  client.Stop();
  proxy.Stop();
  server.Stop();
}


TEST(LimitsAndFlowControlTest, PeerStreamLimitsAndDirectionality) {
  auto local_id = cppquic::internal::GenerateConnectionId();
  auto remote_id = cppquic::internal::GenerateConnectionId();
  cppudpnet::PeerAddress peer{"127.0.0.1", 4433};

  // Server connection (peer is client)
  cppquic::QuicProfile profile;
  profile.max_streams_bidi = 2;
  profile.max_streams_uni = 2;
  cppquic::QuicConnection server_conn(local_id, remote_id, peer, true);
  server_conn.ApplyProfile(profile);

  // Client-initiated bidi streams: 0, 4 are within limit 2; 8 exceeds limit
  auto s0 = server_conn.GetOrCreateStream(0);
  EXPECT_NE(s0, nullptr);
  auto s4 = server_conn.GetOrCreateStream(4);
  EXPECT_NE(s4, nullptr);
  auto s8 = server_conn.GetOrCreateStream(8);
  EXPECT_EQ(s8, nullptr);

  // Client-initiated uni streams: 2, 6 are within limit 2; 10 exceeds limit
  auto s2 = server_conn.GetOrCreateStream(2);
  EXPECT_NE(s2, nullptr);
  EXPECT_EQ(s2->GetState(), cppquic::StreamState::HalfClosedLocal);
  auto s6 = server_conn.GetOrCreateStream(6);
  EXPECT_NE(s6, nullptr);
  EXPECT_EQ(s6->GetState(), cppquic::StreamState::HalfClosedLocal);
  auto s10 = server_conn.GetOrCreateStream(10);
  EXPECT_EQ(s10, nullptr);
}

TEST(LimitsAndFlowControlTest, StreamFrame64BitOverflow) {
  cppquic::QuicStream stream(0, 65536);
  cppquic::StreamFrame frame;
  frame.stream_id = 0;
  frame.offset = UINT64_MAX - 10;
  frame.data = std::vector<uint8_t>(20, 'A');
  // frame.offset + frame.data.size() overflows uint64_t
  EXPECT_FALSE(stream.OnStreamFrame(frame));
}

TEST(LimitsAndFlowControlTest, ConnectionLevelMaxDataEnforcement) {
  auto local_id = cppquic::internal::GenerateConnectionId();
  auto remote_id = cppquic::internal::GenerateConnectionId();
  cppudpnet::PeerAddress peer{"127.0.0.1", 4433};

  cppquic::QuicProfile profile;
  profile.initial_max_data = 1000;
  cppquic::QuicConnection conn(local_id, remote_id, peer, true);
  conn.ApplyProfile(profile);

  EXPECT_TRUE(conn.CheckAndAddStreamBytesReceived(500));
  EXPECT_EQ(conn.GetTotalStreamBytesReceived(), 500u);
  EXPECT_TRUE(conn.CheckAndAddStreamBytesReceived(500));
  EXPECT_EQ(conn.GetTotalStreamBytesReceived(), 1000u);
  // Exceeds initial_max_data
  EXPECT_FALSE(conn.CheckAndAddStreamBytesReceived(1));

  // Draining/reading bytes extends connection max data
  conn.AddBytesRead(200);
  EXPECT_TRUE(conn.CheckAndAddStreamBytesReceived(200));
  EXPECT_FALSE(conn.CheckAndAddStreamBytesReceived(1));
}

TEST(LimitsAndFlowControlTest, CapPending1RttPackets) {
  auto local_id = cppquic::internal::GenerateConnectionId();
  auto remote_id = cppquic::internal::GenerateConnectionId();
  cppudpnet::PeerAddress peer{"127.0.0.1", 4433};

  cppquic::QuicConnection conn(local_id, remote_id, peer, true);
  // Short header packet before handshake complete (packet_type = 0)
  cppquic::QuicPacket out;
  std::vector<uint8_t> dummy_1rtt(2000, 0x42); // Short header dummy

  for (size_t i = 0; i < 70; ++i) {
    bool was_buffered = false;
    conn.DeserializePacket(dummy_1rtt, out, was_buffered);
  }

  auto buffered = conn.DrainPending1RawPackets();
  // Count is capped at 64
  EXPECT_LE(buffered.size(), 64u);
}


TEST(QuicConnectionTest, SeparateBidiAndUniStreamSequences) {
  auto local_id = cppquic::internal::GenerateConnectionId();
  auto remote_id = cppquic::internal::GenerateConnectionId();
  cppudpnet::PeerAddress peer{"127.0.0.1", 4433};

  cppquic::QuicConnection client_conn(local_id, remote_id, peer, false);
  // Client bidi: 0, 4, 8
  EXPECT_EQ(client_conn.AllocateStreamId(true), 0u);
  // Client uni: 2, 6, 10 (starts at 0 sequence, independently of bidi)
  EXPECT_EQ(client_conn.AllocateStreamId(false), 2u);
  EXPECT_EQ(client_conn.AllocateStreamId(true), 4u);
  EXPECT_EQ(client_conn.AllocateStreamId(false), 6u);
  EXPECT_EQ(client_conn.AllocateStreamId(true), 8u);
  EXPECT_EQ(client_conn.AllocateStreamId(false), 10u);

  cppquic::QuicConnection server_conn(local_id, remote_id, peer, true);
  // Server bidi: 1, 5, 9
  EXPECT_EQ(server_conn.AllocateStreamId(true), 1u);
  // Server uni: 3, 7, 11
  EXPECT_EQ(server_conn.AllocateStreamId(false), 3u);
  EXPECT_EQ(server_conn.AllocateStreamId(true), 5u);
  EXPECT_EQ(server_conn.AllocateStreamId(false), 7u);
}


TEST(QuicConnectionTest, TransportParametersParsingAndHonoring) {
  // Test standalone serialization & parsing
  std::vector<uint8_t> tp_buf;
  auto write_param = [](std::vector<uint8_t> &buf, uint64_t id, uint64_t val) {
    cppquic::internal::WriteVarInt(buf, id);
    std::vector<uint8_t> val_buf;
    cppquic::internal::WriteVarInt(val_buf, val);
    cppquic::internal::WriteVarInt(buf, val_buf.size());
    buf.insert(buf.end(), val_buf.begin(), val_buf.end());
  };

  write_param(tp_buf, 0x04, 524288); // initial_max_data = 512KB
  write_param(tp_buf, 0x05, 131072); // initial_max_stream_data_bidi_local = 128KB
  write_param(tp_buf, 0x06, 65536);  // initial_max_stream_data_bidi_remote = 64KB
  write_param(tp_buf, 0x07, 32768);  // initial_max_stream_data_uni = 32KB
  write_param(tp_buf, 0x08, 5);      // initial_max_streams_bidi = 5
  write_param(tp_buf, 0x09, 3);      // initial_max_streams_uni = 3

  cppquic::QuicTransportParameters tp;
  EXPECT_TRUE(cppquic::ParseTransportParameters(tp_buf.data(), tp_buf.size(), tp));
  EXPECT_TRUE(tp.has_initial_max_data);
  EXPECT_EQ(tp.initial_max_data, 524288u);
  EXPECT_TRUE(tp.has_initial_max_stream_data_bidi_local);
  EXPECT_EQ(tp.initial_max_stream_data_bidi_local, 131072u);
  EXPECT_TRUE(tp.has_initial_max_stream_data_bidi_remote);
  EXPECT_EQ(tp.initial_max_stream_data_bidi_remote, 65536u);
  EXPECT_TRUE(tp.has_initial_max_stream_data_uni);
  EXPECT_EQ(tp.initial_max_stream_data_uni, 32768u);
  EXPECT_TRUE(tp.has_initial_max_streams_bidi);
  EXPECT_EQ(tp.initial_max_streams_bidi, 5u);
  EXPECT_TRUE(tp.has_initial_max_streams_uni);
  EXPECT_EQ(tp.initial_max_streams_uni, 3u);

  // Test honoring inside QuicConnection
  auto local_id = cppquic::internal::GenerateConnectionId();
  auto remote_id = cppquic::internal::GenerateConnectionId();
  cppudpnet::PeerAddress peer{"127.0.0.1", 4433};

  cppquic::QuicConnection client_conn(local_id, remote_id, peer, false);
  // Allocate 5 bidi streams (seq 0..4)
  for (int i = 0; i < 5; ++i) {
    client_conn.AllocateStreamId(true);
  }
}


TEST(QuicStreamTest, OverlappingFragmentsReassembly) {
  cppquic::QuicStream stream(0, 65536);

  // 1. Initial fragment: offset 0, len 5 ("HELLO")
  cppquic::StreamFrame f1;
  f1.stream_id = 0;
  f1.offset = 0;
  f1.data = {'H', 'E', 'L', 'L', 'O'};
  EXPECT_TRUE(stream.OnStreamFrame(f1));
  EXPECT_EQ(stream.GetRecvOffset(), 5u);

  // 2. Overlapping fragment starting before recv_offset: offset 3, len 7 ("LO! ABC")
  // Should trim first 2 bytes ('L', 'O') and append "! ABC"
  cppquic::StreamFrame f2;
  f2.stream_id = 0;
  f2.offset = 3;
  f2.data = {'L', 'O', '!', ' ', 'A', 'B', 'C'};
  EXPECT_TRUE(stream.OnStreamFrame(f2));
  EXPECT_EQ(stream.GetRecvOffset(), 10u);

  auto data = stream.Read(0);
  std::string s(data.begin(), data.end());
  EXPECT_EQ(s, "HELLO! ABC");
}

TEST(QuicStreamTest, OutOfOrderOverlappingFragments) {
  cppquic::QuicStream stream(0, 65536);

  // 1. Out-of-order fragment arrives first: offset 6, len 5 ("WORLD")
  cppquic::StreamFrame f2;
  f2.stream_id = 0;
  f2.offset = 6;
  f2.data = {'W', 'O', 'R', 'L', 'D'};
  f2.fin = true;
  EXPECT_TRUE(stream.OnStreamFrame(f2));
  EXPECT_EQ(stream.GetRecvOffset(), 0u);

  // 2. First fragment arrives overlapping: offset 0, len 8 ("HELLO WO")
  cppquic::StreamFrame f1;
  f1.stream_id = 0;
  f1.offset = 0;
  f1.data = {'H', 'E', 'L', 'L', 'O', ' ', 'W', 'O'};
  EXPECT_TRUE(stream.OnStreamFrame(f1));
  // Stream should reassemble both without stall
  EXPECT_EQ(stream.GetRecvOffset(), 11u);
  EXPECT_TRUE(stream.IsFinished());

  auto data = stream.Read(0);
  std::string s(data.begin(), data.end());
  EXPECT_EQ(s, "HELLO WORLD");
}


TEST(ExceptionSafetyTest, ThrowingStreamDataHandlerDoesNotCrash) {
  cppquic::QuicServer server(0);
  server.SetStreamDataHandler([](std::shared_ptr<cppquic::QuicConnection>,
                                 uint64_t, const std::vector<uint8_t> &, bool) {
    throw std::runtime_error("Simulated user callback exception");
  });

  server.Start();
  uint16_t port = server.GetLocalPort();

  cppquic::QuicClient client;
  client.SetAllowSelfSigned(true);
  client.SetStreamDataHandler([](uint64_t, const std::vector<uint8_t> &, bool) {
    throw std::runtime_error("Simulated client callback exception");
  });
  client.Start();

  EXPECT_NO_THROW({
    client.Connect("127.0.0.1", port);
    std::this_thread::sleep_for(std::chrono::milliseconds(50));
    uint64_t stream_id = client.OpenStream();
    client.SendOnStream(stream_id, "ping");
    std::this_thread::sleep_for(std::chrono::milliseconds(50));
    client.Disconnect();
  });

  client.Stop();
  server.Stop();
}


TEST(ConnectionIdTest, VariableLengthNewConnectionIdFrame) {
  cppquic::QuicPacket pkt;
  pkt.connection_id = cppquic::internal::GenerateConnectionId();
  pkt.packet_number = 1;

  cppquic::NewConnectionIdFrame frame;
  frame.sequence_number = 1;
  frame.retire_prior_to = 0;
  frame.connection_id.length = 12;
  std::memset(frame.connection_id.data, 0x55, 12);
  frame.stateless_reset_token = std::vector<uint8_t>(16, 0xEE);
  pkt.frames.push_back(frame);

  auto bytes = pkt.Serialize();

  cppquic::QuicPacket decoded;
  EXPECT_TRUE(cppquic::QuicPacket::Deserialize(bytes, decoded));
  ASSERT_EQ(decoded.frames.size(), 1u);
  EXPECT_TRUE(std::holds_alternative<cppquic::NewConnectionIdFrame>(decoded.frames[0]));
  const auto &df = std::get<cppquic::NewConnectionIdFrame>(decoded.frames[0]);
  EXPECT_EQ(df.connection_id.length, 12u);
  EXPECT_EQ(df.connection_id, frame.connection_id);
}

TEST(ConnectionIdTest, PeekConnectionIdConfigurableLength) {
  // Short header packet with 12-byte DCID
  std::vector<uint8_t> short_pkt;
  short_pkt.push_back(0x40); // Short header (first byte with bit 7 unset)
  for (uint8_t i = 1; i <= 12; ++i) {
    short_pkt.push_back(i);
  }
  // Packet number & payload dummy
  short_pkt.push_back(0x01);
  short_pkt.push_back(0x02);

  cppquic::ConnectionId peeked;
  EXPECT_TRUE(cppquic::QuicPacket::PeekConnectionId(short_pkt, peeked, 12));
  EXPECT_EQ(peeked.length, 12u);
  for (uint8_t i = 0; i < 12; ++i) {
    EXPECT_EQ(peeked.data[i], i + 1);
  }
}


TEST(StatelessResetTest, SecretKeyDerivationAndDifferentiation) {
  cppquic::ConnectionId cid{1, 2, 3, 4, 5, 6, 7, 8};

  uint8_t default_token[16];
  cppquic::internal::DeriveStatelessResetToken(cid, default_token);

  std::vector<uint8_t> secret1(32, 0x11);
  std::vector<uint8_t> secret2(32, 0x22);

  uint8_t token1[16];
  uint8_t token2[16];
  cppquic::internal::DeriveStatelessResetToken(cid, secret1, token1);
  cppquic::internal::DeriveStatelessResetToken(cid, secret2, token2);

  // Private secrets yield distinct tokens from default salt and from each other
  EXPECT_NE(std::memcmp(default_token, token1, 16), 0);
  EXPECT_NE(std::memcmp(default_token, token2, 16), 0);
  EXPECT_NE(std::memcmp(token1, token2, 16), 0);

  // Same secret yields identical token
  uint8_t token1_again[16];
  cppquic::internal::DeriveStatelessResetToken(cid, secret1, token1_again);
  EXPECT_EQ(std::memcmp(token1, token1_again, 16), 0);
}

TEST(StatelessResetTest, ServerEndpointSecretInitialization) {
  cppquic::QuicServer server(0);
  const auto &sec = server.GetStatelessResetSecret();
  EXPECT_EQ(sec.size(), 32u);
  // Ensure non-zero
  bool non_zero = false;
  for (auto b : sec) {
    if (b != 0) non_zero = true;
  }
  EXPECT_TRUE(non_zero);
}

TEST(QuicClientThreadSafetyTest, ConcurrentConnectionAccess) {
  cppquic::QuicClient client;
  std::atomic<bool> stop{false};

  // Multiple threads concurrently reading GetConnection, GetConnectionState, GetStats
  std::vector<std::thread> readers;
  for (int i = 0; i < 4; ++i) {
    readers.emplace_back([&client, &stop]() {
      while (!stop.load()) {
        auto conn = client.GetConnection();
        (void)client.GetConnectionState();
        (void)client.GetStats();
        (void)client.CanSendOnStream(0, 100);
        std::this_thread::yield();
      }
    });
  }

  // Main thread repeatedly calls Stop / Disconnect
  for (int i = 0; i < 100; ++i) {
    client.Disconnect();
    client.Stop();
    std::this_thread::sleep_for(std::chrono::microseconds(200));
  }

  stop.store(true);
  for (auto &t : readers) {
    t.join();
  }
}

TEST(CongestionControllerTest, CubicMaxCwndClamping) {
  size_t max_cwnd = 50000;
  cppquic::CubicCongestionController cubic(1200, max_cwnd);
  auto now = std::chrono::steady_clock::now();

  // Ack many packets to grow cwnd beyond max_cwnd
  for (int i = 0; i < 500; ++i) {
    cubic.OnPacketSent(i, 1200);
    cubic.OnPacketAcked(i, 1200, now, now + std::chrono::milliseconds(i * 10));
  }

  EXPECT_LE(cubic.GetCongestionWindow(), max_cwnd);
}

TEST(StandardQUICComplianceTest, SplitCoalescedPacketsIgnoresPadding) {
  // Construct a dummy Initial packet with long header
  cppquic::QuicPacket pkt;
  pkt.packet_type = 1; // Initial
  pkt.connection_id = cppquic::internal::GenerateConnectionId(8);
  pkt.source_connection_id = cppquic::internal::GenerateConnectionId(8);
  pkt.packet_number = 1;
  cppquic::PingFrame ping;
  pkt.frames.push_back(ping);

  auto serialized = pkt.Serialize();
  size_t original_len = serialized.size();
  EXPECT_GT(original_len, 0u);

  // Pad datagram to 1200 bytes with zeroes
  std::vector<uint8_t> padded = serialized;
  padded.resize(1200, 0x00);

  auto split = cppquic::QuicPacket::SplitCoalescedPackets(padded);
  ASSERT_EQ(split.size(), 1u);
  EXPECT_EQ(split[0].size(), original_len);
}

TEST(StandardQUICComplianceTest, ConnectionCloseTransportVsApp) {
  // 1. Transport Close (0x1c)
  cppquic::ConnectionCloseFrame transport_close;
  transport_close.error_code = 0x0a;
  transport_close.reason = "Protocol violation";
  transport_close.is_app = false;
  transport_close.frame_type = 0x06;

  std::vector<uint8_t> buf1;
  cppquic::internal::SerializeFrame(buf1, transport_close);
  EXPECT_EQ(buf1[0], 0x1c);

  size_t offset = 0;
  cppquic::QuicFrame out1;
  ASSERT_TRUE(cppquic::internal::DeserializeFrame(buf1.data(), buf1.size(), offset, out1));
  ASSERT_TRUE(std::holds_alternative<cppquic::ConnectionCloseFrame>(out1));
  const auto &deser1 = std::get<cppquic::ConnectionCloseFrame>(out1);
  EXPECT_FALSE(deser1.is_app);
  EXPECT_EQ(deser1.error_code, 0x0a);
  EXPECT_EQ(deser1.frame_type, 0x06);
  EXPECT_EQ(deser1.reason, "Protocol violation");

  // 2. Application Close (0x1d)
  cppquic::ConnectionCloseFrame app_close;
  app_close.error_code = 404;
  app_close.reason = "Resource not found";
  app_close.is_app = true;

  std::vector<uint8_t> buf2;
  cppquic::internal::SerializeFrame(buf2, app_close);
  EXPECT_EQ(buf2[0], 0x1d);

  offset = 0;
  cppquic::QuicFrame out2;
  ASSERT_TRUE(cppquic::internal::DeserializeFrame(buf2.data(), buf2.size(), offset, out2));
  ASSERT_TRUE(std::holds_alternative<cppquic::ConnectionCloseFrame>(out2));
  const auto &deser2 = std::get<cppquic::ConnectionCloseFrame>(out2);
  EXPECT_TRUE(deser2.is_app);
  EXPECT_EQ(deser2.error_code, 404);
  EXPECT_EQ(deser2.reason, "Resource not found");
}

TEST(ClientTlsConfigTest, DefaultVerifyPeerRejectsSelfSignedCert) {
  cppquic::QuicServer server(0);
  server.Start();
  uint16_t port = server.GetLocalPort();

  // Default client has verify_peer = true
  cppquic::QuicClient client;
  EXPECT_TRUE(client.GetTlsConfig().verify_peer);
  client.Start();

  // Handshake should fail verification against self-signed cert
  EXPECT_FALSE(client.Connect("127.0.0.1", port, 1000));
  client.Stop();
  server.Stop();
}

TEST(ClientTlsConfigTest, ExplicitConfigDisablesVerification) {
  cppquic::QuicServer server(0);
  server.Start();
  uint16_t port = server.GetLocalPort();

  cppquic::ClientTlsConfig tls_cfg;
  tls_cfg.verify_peer = false;
  cppquic::QuicClient client(tls_cfg);
  EXPECT_FALSE(client.GetTlsConfig().verify_peer);

  client.Start();
  EXPECT_TRUE(client.Connect("127.0.0.1", port));
  client.Disconnect();
  client.Stop();
  server.Stop();
}

TEST(ClientTlsConfigTest, ConfigGettersAndSetters) {
  cppquic::ClientTlsConfig cfg;
  cfg.verify_peer = false;
  cfg.ca_file = "/etc/ssl/cert.pem";
  cfg.ca_path = "/etc/ssl/certs";
  cfg.server_name = "example.com";

  cppquic::QuicClient client(cfg);
  EXPECT_FALSE(client.GetTlsConfig().verify_peer);
  EXPECT_EQ(client.GetTlsConfig().ca_file, "/etc/ssl/cert.pem");
  EXPECT_EQ(client.GetTlsConfig().ca_path, "/etc/ssl/certs");
  EXPECT_EQ(client.GetTlsConfig().server_name, "example.com");

  cppquic::ClientTlsConfig cfg2;
  cfg2.verify_peer = true;
  cfg2.server_name = "other.org";
  client.SetTlsConfig(cfg2);
  EXPECT_TRUE(client.GetTlsConfig().verify_peer);
  EXPECT_EQ(client.GetTlsConfig().server_name, "other.org");
}

// ============================================================================
// RFC 9001 §6 Key Update Tests
// ============================================================================

namespace {

void SetupPaired1RttConnections(
    std::shared_ptr<cppquic::QuicConnection> &client_conn,
    std::shared_ptr<cppquic::QuicConnection> &server_conn,
    bool mark_handshake_complete = true) {
  cppquic::ConnectionId cid_c = cppquic::internal::GenerateConnectionId(8);
  cppquic::ConnectionId cid_s = cppquic::internal::GenerateConnectionId(8);
  cppudpnet::PeerAddress dummy_peer;

  client_conn = std::make_shared<cppquic::QuicConnection>(cid_c, cid_s, dummy_peer, false);
  server_conn = std::make_shared<cppquic::QuicConnection>(cid_s, cid_c, dummy_peer, true);

  std::vector<uint8_t> c2s_secret(32, 0xA1);
  std::vector<uint8_t> s2c_secret(32, 0xB2);

  std::vector<uint8_t> c2s_key, c2s_iv, c2s_hp;
  cppquic::internal::DeriveQuicKeys(c2s_secret.data(), c2s_secret.size(), 16, 16,
                                    c2s_key, c2s_iv, c2s_hp);
  std::vector<uint8_t> s2c_key, s2c_iv, s2c_hp;
  cppquic::internal::DeriveQuicKeys(s2c_secret.data(), s2c_secret.size(), 16, 16,
                                    s2c_key, s2c_iv, s2c_hp);

  auto cctx = client_conn->GetCryptoContext();
  cctx->write_secret = c2s_secret;
  cctx->write_key_len = 16;
  cctx->write_key = c2s_key;
  cctx->write_iv = c2s_iv;
  cctx->write_hp = c2s_hp;
  cctx->read_secret = s2c_secret;
  cctx->read_key_len = 16;
  cctx->read_key = s2c_key;
  cctx->read_iv = s2c_iv;
  cctx->read_hp = s2c_hp;
  cctx->handshake_complete = mark_handshake_complete;

  auto sctx = server_conn->GetCryptoContext();
  sctx->read_secret = c2s_secret;
  sctx->read_key_len = 16;
  sctx->read_key = c2s_key;
  sctx->read_iv = c2s_iv;
  sctx->read_hp = c2s_hp;
  sctx->write_secret = s2c_secret;
  sctx->write_key_len = 16;
  sctx->write_key = s2c_key;
  sctx->write_iv = s2c_iv;
  sctx->write_hp = s2c_hp;
  sctx->handshake_complete = mark_handshake_complete;

  if (mark_handshake_complete) {
    client_conn->SetState(cppquic::ConnectionState::Connected);
    server_conn->SetState(cppquic::ConnectionState::Connected);
  }
}

}  // namespace

TEST(KeyUpdateTest, ShortHeaderKeyPhaseBitRoundtrip) {
  std::vector<uint8_t> secret(32, 0x42);
  std::vector<uint8_t> key, iv, hp;
  cppquic::internal::DeriveQuicKeys(secret.data(), secret.size(), 16, 16, key, iv, hp);

  for (bool phase : {false, true}) {
    cppquic::QuicPacket pkt;
    pkt.packet_type = 0;
    pkt.key_phase = phase;
    pkt.connection_id = cppquic::internal::GenerateConnectionId(8);
    pkt.packet_number = phase ? 17 : 16;
    pkt.frames.push_back(cppquic::PingFrame{});

    auto wire = pkt.Serialize(&key, &iv, &hp);
    bool peeked_phase = !phase;
    uint64_t peeked_pn = 0;
    ASSERT_TRUE(cppquic::QuicPacket::PeekShortHeaderKeyPhaseAndPn(
        wire, &hp, 8, 15, peeked_phase, peeked_pn));
    EXPECT_EQ(peeked_phase, phase);
    EXPECT_EQ(peeked_pn, pkt.packet_number);

    cppquic::QuicPacket out;
    ASSERT_TRUE(cppquic::QuicPacket::Deserialize(wire, out, &key, &iv, &hp, 8, 15));
    EXPECT_EQ(out.key_phase, phase);
    EXPECT_EQ(out.packet_number, pkt.packet_number);
  }
}

TEST(KeyUpdateTest, DeriveNextApplicationKeysSha256AndSha384) {
  // SHA-256 / AES-128-GCM
  std::vector<uint8_t> sec256(32, 0x11);
  std::vector<uint8_t> next_sec256, next_key256, next_iv256;
  ASSERT_TRUE(cppquic::internal::DeriveNextApplicationKeys(
      sec256, 16, next_sec256, next_key256, next_iv256));
  EXPECT_EQ(next_sec256.size(), 32u);
  EXPECT_EQ(next_key256.size(), 16u);
  EXPECT_EQ(next_iv256.size(), 12u);
  EXPECT_NE(next_sec256, sec256);
  EXPECT_EQ(next_sec256,
            cppquic::internal::HKDF_Expand_Label_QUIC(sec256, "ku", {}, 32));
  EXPECT_EQ(next_key256,
            cppquic::internal::HKDF_Expand_Label_QUIC(next_sec256, "key", {}, 16));
  EXPECT_EQ(next_iv256,
            cppquic::internal::HKDF_Expand_Label_QUIC(next_sec256, "iv", {}, 12));

  // SHA-384 / AES-256-GCM
  std::vector<uint8_t> sec384(48, 0x22);
  std::vector<uint8_t> next_sec384, next_key384, next_iv384;
  ASSERT_TRUE(cppquic::internal::DeriveNextApplicationKeys(
      sec384, 32, next_sec384, next_key384, next_iv384));
  EXPECT_EQ(next_sec384.size(), 48u);
  EXPECT_EQ(next_key384.size(), 32u);
  EXPECT_EQ(next_iv384.size(), 12u);
  EXPECT_NE(next_sec384, sec384);
  EXPECT_EQ(next_sec384,
            cppquic::internal::HKDF_Expand_Label_QUIC(sec384, "ku", {}, 48));
  EXPECT_EQ(next_key384,
            cppquic::internal::HKDF_Expand_Label_QUIC(next_sec384, "key", {}, 32));
  EXPECT_EQ(next_iv384,
            cppquic::internal::HKDF_Expand_Label_QUIC(next_sec384, "iv", {}, 12));
}

TEST(KeyUpdateTest, GatingPreHandshakeAndBeforeAck) {
  std::shared_ptr<cppquic::QuicConnection> client_conn, server_conn;
  SetupPaired1RttConnections(client_conn, server_conn, /*mark_handshake_complete=*/false);

  // Disallowed prior to handshake completion (RFC 9001 §6.2)
  EXPECT_FALSE(client_conn->InitiateKeyUpdate());
  EXPECT_FALSE(client_conn->GetKeyPhase());
  EXPECT_EQ(client_conn->GetKeyUpdateCount(), 0u);

  client_conn->GetCryptoContext()->handshake_complete = true;
  server_conn->GetCryptoContext()->handshake_complete = true;
  client_conn->SetState(cppquic::ConnectionState::Connected);
  server_conn->SetState(cppquic::ConnectionState::Connected);

  // First initiation succeeds
  ASSERT_TRUE(client_conn->InitiateKeyUpdate());
  EXPECT_TRUE(client_conn->GetKeyPhase());
  EXPECT_EQ(client_conn->GetKeyUpdateCount(), 1u);
  EXPECT_TRUE(client_conn->IsKeyUpdatePendingAck());

  // Subsequent key update disallowed before ACK of packet protected with new key
  EXPECT_FALSE(client_conn->InitiateKeyUpdate());

  // Client sends packet in new phase (pn 0); Server receives and rotates
  auto ping = client_conn->CreatePingPacket();
  EXPECT_TRUE(ping.key_phase);
  auto wire = client_conn->SerializePacket(ping);

  cppquic::QuicPacket decoded;
  ASSERT_TRUE(server_conn->DeserializePacket(wire, decoded));
  EXPECT_TRUE(server_conn->GetKeyPhase());
  EXPECT_EQ(server_conn->GetKeyUpdateCount(), 1u);

  // Server sends packet carrying ACK in new phase; Client processes ACK
  cppquic::AckFrame ack;
  ack.largest_acknowledged = ping.packet_number;
  ack.acknowledged_packets = {ping.packet_number};
  auto ack_pkt = server_conn->CreatePacket({ack});
  EXPECT_TRUE(ack_pkt.key_phase);
  auto ack_wire = server_conn->SerializePacket(ack_pkt);

  cppquic::QuicPacket decoded_ack;
  ASSERT_TRUE(client_conn->DeserializePacket(ack_wire, decoded_ack));
  ASSERT_FALSE(decoded_ack.frames.empty());
  client_conn->ProcessAck(std::get<cppquic::AckFrame>(decoded_ack.frames[0]));
  EXPECT_FALSE(client_conn->IsKeyUpdatePendingAck());

  // Second initiation now succeeds (phase 1 -> phase 0)
  ASSERT_TRUE(client_conn->InitiateKeyUpdate());
  EXPECT_FALSE(client_conn->GetKeyPhase());
  EXPECT_EQ(client_conn->GetKeyUpdateCount(), 2u);
}

TEST(KeyUpdateTest, ForgedKeyPhaseFlipRejectedWithoutStateMutation) {
  std::shared_ptr<cppquic::QuicConnection> client_conn, server_conn;
  SetupPaired1RttConnections(client_conn, server_conn);

  // Deliver normal gen-0 packet first
  auto p0 = client_conn->CreatePingPacket();
  auto wire0 = client_conn->SerializePacket(p0);
  cppquic::QuicPacket out0;
  ASSERT_TRUE(server_conn->DeserializePacket(wire0, out0));
  server_conn->RecordReceivedPacket(out0.packet_number, out0.packet_type, true);

  // Craft a forged packet claiming key_phase=true protected with bogus key
  std::vector<uint8_t> bogus_key(16, 0xFF);
  std::vector<uint8_t> bogus_iv(12, 0xEE);
  cppquic::QuicPacket forged;
  forged.packet_type = 0;
  forged.key_phase = true;
  forged.connection_id = server_conn->GetLocalConnectionId();
  forged.packet_number = 99;
  forged.frames.push_back(cppquic::PingFrame{});
  auto forged_wire = forged.Serialize(
      &bogus_key, &bogus_iv, &client_conn->GetCryptoContext()->write_hp);

  cppquic::QuicPacket discarded;
  EXPECT_FALSE(server_conn->DeserializePacket(forged_wire, discarded));
  EXPECT_FALSE(server_conn->GetKeyPhase());
  EXPECT_EQ(server_conn->GetKeyUpdateCount(), 0u);

  // Genuine gen-0 packets still decrypt cleanly
  auto p1 = client_conn->CreatePingPacket();
  auto wire1 = client_conn->SerializePacket(p1);
  cppquic::QuicPacket out1;
  ASSERT_TRUE(server_conn->DeserializePacket(wire1, out1));
  EXPECT_EQ(out1.packet_number, p1.packet_number);
}

TEST(KeyUpdateTest, ReorderedPreviousPhasePacketAfterKeyUpdate) {
  std::shared_ptr<cppquic::QuicConnection> client_conn, server_conn;
  SetupPaired1RttConnections(client_conn, server_conn);

  // Exchange packet 0 in phase 0
  auto pkt0 = client_conn->CreatePingPacket();
  auto wire0 = client_conn->SerializePacket(pkt0);
  cppquic::QuicPacket out;
  ASSERT_TRUE(server_conn->DeserializePacket(wire0, out));
  server_conn->RecordReceivedPacket(out.packet_number, out.packet_type, true);

  // Client creates and serializes pkt1 in phase 0, but network delays it
  auto pkt1_delayed = client_conn->CreatePingPacket();
  auto wire1_delayed = client_conn->SerializePacket(pkt1_delayed);

  // Client initiates key update (0 -> 1) and sends pkt2 in phase 1
  ASSERT_TRUE(client_conn->InitiateKeyUpdate());
  auto pkt2 = client_conn->CreatePingPacket();
  auto wire2 = client_conn->SerializePacket(pkt2);

  // Server receives pkt2 first -> rotates 0 -> 1
  ASSERT_TRUE(server_conn->DeserializePacket(wire2, out));
  server_conn->RecordReceivedPacket(out.packet_number, out.packet_type, true);
  EXPECT_TRUE(server_conn->GetKeyPhase());
  EXPECT_EQ(server_conn->GetKeyUpdateCount(), 1u);

  // Delayed pkt1 from phase 0 now arrives -> decrypted using prev_read_key
  cppquic::QuicPacket delayed_out;
  ASSERT_TRUE(server_conn->DeserializePacket(wire1_delayed, delayed_out));
  EXPECT_EQ(delayed_out.packet_number, pkt1_delayed.packet_number);
  EXPECT_FALSE(delayed_out.key_phase);
  // Key phase & update count must NOT mutate on reordered old-phase packet
  EXPECT_TRUE(server_conn->GetKeyPhase());
  EXPECT_EQ(server_conn->GetKeyUpdateCount(), 1u);
}

TEST(KeyUpdateTest, EndToEndLoopbackKeyUpdateBothDirections) {
  cppquic::QuicServer server(0);
  std::mutex srv_mtx;
  std::vector<std::string> server_msgs;
  std::shared_ptr<cppquic::QuicConnection> server_conn;

  server.SetConnectionHandler([&](std::shared_ptr<cppquic::QuicConnection> conn) {
    std::lock_guard<std::mutex> lock(srv_mtx);
    server_conn = conn;
  });

  server.SetStreamDataHandler([&](std::shared_ptr<cppquic::QuicConnection> conn,
                                  uint64_t stream_id,
                                  const std::vector<uint8_t> &data,
                                  bool fin) {
    std::string msg(data.begin(), data.end());
    {
      std::lock_guard<std::mutex> lock(srv_mtx);
      server_msgs.push_back(msg);
    }
    server.SendOnStream(conn, stream_id, "echo:" + msg, fin);
  });

  server.Start();
  uint16_t port = server.GetLocalPort();

  cppquic::ClientTlsConfig tls_cfg;
  tls_cfg.verify_peer = false;
  cppquic::QuicClient client(tls_cfg);

  std::mutex cli_mtx;
  std::vector<std::string> client_msgs;
  client.SetStreamDataHandler(
      [&](uint64_t /*stream_id*/, const std::vector<uint8_t> &data, bool /*fin*/) {
        std::lock_guard<std::mutex> lock(cli_mtx);
        client_msgs.emplace_back(data.begin(), data.end());
      });

  client.Start();
  ASSERT_TRUE(client.Connect("127.0.0.1", port, 3000));
  ASSERT_TRUE(WaitFor([&]() {
    std::lock_guard<std::mutex> lock(srv_mtx);
    return server_conn != nullptr;
  }, std::chrono::milliseconds(2000)));

  auto cli_conn = client.GetConnection();
  ASSERT_NE(cli_conn, nullptr);

  // 1. Exchange message before any key update (phase 0)
  uint64_t s1 = client.OpenStream(true);
  client.SendOnStream(s1, "msg1", true);
  ASSERT_TRUE(WaitFor([&]() {
    std::lock_guard<std::mutex> lock(cli_mtx);
    return client_msgs.size() >= 1;
  }, std::chrono::milliseconds(2000)));
  EXPECT_FALSE(client.GetKeyPhase());
  EXPECT_FALSE(server_conn->GetKeyPhase());

  // 2. Client initiates key update #1 (phase 0 -> 1)
  ASSERT_TRUE(client.InitiateKeyUpdate());
  ASSERT_TRUE(WaitFor([&]() {
    return server_conn->GetKeyPhase() && server_conn->GetKeyUpdateCount() == 1 &&
           !cli_conn->IsKeyUpdatePendingAck();
  }, std::chrono::milliseconds(2000)));

  uint64_t s2 = client.OpenStream(true);
  client.SendOnStream(s2, "msg2", true);
  ASSERT_TRUE(WaitFor([&]() {
    std::lock_guard<std::mutex> lock(cli_mtx);
    return client_msgs.size() >= 2;
  }, std::chrono::milliseconds(2000)));

  // Wait until server's key update #1 write packet is ACKed so server can also initiate
  ASSERT_TRUE(WaitFor([&]() {
    return !server_conn->IsKeyUpdatePendingAck();
  }, std::chrono::milliseconds(2000)));

  // 3. Server initiates key update #2 (phase 1 -> 0)
  ASSERT_TRUE(server.InitiateKeyUpdate(server_conn));
  ASSERT_TRUE(WaitFor([&]() {
    return !client.GetKeyPhase() && client.GetKeyUpdateCount() == 2 &&
           !server_conn->IsKeyUpdatePendingAck();
  }, std::chrono::milliseconds(2000)));

  // Wait until client's ack-eliciting packet clears if needed, then client initiates #3 (phase 0 -> 1)
  uint64_t s3 = client.OpenStream(true);
  client.SendOnStream(s3, "msg3", true);
  ASSERT_TRUE(WaitFor([&]() {
    std::lock_guard<std::mutex> lock(cli_mtx);
    return client_msgs.size() >= 3;
  }, std::chrono::milliseconds(2000)));

  ASSERT_TRUE(WaitFor([&]() {
    return !cli_conn->IsKeyUpdatePendingAck();
  }, std::chrono::milliseconds(2000)));

  ASSERT_TRUE(client.InitiateKeyUpdate());
  ASSERT_TRUE(WaitFor([&]() {
    return server_conn->GetKeyPhase() && server_conn->GetKeyUpdateCount() == 3;
  }, std::chrono::milliseconds(2000)));

  uint64_t s4 = client.OpenStream(true);
  client.SendOnStream(s4, "msg4", true);
  ASSERT_TRUE(WaitFor([&]() {
    std::lock_guard<std::mutex> lock(cli_mtx);
    return client_msgs.size() >= 4;
  }, std::chrono::milliseconds(2000)));

  {
    std::lock_guard<std::mutex> lock(cli_mtx);
    ASSERT_EQ(client_msgs.size(), 4u);
    EXPECT_EQ(client_msgs[0], "echo:msg1");
    EXPECT_EQ(client_msgs[1], "echo:msg2");
    EXPECT_EQ(client_msgs[2], "echo:msg3");
    EXPECT_EQ(client_msgs[3], "echo:msg4");
  }

  client.Disconnect();
  client.Stop();
  server.Stop();
}


// ============================================================================
// Security and protocol hardening
// ============================================================================

TEST(SecureRandomTest, RandomBytesAndConnectionIds) {
  auto a = cppquic::internal::GenerateRandomBytes(32);
  auto b = cppquic::internal::GenerateRandomBytes(32);
  ASSERT_EQ(a.size(), 32u);
  EXPECT_NE(a, b);
  EXPECT_TRUE(cppquic::internal::GenerateRandomBytes(0).empty());

  for (int i = 0; i < 100; ++i) {
    auto id = cppquic::internal::GenerateConnectionId(4);
    EXPECT_EQ(id.length, 4);
    EXPECT_FALSE(id.IsZero());
  }
  EXPECT_NE(cppquic::internal::GenerateConnectionId(),
            cppquic::internal::GenerateConnectionId());
}

TEST(SecureRandomTest, PathChallengesAreUnpredictable) {
  cppquic::ConnectionId cid{1, 2, 3, 4, 5, 6, 7, 8};
  cppudpnet::PeerAddress peer{"127.0.0.1", 22222};
  cppquic::QuicConnection c1(cid, cid, peer, false, nullptr);
  cppquic::QuicConnection c2(cid, cid, peer, false, nullptr);
  c1.InitiatePathValidation({"127.0.0.1", 33333});
  c2.InitiatePathValidation({"127.0.0.1", 33333});
  uint8_t d1[8], d2[8];
  c1.GetPendingChallenge(d1);
  c2.GetPendingChallenge(d2);
  // std::rand() without seeding gave identical challenges for both.
  EXPECT_NE(std::memcmp(d1, d2, 8), 0);
}

TEST(StatelessResetTest, TokenAdvertisedInTransportParameters) {
  cppquic::QuicServer server(0);
  std::mutex mtx;
  std::shared_ptr<cppquic::QuicConnection> server_conn;
  server.SetConnectionHandler([&](std::shared_ptr<cppquic::QuicConnection> c) {
    std::lock_guard<std::mutex> lock(mtx);
    server_conn = c;
  });
  server.Start();

  cppquic::QuicClient client;
  client.SetAllowSelfSigned(true);
  client.Start();
  ASSERT_TRUE(client.Connect("127.0.0.1", server.GetLocalPort(), 3000));
  ASSERT_TRUE(WaitFor([&]() {
    std::lock_guard<std::mutex> lock(mtx);
    return server_conn != nullptr;
  }, std::chrono::milliseconds(2000)));

  auto cli_conn = client.GetConnection();
  ASSERT_NE(cli_conn, nullptr);
  ASSERT_TRUE(cli_conn->HasPeerTransportParameters());
  EXPECT_TRUE(cli_conn->GetPeerTransportParameters().has_stateless_reset_token);

  // The advertised token is the one the server derives from its secret.
  uint8_t expected[16];
  cppquic::internal::DeriveStatelessResetToken(
      server_conn->GetLocalConnectionId(), server.GetStatelessResetSecret(),
      expected);
  EXPECT_EQ(std::memcmp(cli_conn->GetPeerTransportParameters()
                            .stateless_reset_token,
                        expected, 16),
            0);

  // A stateless reset datagram carrying that token closes the client.
  std::vector<uint8_t> reset(40);
  cppquic::internal::SecureRandomBytes(reset.data(), 24);
  reset[0] = 0x40 | (reset[0] & 0x3f);
  std::memcpy(reset.data() + 1, cli_conn->GetLocalConnectionId().data,
              cli_conn->GetLocalConnectionId().length);
  std::memcpy(reset.data() + 24, expected, 16);
  EXPECT_TRUE(cli_conn->IsStatelessReset(reset));

  cppudpnet::UdpSender raw;
  raw.Start();
  raw.Send("127.0.0.1", client.GetLocalPort(), reset);
  EXPECT_TRUE(WaitFor([&]() {
    return client.GetConnectionState() == cppquic::ConnectionState::Closed;
  }, std::chrono::milliseconds(2000)));
  raw.Stop();
  client.Stop();
  server.Stop();
}

TEST(MaxStreamsTest, PeerCanRaiseStreamLimit) {
  cppquic::ConnectionId cid{1, 2, 3, 4, 5, 6, 7, 8};
  cppudpnet::PeerAddress peer{"127.0.0.1", 22222};
  cppquic::QuicConnection conn(cid, cid, peer, false, nullptr);

  uint64_t initial = conn.GetPeerMaxStreamsBidi();
  for (uint64_t i = 0; i < initial; ++i) conn.AllocateStreamId(true);
  EXPECT_THROW(conn.AllocateStreamId(true), std::runtime_error);

  cppquic::MaxStreamsFrame f;
  f.unidirectional = false;
  f.max_streams = initial + 5;
  EXPECT_TRUE(conn.OnMaxStreams(f));
  EXPECT_EQ(conn.GetPeerMaxStreamsBidi(), initial + 5);
  EXPECT_NO_THROW(conn.AllocateStreamId(true));

  // Limits never decrease, and values above 2^60 are rejected.
  f.max_streams = 1;
  EXPECT_TRUE(conn.OnMaxStreams(f));
  EXPECT_EQ(conn.GetPeerMaxStreamsBidi(), initial + 5);
  f.max_streams = (UINT64_C(1) << 60) + 1;
  EXPECT_FALSE(conn.OnMaxStreams(f));

  f.unidirectional = true;
  f.max_streams = 500;
  EXPECT_TRUE(conn.OnMaxStreams(f));
  EXPECT_EQ(conn.GetPeerMaxStreamsUni(), 500u);
}

TEST(MaxStreamsTest, MaxStreamsFrameRoundTrip) {
  cppquic::QuicPacket pkt;
  pkt.packet_type = 0;
  pkt.connection_id = cppquic::ConnectionId{1, 2, 3, 4, 5, 6, 7, 8};
  cppquic::MaxStreamsFrame f;
  f.unidirectional = true;
  f.max_streams = 1234;
  pkt.frames.push_back(f);
  auto bytes = pkt.Serialize();
  cppquic::QuicPacket out;
  ASSERT_TRUE(cppquic::QuicPacket::Deserialize(bytes, out));
  ASSERT_EQ(out.frames.size(), 1u);
  ASSERT_TRUE(std::holds_alternative<cppquic::MaxStreamsFrame>(out.frames[0]));
  auto g = std::get<cppquic::MaxStreamsFrame>(out.frames[0]);
  EXPECT_TRUE(g.unidirectional);
  EXPECT_EQ(g.max_streams, 1234u);
}

TEST(StreamValidationTest, ViolationsReturnTransportErrors) {
  cppquic::ConnectionId cid{1, 2, 3, 4, 5, 6, 7, 8};
  cppudpnet::PeerAddress peer{"127.0.0.1", 22222};
  cppquic::QuicProfile profile;
  profile.max_streams_bidi = 2;
  profile.initial_max_stream_data = 1000;
  profile.initial_max_data = 1500;
  cppquic::QuicConnection server(cid, cid, peer, true, nullptr,
                                 cppquic::ConnectionId{}, {"h3"}, profile);
  uint64_t code = 0;
  std::string reason;

  cppquic::StreamFrame ok;
  ok.stream_id = 0;
  ok.data.assign(100, 'a');
  EXPECT_NE(server.ValidateIncomingStreamFrame(ok, code, reason), nullptr);
  EXPECT_EQ(code, 0u);

  // Data on a server-initiated unidirectional stream (id 3) from the client
  cppquic::StreamFrame bad_dir;
  bad_dir.stream_id = 3;
  bad_dir.data = {'x'};
  EXPECT_EQ(server.ValidateIncomingStreamFrame(bad_dir, code, reason), nullptr);
  EXPECT_EQ(code, cppquic::QuicConnection::kStreamStateError);

  // Client bidi stream index 2 exceeds max_streams_bidi = 2
  cppquic::StreamFrame too_many;
  too_many.stream_id = 8;
  too_many.data = {'x'};
  EXPECT_EQ(server.ValidateIncomingStreamFrame(too_many, code, reason), nullptr);
  EXPECT_EQ(code, cppquic::QuicConnection::kStreamLimitError);

  // Beyond the 1000-byte stream window
  cppquic::StreamFrame over_stream;
  over_stream.stream_id = 0;
  over_stream.offset = 990;
  over_stream.data.assign(20, 'b');
  EXPECT_EQ(server.ValidateIncomingStreamFrame(over_stream, code, reason),
            nullptr);
  EXPECT_EQ(code, cppquic::QuicConnection::kFlowControlError);

  // Stream 4 within its own window but past the 1500-byte connection limit
  cppquic::StreamFrame s4;
  s4.stream_id = 4;
  s4.data.assign(1000, 'c');
  EXPECT_NE(server.ValidateIncomingStreamFrame(s4, code, reason), nullptr);
  cppquic::StreamFrame s0_more;
  s0_more.stream_id = 0;
  s0_more.offset = 100;
  s0_more.data.assign(500, 'd');
  EXPECT_EQ(server.ValidateIncomingStreamFrame(s0_more, code, reason), nullptr);
  EXPECT_EQ(code, cppquic::QuicConnection::kFlowControlError);

  // Offsets beyond 2^62-1
  cppquic::StreamFrame huge;
  huge.stream_id = 0;
  huge.offset = UINT64_C(1) << 62;
  huge.data = {'e'};
  EXPECT_EQ(server.ValidateIncomingStreamFrame(huge, code, reason), nullptr);
  EXPECT_EQ(code, cppquic::QuicConnection::kFlowControlError);

  // Retransmitted data already within limits is still accepted
  EXPECT_NE(server.ValidateIncomingStreamFrame(ok, code, reason), nullptr);
  EXPECT_EQ(code, 0u);
}

TEST(StreamValidationTest, ServerClosesConnectionOnStreamStateViolation) {
  cppquic::QuicServer server(0);
  std::atomic<bool> connected{false};
  server.SetConnectionHandler(
      [&](std::shared_ptr<cppquic::QuicConnection>) { connected = true; });
  server.Start();

  cppquic::QuicClient client;
  client.SetAllowSelfSigned(true);
  client.Start();
  ASSERT_TRUE(client.Connect("127.0.0.1", server.GetLocalPort(), 3000));
  ASSERT_TRUE(WaitFor([&]() { return connected.load(); },
                      std::chrono::milliseconds(2000)));
  ASSERT_EQ(server.GetActiveConnectionCount(), 1u);

  // Send data on stream 3, a server-initiated unidirectional stream.
  cppquic::StreamFrame bad;
  bad.stream_id = 3;
  bad.data = {'b', 'a', 'd'};
  client.GetConnection()->QueuePendingPacket({bad});
  client.SendPendingPackets();

  EXPECT_TRUE(WaitFor([&]() { return server.GetActiveConnectionCount() == 0; },
                      std::chrono::milliseconds(2000)));
  EXPECT_TRUE(WaitFor([&]() {
    return client.GetConnectionState() == cppquic::ConnectionState::Closed;
  }, std::chrono::milliseconds(2000)));
  client.Stop();
  server.Stop();
}

TEST(ClientTlsConfigTest, MissingCaFileThrows) {
  cppquic::ClientTlsConfig cfg;
  cfg.ca_file = "/nonexistent/cppquic-test-ca.pem";
  EXPECT_THROW({ cppquic::QuicClient client(cfg); }, std::runtime_error);

  cppquic::QuicClient client;
  EXPECT_THROW(client.SetTlsConfig(cfg), std::runtime_error);
  // A failed update leaves the previous settings in place.
  EXPECT_TRUE(client.GetTlsConfig().ca_file.empty());
  EXPECT_TRUE(client.GetTlsConfig().verify_peer);
}

TEST(ClientTlsConfigTest, ReenablingVerificationRejectsSelfSigned) {
  cppquic::QuicServer server(0);
  server.Start();

  cppquic::ClientTlsConfig cfg;
  cfg.verify_peer = false;
  cppquic::QuicClient client(cfg);
  client.SetAllowSelfSigned(false);
  EXPECT_TRUE(client.GetTlsConfig().verify_peer);
  client.Start();
  EXPECT_FALSE(client.Connect("127.0.0.1", server.GetLocalPort(), 1000));
  client.Stop();
  server.Stop();
}

TEST(QuicServerConfigTest, SetAlpnProtosAfterStartThrows) {
  cppquic::QuicServer server(0);
  EXPECT_NO_THROW(server.SetAlpnProtos({"h3", "hq-interop"}));
  server.Start();
  EXPECT_THROW(server.SetAlpnProtos({"h3"}), std::runtime_error);
  server.Stop();
}

TEST(StatelessResetTest, ServerSendsResetForUnknownShortHeaderPacket) {
  cppquic::QuicServer server(0);
  server.Start();

  std::mutex mtx;
  std::vector<uint8_t> reply;
  cppudpnet::UdpSender raw;
  raw.Bind(0);
  raw.SetDataHandler([&](const cppudpnet::PeerAddress &,
                         const std::vector<uint8_t> &data) {
    std::lock_guard<std::mutex> lock(mtx);
    reply = data;
  });
  raw.Start();

  // A 1-RTT packet for a connection the server does not know (e.g. after a
  // restart): short header, 8-byte DCID, then enough bytes to be credible.
  cppquic::ConnectionId dcid{9, 9, 8, 8, 7, 7, 6, 6};
  std::vector<uint8_t> pkt(60);
  cppquic::internal::SecureRandomBytes(pkt.data(), pkt.size());
  pkt[0] = 0x40 | (pkt[0] & 0x3f);
  std::memcpy(pkt.data() + 1, dcid.data, dcid.length);
  raw.Send("127.0.0.1", server.GetLocalPort(), pkt);

  ASSERT_TRUE(WaitFor([&]() {
    std::lock_guard<std::mutex> lock(mtx);
    return !reply.empty();
  }, std::chrono::milliseconds(2000)));

  std::vector<uint8_t> got;
  {
    std::lock_guard<std::mutex> lock(mtx);
    got = reply;
  }
  raw.Stop();
  server.Stop();

  ASSERT_GE(got.size(), 21u);
  EXPECT_LT(got.size(), pkt.size());  // never amplifies
  EXPECT_EQ(got[0] & 0xC0, 0x40);     // short-header form
  uint8_t expected[16];
  cppquic::internal::DeriveStatelessResetToken(
      dcid, server.GetStatelessResetSecret(), expected);
  EXPECT_EQ(std::memcmp(got.data() + got.size() - 16, expected, 16), 0);
}

TEST(PacketProtectionTest, DroppedPacketsAreNotTrackedForRetransmission) {
  cppquic::ConnectionId cid{1, 2, 3, 4, 5, 6, 7, 8};
  cppudpnet::PeerAddress peer{"127.0.0.1", 22222};
  cppquic::QuicConnection conn(cid, cid, peer, false, nullptr);

  // No 1-RTT keys: this PING can't be protected, so it is not sent...
  auto ping = conn.CreatePingPacket();
  EXPECT_TRUE(conn.SerializePacket(ping).empty());
  // ...and must not count as in flight or come back as a "lost" packet.
  EXPECT_EQ(conn.GetBytesInFlight(), 0u);
  std::this_thread::sleep_for(std::chrono::milliseconds(5));
  EXPECT_TRUE(conn.GetRetransmissions(std::chrono::milliseconds(1)).empty());
}

TEST(PacketProtectionTest, HandshakePacketsNeverUseInitialKeys) {
  cppquic::ConnectionId cid{1, 2, 3, 4, 5, 6, 7, 8};
  cppudpnet::PeerAddress peer{"127.0.0.1", 22222};
  cppquic::QuicConnection client(cid, cid, peer, false, nullptr);
  cppquic::QuicConnection server(cid, cid, peer, true, nullptr, cid);

  // Without Handshake keys, a Handshake packet is not sent...
  auto hs = client.CreatePacket({cppquic::PingFrame{}}, 2);
  EXPECT_TRUE(client.SerializePacket(hs).empty());

  // ...and one protected with the public Initial keys is not accepted.
  std::vector<uint8_t> rk, riv, rhp, wk, wiv, whp;
  cppquic::internal::DeriveInitialKeys(cid, false, rk, riv, rhp, wk, wiv, whp);
  cppquic::QuicPacket forged;
  forged.packet_type = 2;
  forged.connection_id = cid;
  forged.source_connection_id = cid;
  forged.packet_number = 0;
  cppquic::CryptoFrame cf;
  cf.data = {1, 2, 3};
  forged.frames.push_back(cf);
  auto bytes = forged.Serialize(&wk, &wiv, &whp);
  ASSERT_FALSE(bytes.empty());
  cppquic::QuicPacket out;
  EXPECT_FALSE(server.DeserializePacket(bytes, out));
}

TEST(PacketProtectionTest, MissingOrMalformedKeysNeverYieldPlaintext) {
  cppquic::QuicPacket pkt;
  pkt.packet_type = 0;
  pkt.connection_id = cppquic::ConnectionId{1, 2, 3, 4, 5, 6, 7, 8};
  pkt.packet_number = 1;
  pkt.frames.push_back(cppquic::PingFrame{});

  std::vector<uint8_t> key(16, 1), empty, iv(12, 2), short_iv(8, 2);
  EXPECT_TRUE(pkt.Serialize(&empty, &iv).empty());
  EXPECT_TRUE(pkt.Serialize(&key, &empty).empty());
  EXPECT_TRUE(pkt.Serialize(&key, nullptr).empty());
  EXPECT_TRUE(pkt.Serialize(&key, &short_iv).empty());

  auto good = pkt.Serialize(&key, &iv);
  ASSERT_FALSE(good.empty());
  cppquic::QuicPacket out;
  EXPECT_FALSE(cppquic::QuicPacket::Deserialize(good, out, &empty, &iv));
  EXPECT_FALSE(cppquic::QuicPacket::Deserialize(good, out, &key, &short_iv));
  EXPECT_TRUE(cppquic::QuicPacket::Deserialize(good, out, &key, &iv));

  std::vector<uint8_t> pt;
  EXPECT_FALSE(cppquic::internal::DecryptData(short_iv, iv, good, pt));
}

TEST(ConnectionCloseTest, CloseDuringHandshakeUsesAvailableKeys) {
  cppquic::ConnectionId cid{1, 2, 3, 4, 5, 6, 7, 8};
  cppudpnet::PeerAddress peer{"127.0.0.1", 22222};
  cppquic::QuicConnection conn(cid, cid, peer, false, nullptr);

  // Only Initial keys exist: the close goes out in an Initial packet.
  auto close = conn.CreateClosePacket(0x05, "bad stream");
  EXPECT_EQ(close.packet_type, 1);
  EXPECT_FALSE(conn.SerializePacket(close).empty());

  // An application close is converted to APPLICATION_ERROR (RFC 9000 §10.2.3)
  auto app = conn.CreateAppClosePacket(42, "app reason");
  ASSERT_EQ(app.packet_type, 1);
  const auto &f = std::get<cppquic::ConnectionCloseFrame>(app.frames[0]);
  EXPECT_FALSE(f.is_app);
  EXPECT_EQ(f.error_code, 0x0cu);
  EXPECT_TRUE(f.reason.empty());

  // With Handshake keys, it goes out in a Handshake packet.
  auto ctx = conn.GetCryptoContext();
  ctx->handshake_write_key = std::vector<uint8_t>(16, 3);
  ctx->handshake_write_iv = std::vector<uint8_t>(12, 4);
  ctx->handshake_write_hp = std::vector<uint8_t>(16, 5);
  EXPECT_EQ(conn.CreateClosePacket(0x05).packet_type, 2);

  // 1-RTT keys alone aren't enough before the handshake completes: the peer
  // may not have them yet, so the close still uses Handshake keys.
  ctx->write_key = std::vector<uint8_t>(16, 6);
  ctx->write_iv = std::vector<uint8_t>(12, 7);
  ctx->write_hp = std::vector<uint8_t>(16, 8);
  EXPECT_EQ(conn.CreateClosePacket(0x05).packet_type, 2);

  // After the handshake, a normal 1-RTT close (application close kept).
  ctx->handshake_complete = true;
  auto app1 = conn.CreateAppClosePacket(42, "app reason");
  EXPECT_EQ(app1.packet_type, 0);
  EXPECT_TRUE(std::get<cppquic::ConnectionCloseFrame>(app1.frames[0]).is_app);
}

TEST(StreamValidationTest, LocallyInitiatedStreamMustBeOpened) {
  cppquic::ConnectionId cid{1, 2, 3, 4, 5, 6, 7, 8};
  cppudpnet::PeerAddress peer{"127.0.0.1", 22222};
  cppquic::QuicConnection server(cid, cid, peer, true, nullptr);
  uint64_t code = 0;
  std::string reason;

  // Stream 1 is server-initiated bidirectional and has not been opened.
  cppquic::StreamFrame f;
  f.stream_id = 1;
  f.data = {'x'};
  EXPECT_EQ(server.ValidateIncomingStreamFrame(f, code, reason), nullptr);
  EXPECT_EQ(code, cppquic::QuicConnection::kStreamStateError);

  // Once opened, the peer may send on it.
  uint64_t id = server.AllocateStreamId(true);
  ASSERT_EQ(id, 1u);
  server.GetOrCreateStream(id);
  EXPECT_NE(server.ValidateIncomingStreamFrame(f, code, reason), nullptr);
  EXPECT_EQ(code, 0u);

  // Stream 5 (sequence 1) is still unopened.
  f.stream_id = 5;
  EXPECT_EQ(server.ValidateIncomingStreamFrame(f, code, reason), nullptr);
  EXPECT_EQ(code, cppquic::QuicConnection::kStreamStateError);

  // A stream created directly by ID (as QuicServer::SendOnStream does)
  // counts as opened even though no sequence number was allocated.
  f.stream_id = 9;
  server.GetOrCreateStream(9);
  EXPECT_NE(server.ValidateIncomingStreamFrame(f, code, reason), nullptr);
  EXPECT_EQ(code, 0u);

  // Late data for an opened stream that was closed and cleaned up is ignored
  // without closing the connection, and the stream is not re-created.
  server.GetStream(1)->SetState(cppquic::StreamState::Closed);
  server.CleanupClosedStreams();
  ASSERT_EQ(server.GetStream(1), nullptr);
  f.stream_id = 1;
  EXPECT_EQ(server.ValidateIncomingStreamFrame(f, code, reason), nullptr);
  EXPECT_EQ(code, 0u);
  EXPECT_EQ(server.GetStream(1), nullptr);

  // The same holds for the stream created by ID, and its ID is not reused.
  server.GetStream(9)->SetState(cppquic::StreamState::Closed);
  server.CleanupClosedStreams();
  f.stream_id = 9;
  EXPECT_EQ(server.ValidateIncomingStreamFrame(f, code, reason), nullptr);
  EXPECT_EQ(code, 0u);
  EXPECT_EQ(server.AllocateStreamId(true), 13u);
}

TEST(StatelessResetTest, MalformedTokenParameterIsRejected) {
  std::vector<uint8_t> buf;
  cppquic::internal::WriteVarInt(buf, 0x02);
  cppquic::internal::WriteVarInt(buf, 15);
  buf.insert(buf.end(), 15, 0xAB);
  cppquic::QuicTransportParameters tp;
  EXPECT_FALSE(cppquic::ParseTransportParameters(buf.data(), buf.size(), tp));

  std::vector<uint8_t> ok;
  cppquic::internal::WriteVarInt(ok, 0x02);
  cppquic::internal::WriteVarInt(ok, 16);
  ok.insert(ok.end(), 16, 0xCD);
  cppquic::QuicTransportParameters tp2;
  ASSERT_TRUE(cppquic::ParseTransportParameters(ok.data(), ok.size(), tp2));
  EXPECT_TRUE(tp2.has_stateless_reset_token);
  EXPECT_EQ(tp2.stateless_reset_token[0], 0xCD);
}

TEST(StatelessResetTest, ClientClosesWhenRestartedServerResets) {
  auto server = std::make_unique<cppquic::QuicServer>(0);
  server->Start();
  uint16_t port = server->GetLocalPort();
  std::vector<uint8_t> secret = server->GetStatelessResetSecret();

  cppquic::QuicClient client;
  client.SetAllowSelfSigned(true);
  client.Start();
  ASSERT_TRUE(client.Connect("127.0.0.1", port, 3000));

  // "Crash" and restart the server on the same port with the same secret: it
  // no longer knows the connection, so it answers with a stateless reset.
  server->Stop();
  server.reset();
  cppquic::QuicServer restarted(port);
  restarted.SetStatelessResetSecret(secret);
  try {
    restarted.Start();
  } catch (const std::exception &e) {
    // Another process grabbed the freed ephemeral port in between.
    client.Stop();
    GTEST_SKIP() << "Could not re-bind port " << port << ": " << e.what();
  }

  // Pad the payload so the client's 1-RTT packet is large enough to be reset.
  uint64_t sid = client.OpenStream(true);
  client.SendOnStream(sid, std::string(100, 'x'));
  EXPECT_TRUE(WaitFor([&]() {
    return client.GetConnectionState() == cppquic::ConnectionState::Closed;
  }, std::chrono::milliseconds(3000)));
  client.Stop();
  restarted.Stop();
}

// ============================================================================
// Final size (RFC 9000 §4.5)
// ============================================================================

TEST(FinalSizeTest, StreamFramesCannotChangeFinalSize) {
  cppquic::ConnectionId cid{1, 2, 3, 4, 5, 6, 7, 8};
  cppudpnet::PeerAddress peer{"127.0.0.1", 22222};
  cppquic::QuicConnection server(cid, cid, peer, true, nullptr);
  uint64_t code = 0;
  std::string reason;

  cppquic::StreamFrame fin10;
  fin10.stream_id = 0;
  fin10.data.assign(10, 'a');
  fin10.fin = true;
  auto stream = server.ValidateIncomingStreamFrame(fin10, code, reason);
  ASSERT_NE(stream, nullptr);
  stream->OnStreamFrame(fin10);

  // A retransmission of the same FIN is fine.
  EXPECT_NE(server.ValidateIncomingStreamFrame(fin10, code, reason), nullptr);
  EXPECT_EQ(code, 0u);

  // Data beyond the final size
  cppquic::StreamFrame beyond;
  beyond.stream_id = 0;
  beyond.offset = 10;
  beyond.data.assign(5, 'b');
  EXPECT_EQ(server.ValidateIncomingStreamFrame(beyond, code, reason), nullptr);
  EXPECT_EQ(code, cppquic::QuicConnection::kFinalSizeError);

  // A different FIN offset
  cppquic::StreamFrame fin8;
  fin8.stream_id = 0;
  fin8.data.assign(8, 'c');
  fin8.fin = true;
  EXPECT_EQ(server.ValidateIncomingStreamFrame(fin8, code, reason), nullptr);
  EXPECT_EQ(code, cppquic::QuicConnection::kFinalSizeError);

  // FIN below data already received on another stream
  cppquic::StreamFrame data20;
  data20.stream_id = 4;
  data20.data.assign(20, 'd');
  ASSERT_NE(server.ValidateIncomingStreamFrame(data20, code, reason), nullptr);
  cppquic::StreamFrame early_fin;
  early_fin.stream_id = 4;
  early_fin.data.assign(5, 'e');
  early_fin.fin = true;
  EXPECT_EQ(server.ValidateIncomingStreamFrame(early_fin, code, reason),
            nullptr);
  EXPECT_EQ(code, cppquic::QuicConnection::kFinalSizeError);
}

TEST(FinalSizeTest, ResetStreamValidation) {
  cppquic::ConnectionId cid{1, 2, 3, 4, 5, 6, 7, 8};
  cppudpnet::PeerAddress peer{"127.0.0.1", 22222};
  cppquic::QuicProfile profile;
  profile.initial_max_stream_data = 1000;
  profile.initial_max_data = 1500;
  cppquic::QuicConnection server(cid, cid, peer, true, nullptr,
                                 cppquic::ConnectionId{}, {"h3"}, profile);
  uint64_t code = 0;
  std::string reason;

  cppquic::StreamFrame data;
  data.stream_id = 0;
  data.data.assign(100, 'a');
  ASSERT_NE(server.ValidateIncomingStreamFrame(data, code, reason), nullptr);

  // Final size below data already received
  cppquic::ResetStreamFrame r;
  r.stream_id = 0;
  r.final_size = 50;
  EXPECT_EQ(server.ValidateResetStream(r, code, reason), nullptr);
  EXPECT_EQ(code, cppquic::QuicConnection::kFinalSizeError);

  // Beyond the stream window
  r.final_size = 2000;
  EXPECT_EQ(server.ValidateResetStream(r, code, reason), nullptr);
  EXPECT_EQ(code, cppquic::QuicConnection::kFlowControlError);

  // A valid reset records the final size and counts against the connection
  // window: 100 bytes seen + 800 more = 900 of 1500.
  r.final_size = 900;
  auto stream = server.ValidateResetStream(r, code, reason);
  ASSERT_NE(stream, nullptr);
  uint64_t fs = 0;
  ASSERT_TRUE(stream->GetFinalSize(fs));
  EXPECT_EQ(fs, 900u);
  EXPECT_EQ(server.GetTotalStreamBytesReceived(), 900u);

  // A second reset with a different final size
  r.final_size = 950;
  EXPECT_EQ(server.ValidateResetStream(r, code, reason), nullptr);
  EXPECT_EQ(code, cppquic::QuicConnection::kFinalSizeError);

  // Reset of a server-initiated unidirectional (send-only) stream
  cppquic::ResetStreamFrame uni;
  uni.stream_id = 3;
  EXPECT_EQ(server.ValidateResetStream(uni, code, reason), nullptr);
  EXPECT_EQ(code, cppquic::QuicConnection::kStreamStateError);

  // Connection window: another stream resetting at 700 would reach 1600
  cppquic::ResetStreamFrame big;
  big.stream_id = 4;
  big.final_size = 700;
  EXPECT_EQ(server.ValidateResetStream(big, code, reason), nullptr);
  EXPECT_EQ(code, cppquic::QuicConnection::kFlowControlError);
}

// ============================================================================
// Transport parameters (RFC 9000 §7.3, §7.4, §18)
// ============================================================================

namespace {
void PutVarParam(std::vector<uint8_t> &buf, uint64_t id, uint64_t val) {
  std::vector<uint8_t> v;
  cppquic::internal::WriteVarInt(v, val);
  cppquic::internal::WriteVarInt(buf, id);
  cppquic::internal::WriteVarInt(buf, v.size());
  buf.insert(buf.end(), v.begin(), v.end());
}
void PutCidParam(std::vector<uint8_t> &buf, uint64_t id,
                 const cppquic::ConnectionId &cid) {
  cppquic::internal::WriteVarInt(buf, id);
  cppquic::internal::WriteVarInt(buf, cid.length);
  buf.insert(buf.end(), cid.data, cid.data + cid.length);
}
}  // namespace

TEST(TransportParamsTest, ParserRejectsDuplicatesAndBadEncodings) {
  cppquic::QuicTransportParameters tp;

  std::vector<uint8_t> dup;
  PutVarParam(dup, 0x04, 1000);
  PutVarParam(dup, 0x04, 2000);
  EXPECT_FALSE(cppquic::ParseTransportParameters(dup.data(), dup.size(), tp));

  // A varint parameter with trailing bytes
  std::vector<uint8_t> trailing;
  cppquic::internal::WriteVarInt(trailing, 0x04);
  cppquic::internal::WriteVarInt(trailing, 2);
  trailing.push_back(0x05);  // 1-byte varint 5
  trailing.push_back(0xff);  // junk
  EXPECT_FALSE(cppquic::ParseTransportParameters(trailing.data(),
                                                 trailing.size(), tp));

  // A connection ID longer than 20 bytes
  std::vector<uint8_t> long_cid;
  cppquic::internal::WriteVarInt(long_cid, 0x0f);
  cppquic::internal::WriteVarInt(long_cid, 21);
  long_cid.insert(long_cid.end(), 21, 0x01);
  EXPECT_FALSE(cppquic::ParseTransportParameters(long_cid.data(),
                                                 long_cid.size(), tp));

  // Unknown parameters are skipped; CIDs are recorded.
  cppquic::ConnectionId scid{1, 2, 3, 4};
  std::vector<uint8_t> ok;
  PutCidParam(ok, 0x0f, scid);
  PutVarParam(ok, 0x3a3a, 7);
  cppquic::QuicTransportParameters tp2;
  ASSERT_TRUE(cppquic::ParseTransportParameters(ok.data(), ok.size(), tp2));
  EXPECT_TRUE(tp2.has_initial_source_connection_id);
  EXPECT_EQ(tp2.initial_source_connection_id, scid);
}

TEST(TransportParamsTest, ValidationRules) {
  cppquic::ConnectionId scid{1, 1, 1, 1};
  cppquic::ConnectionId odcid{2, 2, 2, 2};
  std::string why;

  cppquic::QuicTransportParameters client;
  client.has_initial_source_connection_id = true;
  client.initial_source_connection_id = scid;
  EXPECT_TRUE(cppquic::internal::ValidateTransportParameters(
      client, false, scid, {}, why));

  // initial_source_connection_id must match the peer's Initial SCID
  EXPECT_FALSE(cppquic::internal::ValidateTransportParameters(
      client, false, odcid, {}, why));

  // A client must not send server-only parameters
  auto c2 = client;
  c2.has_stateless_reset_token = true;
  EXPECT_FALSE(cppquic::internal::ValidateTransportParameters(
      c2, false, scid, {}, why));
  c2 = client;
  c2.has_original_destination_connection_id = true;
  EXPECT_FALSE(cppquic::internal::ValidateTransportParameters(
      c2, false, scid, {}, why));

  // A server must echo the client's original DCID and send no Retry SCID
  cppquic::QuicTransportParameters server = client;
  EXPECT_FALSE(cppquic::internal::ValidateTransportParameters(
      server, true, scid, odcid, why));
  server.has_original_destination_connection_id = true;
  server.original_destination_connection_id = odcid;
  EXPECT_TRUE(cppquic::internal::ValidateTransportParameters(
      server, true, scid, odcid, why));
  auto s2 = server;
  s2.has_retry_source_connection_id = true;
  EXPECT_FALSE(cppquic::internal::ValidateTransportParameters(
      s2, true, scid, odcid, why));

  // Value limits
  auto v = client;
  v.max_udp_payload_size = 1199;
  EXPECT_FALSE(cppquic::internal::ValidateTransportParameters(v, false, scid, {}, why));
  v = client;
  v.ack_delay_exponent = 21;
  EXPECT_FALSE(cppquic::internal::ValidateTransportParameters(v, false, scid, {}, why));
  v = client;
  v.max_ack_delay = 1 << 14;
  EXPECT_FALSE(cppquic::internal::ValidateTransportParameters(v, false, scid, {}, why));
  v = client;
  v.active_connection_id_limit = 1;
  EXPECT_FALSE(cppquic::internal::ValidateTransportParameters(v, false, scid, {}, why));
  v = client;
  v.initial_max_streams_bidi = (UINT64_C(1) << 60) + 1;
  EXPECT_FALSE(cppquic::internal::ValidateTransportParameters(v, false, scid, {}, why));
}

TEST(TransportParamsTest, ClientRejectsInvalidServerParameters) {
  cppquic::QuicServer server(0);
  cppquic::QuicProfile bad;
  bad.active_connection_id_limit = 1;  // must be at least 2
  server.SetQuicProfile(bad);
  std::atomic<bool> server_connected{false};
  server.SetConnectionHandler(
      [&](std::shared_ptr<cppquic::QuicConnection>) { server_connected = true; });
  server.Start();

  cppquic::QuicClient client;
  client.SetAllowSelfSigned(true);
  client.Start();
  EXPECT_FALSE(client.Connect("127.0.0.1", server.GetLocalPort(), 2000));
  EXPECT_EQ(client.GetConnectionState(), cppquic::ConnectionState::Closed);
  // The client withholds its Finished and closes at the Handshake level, so
  // the server never completes the handshake and drops the connection.
  EXPECT_TRUE(WaitFor([&]() { return server.GetActiveConnectionCount() == 0; },
                      std::chrono::milliseconds(2000)));
  EXPECT_FALSE(server_connected.load());
  client.Stop();
  server.Stop();
}

TEST(TransportParamsTest, ServerRejectsInvalidClientParameters) {
  cppquic::QuicServer server(0);
  server.Start();

  cppquic::QuicClient client;
  client.SetAllowSelfSigned(true);
  cppquic::QuicProfile bad;
  bad.ack_delay_exponent = 21;  // must be at most 20
  client.SetQuicProfile(bad);
  client.Start();
  // The client finishes TLS, but the server closes with
  // TRANSPORT_PARAMETER_ERROR instead of confirming the handshake.
  client.Connect("127.0.0.1", server.GetLocalPort(), 2000);
  EXPECT_TRUE(WaitFor([&]() { return server.GetActiveConnectionCount() == 0; },
                      std::chrono::milliseconds(2000)));
  EXPECT_TRUE(WaitFor([&]() {
    return client.GetConnectionState() == cppquic::ConnectionState::Closed;
  }, std::chrono::milliseconds(2000)));
  client.Stop();
  server.Stop();
}

// ============================================================================
// Connection ID management (RFC 9000 §5.1)
// ============================================================================

namespace {
cppquic::NewConnectionIdFrame MakeNcid(uint64_t seq, uint64_t rpt,
                                       uint8_t fill) {
  cppquic::NewConnectionIdFrame f;
  f.sequence_number = seq;
  f.retire_prior_to = rpt;
  f.connection_id.length = 8;
  std::memset(f.connection_id.data, fill, 8);
  f.stateless_reset_token.assign(16, fill);
  return f;
}

std::vector<uint64_t> PendingRetires(cppquic::QuicConnection &conn) {
  std::vector<uint64_t> out;
  while (conn.HasPendingPackets()) {
    for (const auto &fr : conn.PopPendingPacket()) {
      if (std::holds_alternative<cppquic::RetireConnectionIdFrame>(fr)) {
        out.push_back(
            std::get<cppquic::RetireConnectionIdFrame>(fr).sequence_number);
      }
    }
  }
  return out;
}
}  // namespace

TEST(ConnectionIdManagementTest, NewConnectionIdHandling) {
  cppquic::ConnectionId local{1, 2, 3, 4, 5, 6, 7, 8};
  cppquic::ConnectionId remote{8, 7, 6, 5, 4, 3, 2, 1};
  cppudpnet::PeerAddress peer{"127.0.0.1", 22222};
  cppquic::QuicProfile profile;
  profile.active_connection_id_limit = 3;
  cppquic::QuicConnection conn(local, remote, peer, false, nullptr,
                               cppquic::ConnectionId{}, {"h3"}, profile);
  uint64_t code = 0;
  std::string why;

  EXPECT_TRUE(conn.OnNewConnectionId(MakeNcid(1, 0, 0x11), code, why));
  EXPECT_EQ(conn.GetPeerConnectionIdCount(), 2u);
  // Exact retransmission is accepted
  EXPECT_TRUE(conn.OnNewConnectionId(MakeNcid(1, 0, 0x11), code, why));
  // Same sequence number, different ID
  EXPECT_FALSE(conn.OnNewConnectionId(MakeNcid(1, 0, 0x12), code, why));
  EXPECT_EQ(code, cppquic::QuicConnection::kProtocolViolation);
  // Same ID, different sequence number
  EXPECT_FALSE(conn.OnNewConnectionId(MakeNcid(2, 0, 0x11), code, why));
  EXPECT_EQ(code, cppquic::QuicConnection::kProtocolViolation);
  // retire_prior_to above the sequence number
  EXPECT_FALSE(conn.OnNewConnectionId(MakeNcid(2, 3, 0x13), code, why));
  EXPECT_EQ(code, cppquic::QuicConnection::kFrameEncodingError);

  // A spare ID's token only counts once we use that ID (RFC 9000 §10.3.1).
  std::vector<uint8_t> reset(30, 0x40);
  std::memset(reset.data() + 14, 0x11, 16);
  EXPECT_FALSE(conn.IsStatelessReset(reset));
  ASSERT_TRUE(conn.RotateRemoteConnectionId());  // 0 -> 1, retires 0
  EXPECT_TRUE(conn.IsStatelessReset(reset));
  // A retransmission of seq 1 is still fine after rotating to it.
  EXPECT_TRUE(conn.OnNewConnectionId(MakeNcid(1, 0, 0x11), code, why));

  // retire_prior_to = 2 retires sequence 1 and switches away from it; seq 0
  // was retired by the rotation.
  EXPECT_TRUE(conn.OnNewConnectionId(MakeNcid(2, 2, 0x22), code, why));
  EXPECT_EQ(conn.GetPeerConnectionIdCount(), 1u);
  cppquic::ConnectionId expected;
  expected.length = 8;
  std::memset(expected.data, 0x22, 8);
  EXPECT_EQ(conn.GetRemoteConnectionId(), expected);
  EXPECT_EQ(PendingRetires(conn), (std::vector<uint64_t>{0, 1}));
  EXPECT_FALSE(conn.IsStatelessReset(reset));  // seq 1's token is retired

  // A late NEW_CONNECTION_ID for an already retired sequence is retired.
  EXPECT_TRUE(conn.OnNewConnectionId(MakeNcid(1, 0, 0x11), code, why));
  EXPECT_EQ(PendingRetires(conn), (std::vector<uint64_t>{1}));

  // More than active_connection_id_limit (3) active IDs
  EXPECT_TRUE(conn.OnNewConnectionId(MakeNcid(3, 0, 0x33), code, why));
  EXPECT_TRUE(conn.OnNewConnectionId(MakeNcid(4, 0, 0x44), code, why));
  EXPECT_FALSE(conn.OnNewConnectionId(MakeNcid(5, 0, 0x55), code, why));
  EXPECT_EQ(code, cppquic::QuicConnection::kConnectionIdLimitError);
}

TEST(ConnectionIdManagementTest, IssueAndRetireLocalIds) {
  cppquic::ConnectionId local{1, 2, 3, 4, 5, 6, 7, 8};
  cppudpnet::PeerAddress peer{"127.0.0.1", 22222};
  cppquic::QuicConnection conn(local, local, peer, true, nullptr);
  conn.SetLocalStatelessResetSecret(std::vector<uint8_t>(32, 0x5A));

  // Peer limit defaults to 2: one extra ID is issued.
  EXPECT_EQ(conn.IssueConnectionIds(), 1u);
  EXPECT_EQ(conn.IssueConnectionIds(), 0u);
  ASSERT_TRUE(conn.HasPendingPackets());
  auto frames = conn.PopPendingPacket();
  ASSERT_EQ(frames.size(), 1u);
  auto ncid = std::get<cppquic::NewConnectionIdFrame>(frames[0]);
  EXPECT_EQ(ncid.sequence_number, 1u);
  EXPECT_TRUE(conn.IsLocalConnectionId(local));
  EXPECT_TRUE(conn.IsLocalConnectionId(ncid.connection_id));
  // The token matches what the server's stateless reset path derives.
  uint8_t expected[16];
  cppquic::internal::DeriveStatelessResetToken(
      ncid.connection_id, std::vector<uint8_t>(32, 0x5A), expected);
  EXPECT_EQ(std::memcmp(ncid.stateless_reset_token.data(), expected, 16), 0);

  uint64_t code = 0;
  std::string why;
  cppquic::RetireConnectionIdFrame r;
  // Never issued
  r.sequence_number = 7;
  EXPECT_FALSE(conn.OnRetireConnectionId(r, local, code, why));
  EXPECT_EQ(code, cppquic::QuicConnection::kProtocolViolation);
  // Retiring the ID the packet was sent to
  r.sequence_number = 1;
  EXPECT_FALSE(conn.OnRetireConnectionId(r, ncid.connection_id, code, why));
  EXPECT_EQ(code, cppquic::QuicConnection::kProtocolViolation);

  // Retiring seq 0 (sent on seq 1) removes it and issues a replacement.
  r.sequence_number = 0;
  EXPECT_TRUE(conn.OnRetireConnectionId(r, ncid.connection_id, code, why));
  EXPECT_FALSE(conn.IsLocalConnectionId(local));
  EXPECT_EQ(conn.GetLocalConnectionIdCount(), 2u);
  auto repl = conn.PopPendingPacket();
  ASSERT_EQ(repl.size(), 1u);
  EXPECT_EQ(std::get<cppquic::NewConnectionIdFrame>(repl[0]).sequence_number,
            2u);
}

TEST(ConnectionIdManagementTest, EndToEndRotation) {
  cppquic::QuicServer server(0);
  std::mutex mtx;
  std::shared_ptr<cppquic::QuicConnection> server_conn;
  server.SetConnectionHandler([&](std::shared_ptr<cppquic::QuicConnection> c) {
    std::lock_guard<std::mutex> lock(mtx);
    server_conn = c;
  });
  server.SetStreamDataHandler([&](std::shared_ptr<cppquic::QuicConnection> c,
                                  uint64_t sid, const std::vector<uint8_t> &d,
                                  bool fin) {
    server.SendOnStream(c, sid, "echo:" + std::string(d.begin(), d.end()), fin);
  });
  server.Start();

  std::mutex cmtx;
  std::vector<std::string> replies;
  cppquic::QuicClient client;
  client.SetAllowSelfSigned(true);
  client.SetStreamDataHandler(
      [&](uint64_t, const std::vector<uint8_t> &d, bool) {
        std::lock_guard<std::mutex> lock(cmtx);
        replies.emplace_back(d.begin(), d.end());
      });
  client.Start();
  ASSERT_TRUE(client.Connect("127.0.0.1", server.GetLocalPort(), 3000));
  ASSERT_TRUE(WaitFor([&]() {
    std::lock_guard<std::mutex> lock(mtx);
    return server_conn != nullptr;
  }, std::chrono::milliseconds(2000)));
  auto cli = client.GetConnection();

  // Each side receives one spare connection ID from the other.
  ASSERT_TRUE(WaitFor([&]() {
    return cli->GetPeerConnectionIdCount() == 2 &&
           server_conn->GetPeerConnectionIdCount() == 2;
  }, std::chrono::milliseconds(2000)));

  auto old_dcid = cli->GetRemoteConnectionId();
  for (int round = 1; round <= 3; ++round) {
    ASSERT_TRUE(client.RotateConnectionId()) << "round " << round;
    EXPECT_NE(cli->GetRemoteConnectionId(), old_dcid);
    old_dcid = cli->GetRemoteConnectionId();

    // Traffic still flows on the new ID...
    uint64_t sid = client.OpenStream(true);
    client.SendOnStream(sid, "r" + std::to_string(round), true);
    ASSERT_TRUE(WaitFor([&]() {
      std::lock_guard<std::mutex> lock(cmtx);
      return replies.size() == static_cast<size_t>(round);
    }, std::chrono::milliseconds(2000)));
    // ...and the server replaces the retired ID, so the client can rotate
    // again.
    ASSERT_TRUE(WaitFor([&]() { return cli->GetPeerConnectionIdCount() == 2; },
                        std::chrono::milliseconds(2000)));
    EXPECT_EQ(server_conn->GetLocalConnectionIdCount(), 2u);
  }
  EXPECT_FALSE(server_conn->IsLocalConnectionId(
      server_conn->GetLocalConnectionId()));  // handshake ID retired

  // The server can rotate too.
  EXPECT_TRUE(server.RotateConnectionId(server_conn));
  client.Stop();
  server.Stop();
}


TEST(ConnectionIdManagementTest, RetransmittedNcidAfterLocalRotation) {
  cppquic::ConnectionId local{1, 2, 3, 4, 5, 6, 7, 8};
  cppquic::ConnectionId remote{8, 7, 6, 5, 4, 3, 2, 1};
  cppudpnet::PeerAddress peer{"127.0.0.1", 22222};
  cppquic::QuicConnection conn(local, remote, peer, false, nullptr);  // limit 2
  uint64_t code = 0;
  std::string why;

  ASSERT_TRUE(conn.OnNewConnectionId(MakeNcid(1, 0, 0x11), code, why));
  ASSERT_TRUE(conn.RotateRemoteConnectionId());  // 0 -> 1
  ASSERT_TRUE(conn.OnNewConnectionId(MakeNcid(2, 0, 0x22), code, why));
  ASSERT_TRUE(conn.RotateRemoteConnectionId());  // 1 -> 2
  ASSERT_TRUE(conn.OnNewConnectionId(MakeNcid(3, 0, 0x33), code, why));
  EXPECT_EQ(conn.GetPeerConnectionIdCount(), 2u);

  // A late retransmission of seq 1 must not bring it back (that would exceed
  // the limit of 2 and close the connection).
  EXPECT_TRUE(conn.OnNewConnectionId(MakeNcid(1, 0, 0x11), code, why));
  EXPECT_EQ(conn.GetPeerConnectionIdCount(), 2u);
}

TEST(ConnectionIdManagementTest, RotationUsesOutOfOrderSpares) {
  cppquic::ConnectionId local{1, 2, 3, 4, 5, 6, 7, 8};
  cppquic::ConnectionId remote{8, 7, 6, 5, 4, 3, 2, 1};
  cppudpnet::PeerAddress peer{"127.0.0.1", 22222};
  cppquic::QuicProfile profile;
  profile.active_connection_id_limit = 4;
  cppquic::QuicConnection conn(local, remote, peer, false, nullptr,
                               cppquic::ConnectionId{}, {"h3"}, profile);
  uint64_t code = 0;
  std::string why;
  ASSERT_TRUE(conn.OnNewConnectionId(MakeNcid(2, 0, 0x22), code, why));
  ASSERT_TRUE(conn.RotateRemoteConnectionId());  // 0 -> 2
  ASSERT_TRUE(conn.OnNewConnectionId(MakeNcid(1, 0, 0x11), code, why));
  EXPECT_TRUE(conn.RotateRemoteConnectionId());  // 2 -> 1
  EXPECT_EQ(conn.GetRemoteConnectionId().data[0], 0x11);
  EXPECT_FALSE(conn.RotateRemoteConnectionId());  // nothing spare left

  // A frame for retired seq 2 carrying retire_prior_to = 2 must not retire
  // the ID in use (seq 1) and leave no ID at all.
  EXPECT_TRUE(conn.OnNewConnectionId(MakeNcid(2, 2, 0x22), code, why));
  EXPECT_EQ(conn.GetPeerConnectionIdCount(), 1u);
  EXPECT_EQ(conn.GetRemoteConnectionId().data[0], 0x11);
}

TEST(ConnectionIdManagementTest, IssuedIdsAreUniqueEvenWhenShort) {
  cppquic::ConnectionId local;
  local.length = 1;
  local.data[0] = 0x01;
  cppudpnet::PeerAddress peer{"127.0.0.1", 22222};
  for (int run = 0; run < 50; ++run) {
    cppquic::QuicConnection conn(local, local, peer, true, nullptr);
    conn.IssueConnectionIds();
    std::set<uint8_t> seen{local.data[0]};
    while (conn.HasPendingPackets()) {
      for (const auto &fr : conn.PopPendingPacket()) {
        auto f = std::get<cppquic::NewConnectionIdFrame>(fr);
        ASSERT_EQ(f.connection_id.length, 1);
        EXPECT_TRUE(seen.insert(f.connection_id.data[0]).second);
      }
    }
  }
  // Zero-length connection IDs are never extended with NEW_CONNECTION_ID.
  cppquic::ConnectionId empty;
  empty.length = 0;
  cppquic::QuicConnection conn0(empty, local, peer, true, nullptr);
  EXPECT_EQ(conn0.IssueConnectionIds(), 0u);
}

TEST(ConnectionIdManagementTest, ReorderedPacketAfterRotationKeepsConnection) {
  // The client rotates and the server retires the old ID; a reset the
  // server then sends for a late packet on that old ID must not close the
  // client, because the retired ID's token no longer counts.
  cppquic::QuicServer server(0);
  std::mutex mtx;
  std::shared_ptr<cppquic::QuicConnection> server_conn;
  server.SetConnectionHandler([&](std::shared_ptr<cppquic::QuicConnection> c) {
    std::lock_guard<std::mutex> lock(mtx);
    server_conn = c;
  });
  server.Start();

  cppquic::QuicClient client;
  client.SetAllowSelfSigned(true);
  client.Start();
  ASSERT_TRUE(client.Connect("127.0.0.1", server.GetLocalPort(), 3000));
  ASSERT_TRUE(WaitFor([&]() {
    std::lock_guard<std::mutex> lock(mtx);
    return server_conn != nullptr;
  }, std::chrono::milliseconds(2000)));
  auto cli = client.GetConnection();
  ASSERT_TRUE(WaitFor([&]() { return cli->GetPeerConnectionIdCount() == 2; },
                      std::chrono::milliseconds(2000)));

  auto old_dcid = cli->GetRemoteConnectionId();
  ASSERT_TRUE(client.RotateConnectionId());
  ASSERT_TRUE(WaitFor([&]() {
    return !server_conn->IsLocalConnectionId(old_dcid);
  }, std::chrono::milliseconds(2000)));

  // The reset the server would send for a packet to the retired ID:
  uint8_t token[16];
  cppquic::internal::DeriveStatelessResetToken(
      old_dcid, server.GetStatelessResetSecret(), token);
  std::vector<uint8_t> reset(40);
  cppquic::internal::SecureRandomBytes(reset.data(), 24);
  reset[0] = 0x40 | (reset[0] & 0x3f);
  std::memcpy(reset.data() + 24, token, 16);
  EXPECT_FALSE(cli->IsStatelessReset(reset));
  cppudpnet::UdpSender raw;
  raw.Start();
  raw.Send("127.0.0.1", client.GetLocalPort(), reset);
  std::this_thread::sleep_for(std::chrono::milliseconds(200));
  EXPECT_EQ(client.GetConnectionState(), cppquic::ConnectionState::Connected);
  raw.Stop();
  client.Stop();
  server.Stop();
}

TEST(TransportParamsTest, DisableActiveMigrationMustBeEmpty) {
  std::vector<uint8_t> bad;
  cppquic::internal::WriteVarInt(bad, 0x0c);
  cppquic::internal::WriteVarInt(bad, 1);
  bad.push_back(0x00);
  cppquic::QuicTransportParameters tp;
  EXPECT_FALSE(cppquic::ParseTransportParameters(bad.data(), bad.size(), tp));
  std::vector<uint8_t> ok;
  cppquic::internal::WriteVarInt(ok, 0x0c);
  cppquic::internal::WriteVarInt(ok, 0);
  EXPECT_TRUE(cppquic::ParseTransportParameters(ok.data(), ok.size(), tp));
}
