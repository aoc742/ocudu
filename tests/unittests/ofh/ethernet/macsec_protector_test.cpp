// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI

#include "lib/ofh/ethernet/macsec_ethernet_receiver.h"
#include "lib/ofh/ethernet/macsec_ethernet_transmitter.h"
#include "lib/ofh/ethernet/macsec_protector.h"
#include "ocudu/ocudulog/ocudulog.h"
#include "ocudu/ofh/ethernet/ethernet_controller.h"
#include "ocudu/ofh/ethernet/ethernet_frame_notifier.h"
#include "ocudu/ofh/ethernet/macsec_config.h"
#include "ocudu/security/emergency_zeroize.h"
#include <cstring>
#include <gtest/gtest.h>
#include <vector>

using namespace ocudu;
using namespace ocudu::ether;

namespace {

std::array<uint8_t, MACSEC_SAK_LEN> make_sak(uint8_t seed)
{
  std::array<uint8_t, MACSEC_SAK_LEN> sak{};
  for (size_t i = 0; i < sak.size(); ++i) {
    sak[i] = static_cast<uint8_t>(seed + i * 3u + 1u);
  }
  return sak;
}

/// Builds a realistic L2 eCPRI Ethernet frame (DST MAC + SRC MAC + 0xAEFE + eCPRI payload).
std::vector<uint8_t> make_ecpri_frame(size_t payload_len, uint8_t pattern)
{
  std::vector<uint8_t> frame(14 + payload_len, 0);
  // DST MAC (RU)
  frame[0] = 0x70;
  frame[1] = 0xb3;
  frame[2] = 0xd5;
  frame[3] = 0xe1;
  frame[4] = 0x5b;
  frame[5] = 0x06;
  // SRC MAC (DU)
  frame[6]  = 0x00;
  frame[7]  = 0x11;
  frame[8]  = 0x22;
  frame[9]  = 0x33;
  frame[10] = 0x00;
  frame[11] = 0x77;
  // eCPRI EtherType 0xAEFE
  frame[12] = 0xAE;
  frame[13] = 0xFE;
  for (size_t i = 0; i < payload_len; ++i) {
    frame[14 + i] = static_cast<uint8_t>((pattern + i) & 0xFFu);
  }
  return frame;
}

class vec_rx_buffer final : public rx_buffer
{
public:
  explicit vec_rx_buffer(std::vector<uint8_t> bytes_) : bytes(std::move(bytes_)) {}
  span<const uint8_t> data() const override { return bytes; }

private:
  std::vector<uint8_t> bytes;
};

class mock_eth_transmitter final : public transmitter
{
public:
  void send(span<span<const uint8_t>> frames) override
  {
    for (const auto& f : frames) {
      sent_frames.emplace_back(f.begin(), f.end());
    }
  }
  transmitter_metrics_collector* get_metrics_collector() override { return nullptr; }

  std::vector<std::vector<uint8_t>> sent_frames;
};

class mock_eth_receiver final : public receiver, public receiver_operation_controller
{
public:
  receiver_operation_controller& get_operation_controller() override { return *this; }
  receiver_metrics_collector*    get_metrics_collector() override { return nullptr; }

  void start(frame_notifier& notifier_) override { notifier = &notifier_; }
  void stop() override { notifier = nullptr; }

  void inject_wire_frame(std::vector<uint8_t> frame)
  {
    ASSERT_NE(notifier, nullptr);
    notifier->on_new_frame(unique_rx_buffer(vec_rx_buffer(std::move(frame))));
  }

  frame_notifier* notifier = nullptr;
};

class capture_frame_notifier final : public frame_notifier
{
public:
  void on_new_frame(unique_rx_buffer buffer) override
  {
    auto d = buffer.data();
    received_frames.emplace_back(d.begin(), d.end());
  }

  std::vector<std::vector<uint8_t>> received_frames;
};

// ============================================================================
// DEF-SEC-003: Split 7.2x Open Fronthaul L2 MACsec AES-256-GCM Tests
// ============================================================================

TEST(macsec_protector_test, def_sec_003_encrypt_decrypt_roundtrip_and_sectag_format)
{
  macsec_config cfg{};
  cfg.enabled            = true;
  cfg.sak                = make_sak(0x10);
  cfg.sci                = 0x0011223300770001ULL;
  cfg.association_number = 2;
  cfg.replay_window_size = 64;

  macsec_protector tx(cfg);
  macsec_protector rx(cfg);

  const auto           plain = make_ecpri_frame(128, 0x42);
  std::vector<uint8_t> wire(plain.size() + MACSEC_OVERHEAD_BYTES);
  std::vector<uint8_t> recovered(plain.size());

  auto enc_res = tx.protect(plain, wire);
  ASSERT_TRUE(enc_res.has_value());
  EXPECT_EQ(*enc_res, plain.size() + MACSEC_OVERHEAD_BYTES);
  EXPECT_EQ(tx.next_tx_pn(), 2u);

  // Verify DST/SRC MAC preserved in AAD and SecTAG EtherType == 0x88E5.
  EXPECT_EQ(std::memcmp(wire.data(), plain.data(), 12), 0);
  EXPECT_EQ(wire[12], 0x88u);
  EXPECT_EQ(wire[13], 0xE5u);
  EXPECT_EQ(wire[14] & 0x03u, 2u);

  // Ciphertext payload must differ from plaintext eCPRI bytes.
  EXPECT_NE(std::memcmp(wire.data() + 12 + MACSEC_SECTAG_SIZE, plain.data() + 12, plain.size() - 12), 0);

  auto dec_res = rx.unprotect(wire, recovered);
  ASSERT_TRUE(dec_res.has_value());
  EXPECT_EQ(*dec_res, plain.size());
  EXPECT_EQ(recovered, plain);

  EXPECT_EQ(tx.get_counters().tx_protected_frames, 1u);
  EXPECT_EQ(rx.get_counters().rx_verified_frames, 1u);
  EXPECT_EQ(rx.get_counters().rx_auth_failures, 0u);
}

TEST(macsec_protector_test, def_sec_003_tamper_rejection_does_not_advance_replay_window)
{
  macsec_config cfg{};
  cfg.enabled = true;
  cfg.sak     = make_sak(0x22);
  cfg.sci     = 0xAABBCCDDEEFF0002ULL;

  macsec_protector tx(cfg);
  macsec_protector rx(cfg);

  const auto           plain = make_ecpri_frame(96, 0x11);
  std::vector<uint8_t> wire(plain.size() + MACSEC_OVERHEAD_BYTES);
  std::vector<uint8_t> recovered(plain.size());

  ASSERT_TRUE(tx.protect(plain, wire).has_value());

  // 1. Tamper DST MAC (AAD).
  {
    auto tampered = wire;
    tampered[0] ^= 0x01u;
    auto res = rx.unprotect(tampered, recovered);
    ASSERT_FALSE(res.has_value());
    EXPECT_EQ(res.error(), macsec_status::auth_failed);
  }
  // 2. Tamper encrypted payload.
  {
    auto tampered = wire;
    tampered[35] ^= 0x80u;
    auto res = rx.unprotect(tampered, recovered);
    ASSERT_FALSE(res.has_value());
    EXPECT_EQ(res.error(), macsec_status::auth_failed);
  }
  // 3. Tamper 16-byte GCM ICV.
  {
    auto tampered = wire;
    tampered.back() ^= 0xFFu;
    auto res = rx.unprotect(tampered, recovered);
    ASSERT_FALSE(res.has_value());
    EXPECT_EQ(res.error(), macsec_status::auth_failed);
  }
  EXPECT_EQ(rx.get_counters().rx_auth_failures, 3u);

  // Original untampered frame with PN=1 must STILL be accepted (tampered packets did not poison replay window).
  auto ok = rx.unprotect(wire, recovered);
  ASSERT_TRUE(ok.has_value());
  EXPECT_EQ(recovered, plain);
}

TEST(macsec_protector_test, def_sec_003_sliding_window_anti_replay_and_out_of_order)
{
  macsec_config cfg{};
  cfg.enabled            = true;
  cfg.sak                = make_sak(0x33);
  cfg.sci                = 0x0102030405060708ULL;
  cfg.replay_window_size = 64;

  macsec_protector tx(cfg);
  macsec_protector rx(cfg);

  std::vector<std::vector<uint8_t>> wires;
  wires.reserve(80);
  for (unsigned i = 0; i < 80; ++i) {
    auto                 plain = make_ecpri_frame(64, static_cast<uint8_t>(i));
    std::vector<uint8_t> wire(plain.size() + MACSEC_OVERHEAD_BYTES);
    ASSERT_TRUE(tx.protect(plain, wire).has_value());
    wires.push_back(std::move(wire));
  }

  std::vector<uint8_t> out(64 + 14);

  // Deliver PN=10 first, then out-of-order PN=5 and PN=1 within window -> all accepted.
  EXPECT_TRUE(rx.unprotect(wires[9], out).has_value());
  EXPECT_TRUE(rx.unprotect(wires[4], out).has_value());
  EXPECT_TRUE(rx.unprotect(wires[0], out).has_value());

  // Replaying PN=5 must be rejected.
  auto dup = rx.unprotect(wires[4], out);
  ASSERT_FALSE(dup.has_value());
  EXPECT_EQ(dup.error(), macsec_status::replay_rejected);

  // Advance window to PN=75 (index 74): window covers [12..75].
  EXPECT_TRUE(rx.unprotect(wires[74], out).has_value());

  // PN=11 (index 10) is now outside the 64-packet window -> rejected as replay.
  auto stale = rx.unprotect(wires[10], out);
  ASSERT_FALSE(stale.has_value());
  EXPECT_EQ(stale.error(), macsec_status::replay_rejected);

  // PN=12 (index 11) is at the exact trailing edge (delta=63 < 64) -> accepted once, then rejected on replay.
  EXPECT_TRUE(rx.unprotect(wires[11], out).has_value());
  auto edge_dup = rx.unprotect(wires[11], out);
  ASSERT_FALSE(edge_dup.has_value());
  EXPECT_EQ(edge_dup.error(), macsec_status::replay_rejected);
  EXPECT_EQ(rx.get_counters().rx_replay_drops, 3u);
}

TEST(macsec_protector_test, def_sec_003_key_rotation_and_zeroization)
{
  macsec_config cfg{};
  cfg.enabled = true;
  cfg.sak     = make_sak(0x40);
  cfg.sci     = 0x1122334455667788ULL;

  macsec_protector tx(cfg);
  macsec_protector rx(cfg);

  const auto           plain = make_ecpri_frame(80, 0x77);
  std::vector<uint8_t> old_wire(plain.size() + MACSEC_OVERHEAD_BYTES);
  std::vector<uint8_t> out(plain.size());

  ASSERT_TRUE(tx.protect(plain, old_wire).has_value());

  // Rotate key on both TX and RX.
  const auto new_sak = make_sak(0x99);
  ASSERT_TRUE(tx.rotate_key(new_sak));
  ASSERT_TRUE(rx.rotate_key(new_sak));
  EXPECT_EQ(tx.association_number(), 1u);
  EXPECT_EQ(tx.next_tx_pn(), 1u);
  EXPECT_EQ(tx.get_counters().key_rotations, 1u);

  // Frame encrypted with old SAK must fail authentication after rotation.
  auto stale_res = rx.unprotect(old_wire, out);
  ASSERT_FALSE(stale_res.has_value());
  EXPECT_EQ(stale_res.error(), macsec_status::auth_failed);

  // Frame encrypted with new SAK must succeed.
  std::vector<uint8_t> new_wire(plain.size() + MACSEC_OVERHEAD_BYTES);
  ASSERT_TRUE(tx.protect(plain, new_wire).has_value());
  auto ok = rx.unprotect(new_wire, out);
  ASSERT_TRUE(ok.has_value());
  EXPECT_EQ(out, plain);

  // Emergency zeroization must wipe SAK and fail closed.
  tx.zeroize();
  rx.zeroize();
  EXPECT_TRUE(tx.is_zeroized());
  EXPECT_TRUE(rx.is_zeroized());
  auto tx_after = tx.protect(plain, new_wire);
  ASSERT_FALSE(tx_after.has_value());
  EXPECT_EQ(tx_after.error(), macsec_status::zeroized);
  auto rx_after = rx.unprotect(new_wire, out);
  ASSERT_FALSE(rx_after.has_value());
  EXPECT_EQ(rx_after.error(), macsec_status::zeroized);
}

TEST(macsec_protector_test, def_sec_003_ethernet_tx_rx_decorators_roundtrip_and_sak_hex_parser)
{
  auto sak_ok = parse_macsec_sak_hex("00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff");
  ASSERT_TRUE(sak_ok.has_value());
  EXPECT_FALSE(parse_macsec_sak_hex("deadbeef").has_value());
  EXPECT_FALSE(parse_macsec_sak_hex(std::string(64, 'g')).has_value());

  macsec_config cfg{};
  cfg.enabled = true;
  cfg.sak     = *sak_ok;
  cfg.sci     = 0x0011223344556677ULL;

  auto& logger = ocudulog::fetch_basic_logger("OFH");

  auto  raw_tx_uptr = std::make_unique<mock_eth_transmitter>();
  auto* raw_tx      = raw_tx_uptr.get();
  macsec_ethernet_transmitter macsec_tx(std::move(raw_tx_uptr), cfg, units::bytes{1500}, logger);

  auto  raw_rx_uptr = std::make_unique<mock_eth_receiver>();
  auto* raw_rx      = raw_rx_uptr.get();
  macsec_ethernet_receiver macsec_rx(std::move(raw_rx_uptr), cfg, units::bytes{1500}, logger);

  capture_frame_notifier upstream;
  macsec_rx.get_operation_controller().start(upstream);

  const auto f1 = make_ecpri_frame(100, 0x01);
  const auto f2 = make_ecpri_frame(200, 0x02);
  std::array<span<const uint8_t>, 2> batch = {f1, f2};
  macsec_tx.send(batch);

  ASSERT_EQ(raw_tx->sent_frames.size(), 2u);
  EXPECT_EQ(raw_tx->sent_frames[0].size(), f1.size() + MACSEC_OVERHEAD_BYTES);
  EXPECT_EQ(raw_tx->sent_frames[1].size(), f2.size() + MACSEC_OVERHEAD_BYTES);

  // Inject valid frame 1, tampered copy of frame 2, and valid frame 2.
  raw_rx->inject_wire_frame(raw_tx->sent_frames[0]);
  auto tampered_f2 = raw_tx->sent_frames[1];
  tampered_f2[40] ^= 0x55u;
  raw_rx->inject_wire_frame(std::move(tampered_f2));
  raw_rx->inject_wire_frame(raw_tx->sent_frames[1]);

  ASSERT_EQ(upstream.received_frames.size(), 2u);
  EXPECT_EQ(upstream.received_frames[0], f1);
  EXPECT_EQ(upstream.received_frames[1], f2);
  EXPECT_EQ(macsec_rx.get_protector().get_counters().rx_auth_failures, 1u);
  EXPECT_EQ(macsec_rx.get_protector().get_counters().rx_verified_frames, 2u);

  macsec_rx.get_operation_controller().stop();
}

} // namespace
