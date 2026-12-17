// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#include "ocudu/bap/bap_entity.h"
#include "lib/du/du_high/iab/du_iab_ipc_client.h"
#include "ocudu/iab/iab_mt_du_ipc.h"
#include "ocudu/ocudulog/ocudulog.h"
#include "ocudu/ru/rf_frontend_blanking.h"
#include <fcntl.h>
#include <poll.h>
#include <sys/eventfd.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
#include <array>
#include <atomic>
#include <chrono>
#include <cstdlib>
#include <gtest/gtest.h>
#include <new>
#include <thread>

using namespace ocudu;

namespace {

thread_local bool     tl_track_allocs = false;
thread_local uint64_t tl_alloc_count  = 0;

} // namespace

void* operator new(std::size_t sz)
{
  if (tl_track_allocs) {
    ++tl_alloc_count;
  }
  if (sz == 0) {
    sz = 1;
  }
  void* p = std::malloc(sz);
  if (!p) {
    throw std::bad_alloc();
  }
  return p;
}

void* operator new[](std::size_t sz)
{
  return ::operator new(sz);
}

void operator delete(void* p) noexcept
{
  std::free(p);
}

void operator delete(void* p, std::size_t) noexcept
{
  std::free(p);
}

void operator delete[](void* p) noexcept
{
  std::free(p);
}

void operator delete[](void* p, std::size_t) noexcept
{
  std::free(p);
}

namespace {

class counting_rx_sdu_notifier final : public bap_rx_sdu_notifier
{
public:
  void   on_new_sdu(byte_buffer sdu) override { ++count; }
  size_t count = 0;
};

class counting_tx_pdu_notifier final : public bap_tx_pdu_notifier
{
public:
  void on_new_pdu(bap_address_t next_hop, bh_rlc_channel_id_t egress_ch, byte_buffer pdu) override
  {
    (void)next_hop;
    (void)egress_ch;
    (void)pdu;
    ++count;
  }
  size_t count = 0;
};

} // namespace

TEST(bap_rt_determinism_test, ten_thousand_pdus_zero_alloc_under_concurrent_updates_and_p99_under_200us)
{
  counting_rx_sdu_notifier rx_notif;
  counting_tx_pdu_notifier tx_notif;

  bap_entity_config_t cfg{};
  cfg.local_bap_address     = bap_address_t{10};
  cfg.role                  = bap_node_role_t::iab_du;
  cfg.default_ul_routing_id = bap_routing_id_t{bap_address_t{1}, bap_path_id_t{1}};
  cfg.default_ul_next_hop   = bap_address_t{1};
  cfg.default_ul_bh_rlc_ch  = bh_rlc_channel_id_t{5};

  bap_entity entity(cfg, rx_notif, tx_notif);
  ASSERT_TRUE(entity.add_or_update_route(bap_routing_id_t{bap_address_t{1}, bap_path_id_t{1}}, bap_address_t{1}));
  ASSERT_TRUE(entity.add_or_update_route(bap_routing_id_t{bap_address_t{20}, bap_path_id_t{2}}, bap_address_t{2}));
  ASSERT_TRUE(entity.add_or_update_transit_mapping(
      bap_transit_map_key_t{bap_address_t{1}, bh_rlc_channel_id_t{2}, bap_address_t{2}}, bh_rlc_channel_id_t{7}));

  // Pre-build reusable batches (1000 live buffers at a time, 10 rounds = 10,000 PDUs) outside measured loop.
  constexpr size_t         kNofPdus   = 10000;
  constexpr size_t         kBatchSize = 1000;
  constexpr size_t         kRounds    = kNofPdus / kBatchSize;
  std::vector<byte_buffer> tx_sdus;
  std::vector<byte_buffer> rx_pdus;
  tx_sdus.reserve(kBatchSize);
  rx_pdus.reserve(kBatchSize);

  std::array<uint8_t, 64> raw_ip{};
  raw_ip[0] = 0x45;
  raw_ip[2] = 0x00;
  raw_ip[3] = 64;
  raw_ip[8] = 64;
  raw_ip[9] = 17;

  std::array<uint8_t, 64> raw_bap{};
  raw_bap[0] = 0x80; // Data PDU, dest=20, path=2
  raw_bap[1] = 0x50;
  raw_bap[2] = 0x02;

  init_byte_buffer_segment_pool_tls();

  std::atomic<bool> stop_writer{false};
  std::thread       writer([&]() {
    uint16_t nh = 1;
    while (!stop_writer.load(std::memory_order_acquire)) {
      nh = (nh == 1U) ? 2U : 1U;
      (void)entity.add_or_update_route(bap_routing_id_t{bap_address_t{99}, bap_path_id_t{1}}, bap_address_t{nh});
      std::this_thread::yield();
    }
  });

  tl_alloc_count = 0;
  for (size_t round = 0; round < kRounds; ++round) {
    tx_sdus.clear();
    rx_pdus.clear();
    for (size_t i = 0; i < kBatchSize; ++i) {
      tx_sdus.push_back(byte_buffer::create(raw_ip).value());
      rx_pdus.push_back(byte_buffer::create(raw_bap).value());
    }

    tl_track_allocs = true;
    for (size_t i = 0; i < kBatchSize; ++i) {
      const auto st = entity.handle_tx_sdu(std::move(tx_sdus[i]));
      ASSERT_EQ(st, bap_tx_status_t::ok);
      entity.handle_rx_pdu(bap_address_t{1}, bh_rlc_channel_id_t{2}, std::move(rx_pdus[i]));
    }
    tl_track_allocs = false;
  }

  stop_writer.store(true, std::memory_order_release);
  writer.join();

  EXPECT_EQ(tl_alloc_count, 0ULL);
  EXPECT_EQ(tx_notif.count, kNofPdus * 2ULL);
  EXPECT_LT(entity.tx_latency_histogram().estimate_p99_ns(), 200000ULL);
  EXPECT_LT(entity.rx_latency_histogram().estimate_p99_ns(), 200000ULL);
}

TEST(bap_rt_determinism_test, null_rf_frontend_blanking_transitions)
{
  null_rf_frontend_blanking blanking;
  EXPECT_EQ(blanking.current_mode(), rf_duplex_mode::guard_blanked);
  EXPECT_TRUE(blanking.set_duplex_mode(rf_duplex_mode::tx_active));
  EXPECT_EQ(blanking.current_mode(), rf_duplex_mode::tx_active);
  EXPECT_TRUE(blanking.set_duplex_mode(rf_duplex_mode::rx_active));
  EXPECT_EQ(blanking.current_mode(), rf_duplex_mode::rx_active);
  EXPECT_TRUE(blanking.set_duplex_mode(rf_duplex_mode::guard_blanked));
  EXPECT_EQ(blanking.current_mode(), rf_duplex_mode::guard_blanked);

  const slot_point sl(1, 5);
  EXPECT_TRUE(blanking.on_symbol_state(sl, 0, rf_duplex_mode::tx_active));
  EXPECT_TRUE(blanking.on_symbol_state(sl, 10, rf_duplex_mode::guard_blanked));
  EXPECT_TRUE(blanking.on_symbol_state(sl, 12, rf_duplex_mode::rx_active));
  EXPECT_EQ(blanking.rx_blanked_symbols(), 2U);
  EXPECT_EQ(blanking.tx_blanked_symbols(), 2U);
  EXPECT_EQ(blanking.guard_transitions(), 3U);
}

TEST(bap_rt_determinism_test, zero_heap_alloc_local_delivery_and_ipc_push_du_to_mt)
{
  struct noop_rx_sdu_notifier : bap_rx_sdu_notifier {
    std::atomic<uint64_t> count{0};
    void                  on_new_sdu(byte_buffer /*sdu*/) override { count.fetch_add(1U, std::memory_order_relaxed); }
  } rx_notif;
  struct noop_tx_pdu_notifier : bap_tx_pdu_notifier {
    void on_new_pdu(bap_address_t /*next_hop*/, bh_rlc_channel_id_t /*egress_ch*/, byte_buffer /*pdu*/) override {}
  } tx_notif;

  bap_entity_config_t cfg{};
  cfg.local_bap_address = bap_address_t{10};
  cfg.role              = bap_node_role_t::iab_du;
  bap_entity entity(cfg, rx_notif, tx_notif);

  // Local delivery PDU: dest_bap=10 (0x00a), path=1 -> header bytes [0x80, 0x28, 0x01].
  std::array<uint8_t, 64> raw_local{};
  raw_local[0] = 0x80;
  raw_local[1] = 0x28;
  raw_local[2] = 0x01;

  init_byte_buffer_segment_pool_tls();
  constexpr size_t         kCount = 1000;
  std::vector<byte_buffer> pdus;
  pdus.reserve(kCount);
  for (size_t i = 0; i < kCount; ++i) {
    pdus.push_back(byte_buffer::create(raw_local).value());
  }

  // Also test lock-free local FC availability updates + local-delivery RX under tl_track_allocs.
  tl_alloc_count  = 0;
  tl_track_allocs = true;
  for (size_t i = 0; i < kCount; ++i) {
    ASSERT_TRUE(entity.set_local_bh_rlc_avail_buf_kb(bh_rlc_channel_id_t{1}, 64U));
    ASSERT_TRUE(entity.set_local_route_avail_buf_kb(bap_routing_id_t{bap_address_t{10}, bap_path_id_t{1}}, 64U));
    entity.handle_rx_pdu(bap_address_t{1}, bh_rlc_channel_id_t{2}, std::move(pdus[i]));
  }
  tl_track_allocs = false;
  EXPECT_EQ(tl_alloc_count, 0ULL);
  EXPECT_EQ(rx_notif.count.load(std::memory_order_relaxed), kCount);
  EXPECT_LT(entity.rx_latency_histogram().estimate_p99_ns(), 200000ULL);

  // Test du_iab_ipc_client::push_du_to_mt() zero-alloc RT push over real POSIX SHM.
  const int         pid      = static_cast<int>(::getpid());
  const std::string shm_name = "/ocudu_bap_rt_shm_" + std::to_string(pid);
  const std::string uds_path = "/tmp/ocudu_bap_rt_" + std::to_string(pid) + ".sock";
  ::shm_unlink(shm_name.c_str());
  ::unlink(uds_path.c_str());

  int shm_fd = ::shm_open(shm_name.c_str(), O_CREAT | O_RDWR, 0600);
  ASSERT_GE(shm_fd, 0);
  ASSERT_EQ(::ftruncate(shm_fd, sizeof(iab_shm_region_t)), 0);
  void* shm_ptr = ::mmap(nullptr, sizeof(iab_shm_region_t), PROT_READ | PROT_WRITE, MAP_SHARED, shm_fd, 0);
  ASSERT_NE(shm_ptr, MAP_FAILED);
  auto* shm = new (shm_ptr) iab_shm_region_t{};
  shm->version       = IAB_IPC_VERSION;
  shm->slot_stride   = sizeof(iab_shm_slot_t);
  shm->ring_capacity = IAB_IPC_SHM_RING_CAP;
  shm->magic.store(IAB_IPC_MAGIC, std::memory_order_release);

  int mt_to_du_efd = ::eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
  int du_to_mt_efd = ::eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
  ASSERT_GE(mt_to_du_efd, 0);
  ASSERT_GE(du_to_mt_efd, 0);

  int srv_fd = ::socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
  ASSERT_GE(srv_fd, 0);
  sockaddr_un addr{};
  addr.sun_family = AF_UNIX;
  std::strncpy(addr.sun_path, uds_path.c_str(), sizeof(addr.sun_path) - 1);
  ASSERT_EQ(::bind(srv_fd, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)), 0);
  ASSERT_EQ(::listen(srv_fd, 1), 0);

  std::thread srv_thread([&]() {
    int cli = ::accept(srv_fd, nullptr, nullptr);
    if (cli < 0) {
      return;
    }
    struct {
      iab_ipc_hdr_t      hdr{};
      iab_ipc_mt_ready_t body{};
    } msg{};
    msg.hdr.magic          = IAB_IPC_MAGIC;
    msg.hdr.version        = IAB_IPC_VERSION;
    msg.hdr.msg_type       = IAB_IPC_MSG_MT_READY;
    msg.hdr.seq            = 1;
    msg.hdr.payload_len    = sizeof(msg.body);
    msg.body.bap_address   = 10;
    msg.body.donor_bap_address  = 1;
    msg.body.parent_bap_address = 1;
    std::strncpy(msg.body.shm_name, shm_name.c_str(), sizeof(msg.body.shm_name) - 1);

    std::array<int, 2> fds{mt_to_du_efd, du_to_mt_efd};
    char               cmsg_buf[CMSG_SPACE(sizeof(int) * 2)]{};
    iovec              iov{&msg, sizeof(msg)};
    msghdr             mh{};
    mh.msg_iov        = &iov;
    mh.msg_iovlen     = 1;
    mh.msg_control    = cmsg_buf;
    mh.msg_controllen = sizeof(cmsg_buf);
    cmsghdr* cmsg     = CMSG_FIRSTHDR(&mh);
    cmsg->cmsg_level  = SOL_SOCKET;
    cmsg->cmsg_type   = SCM_RIGHTS;
    cmsg->cmsg_len    = CMSG_LEN(sizeof(int) * 2);
    std::memcpy(CMSG_DATA(cmsg), fds.data(), sizeof(int) * 2);
    (void)::sendmsg(cli, &mh, MSG_NOSIGNAL);

    // Keep connection open briefly while push_du_to_mt runs.
    pollfd pfd{cli, POLLIN, 0};
    (void)::poll(&pfd, 1, 200);
    ::close(cli);
  });

  auto&                    logger = ocudulog::fetch_basic_logger("BAP_RT_TEST");
  odu::du_iab_ipc_client   client(uds_path, logger);
  iab_ipc_mt_ready_t       ready{};
  ASSERT_TRUE(client.connect_and_wait_mt_ready(std::chrono::milliseconds(1000), []() { return true; }, ready));

  std::array<uint8_t, 64> pdu_bytes{};
  pdu_bytes[0] = 0x80;
  tl_alloc_count  = 0;
  tl_track_allocs = true;
  for (size_t i = 0; i < 64; ++i) {
    ASSERT_TRUE(client.push_du_to_mt(10, 1, 0, 1, 0, span<const uint8_t>{pdu_bytes.data(), pdu_bytes.size()}));
  }
  tl_track_allocs = false;
  EXPECT_EQ(tl_alloc_count, 0ULL);
  EXPECT_EQ(shm->du_to_mt.write_idx.load(std::memory_order_acquire), 64ULL);

  client.stop();
  srv_thread.join();
  ::close(srv_fd);
  ::close(mt_to_du_efd);
  ::close(du_to_mt_efd);
  ::munmap(shm_ptr, sizeof(iab_shm_region_t));
  ::close(shm_fd);
  ::shm_unlink(shm_name.c_str());
  ::unlink(uds_path.c_str());
}

TEST(bap_rt_determinism_test, nrdc_dual_cg_failover_zero_alloc_and_sub_200us)
{
  struct noop_rx_sdu_notifier : bap_rx_sdu_notifier {
    void on_new_sdu(byte_buffer /*sdu*/) override {}
  } rx_notif;
  struct counting_tx_pdu_notifier : bap_tx_pdu_notifier {
    std::atomic<size_t> count{0};
    void on_new_pdu(bap_address_t /*nh*/, bh_rlc_channel_id_t /*ch*/, byte_buffer /*pdu*/) override
    {
      count.fetch_add(1U, std::memory_order_relaxed);
    }
  } tx_notif;

  bap_entity_config_t cfg{};
  cfg.local_bap_address     = bap_address_t{2};
  cfg.role                  = bap_node_role_t::iab_du;
  cfg.default_ul_routing_id = bap_routing_id_t{bap_address_t{1}, bap_path_id_t{0}};
  cfg.default_ul_next_hop   = bap_address_t{1};
  cfg.default_ul_bh_rlc_ch  = bh_rlc_channel_id_t{1};
  bap_entity entity(cfg, rx_notif, tx_notif);

  ASSERT_TRUE(entity.add_or_update_route(bap_routing_id_t{bap_address_t{1}, bap_path_id_t{0}}, bap_address_t{1}));
  ASSERT_TRUE(entity.add_or_update_route(bap_routing_id_t{bap_address_t{1}, bap_path_id_t{1}}, bap_address_t{0x00a}));

  // Forwarding PDU targeted to (dst=1, path=0); when link 1 drops, fast reroute switches to 0x00a.
  std::array<uint8_t, 64> raw_fwd{};
  raw_fwd[0] = 0x80;
  raw_fwd[1] = 0x04;
  raw_fwd[2] = 0x00;

  init_byte_buffer_segment_pool_tls();
  constexpr size_t         kCount = 1000;
  std::vector<byte_buffer> pdus;
  pdus.reserve(kCount);
  for (size_t i = 0; i < kCount; ++i) {
    pdus.push_back(byte_buffer::create(raw_fwd).value());
  }

  ASSERT_TRUE(entity.mark_bh_link_down(bap_address_t{1}));
  entity.reset_stats();

  tl_alloc_count  = 0;
  tl_track_allocs = true;
  for (size_t i = 0; i < kCount; ++i) {
    entity.handle_rx_pdu(bap_address_t{99}, bh_rlc_channel_id_t{1}, std::move(pdus[i]));
    if ((i & 63U) == 0U) {
      entity.mark_bh_link_up(bap_address_t{1});
      entity.mark_bh_link_down(bap_address_t{1});
    }
  }
  tl_track_allocs = false;

  EXPECT_EQ(tl_alloc_count, 0ULL);
  EXPECT_EQ(tx_notif.count.load(std::memory_order_relaxed), kCount);
  EXPECT_EQ(entity.stats().rerouted_pdus, kCount);
  EXPECT_LT(entity.rx_latency_histogram().estimate_p99_ns(), 200000ULL);
}
