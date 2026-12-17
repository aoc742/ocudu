// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#include "du_manager_test_helpers.h"
#include "lib/du/du_high/du_manager/du_ue/du_ue_manager.h"
#include "lib/du/du_high/du_manager/metrics/du_procedure_metrics_collector.h"
#include "lib/du/du_high/iab/du_iab_ipc_client.h"
#include "lib/du/du_high/iab/du_iab_manager.h"
#include "ocudu/adt/byte_buffer.h"
#include "ocudu/du/du_cell_config_helpers.h"
#include "ocudu/iab/iab_mt_du_ipc.h"
#include "ocudu/ocudulog/ocudulog.h"
#include <array>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstring>
#include <fcntl.h>
#include <gtest/gtest.h>
#include <mutex>
#include <poll.h>
#include <sys/eventfd.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <thread>
#include <unistd.h>
#include <vector>

using namespace ocudu;
using namespace odu;

namespace {

static_assert(sizeof(iab_ipc_hdr_t) == 16);
static_assert(sizeof(iab_ipc_mt_ready_t) == 120);
static_assert(sizeof(iab_ipc_du_ready_t) == 16);
static_assert(sizeof(iab_ipc_timing_sync_t) == 24);
static_assert(sizeof(iab_ipc_tdd_hsna_cfg_t) == 484);
static_assert(sizeof(iab_ipc_pre_bsr_trigger_t) == 8);
static_assert(sizeof(iab_ipc_bh_rlf_event_t) == 8);
static_assert(sizeof(iab_shm_slot_t) == 2112);

class mock_iab_mt_ipc_server
{
public:
  mock_iab_mt_ipc_server()
  {
    char tmpl[] = "/tmp/iab_ipc_test_XXXXXX";
    char* dir   = ::mkdtemp(tmpl);
    EXPECT_NE(dir, nullptr);
    tmp_dir_  = dir != nullptr ? dir : "/tmp";
    uds_path_ = tmp_dir_ + "/ctrl.sock";

    const uint32_t seq = next_seq_.fetch_add(1, std::memory_order_relaxed);
    shm_name_          = "/iab_bap_test_" + std::to_string(::getpid()) + "_" + std::to_string(seq);

    shm_fd_ = ::shm_open(shm_name_.c_str(), O_CREAT | O_EXCL | O_RDWR, 0660);
    EXPECT_GE(shm_fd_, 0);
    if (shm_fd_ >= 0) {
      EXPECT_EQ(::ftruncate(shm_fd_, static_cast<off_t>(sizeof(iab_shm_region_t))), 0);
      void* p = ::mmap(nullptr, sizeof(iab_shm_region_t), PROT_READ | PROT_WRITE, MAP_SHARED, shm_fd_, 0);
      EXPECT_NE(p, MAP_FAILED);
      if (p != MAP_FAILED) {
        std::memset(p, 0, sizeof(iab_shm_region_t));
        region_                = static_cast<iab_shm_region_t*>(p);
        region_->version       = IAB_IPC_VERSION;
        region_->ring_capacity = IAB_IPC_SHM_RING_CAP;
        region_->slot_stride   = sizeof(iab_shm_slot_t);
        region_->magic.store(IAB_IPC_MAGIC, std::memory_order_release);
      }
    }

    mt_to_du_efd_ = ::eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    du_to_mt_efd_ = ::eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    EXPECT_GE(mt_to_du_efd_, 0);
    EXPECT_GE(du_to_mt_efd_, 0);
  }

  ~mock_iab_mt_ipc_server() { stop(); }

  const std::string& uds_path() const { return uds_path_; }
  const std::string& shm_name() const { return shm_name_; }
  iab_shm_region_t*  region() const { return region_; }

  bool start_listen()
  {
    listen_fd_ = ::socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    if (listen_fd_ < 0) {
      return false;
    }
    sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    std::memcpy(addr.sun_path, uds_path_.data(), uds_path_.size());
    if (::bind(listen_fd_, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)) != 0) {
      return false;
    }
    return ::listen(listen_fd_, 1) == 0;
  }

  bool accept_and_send_mt_ready(const iab_ipc_mt_ready_t& ready_template)
  {
    client_fd_ = ::accept4(listen_fd_, nullptr, nullptr, SOCK_CLOEXEC);
    if (client_fd_ < 0) {
      return false;
    }

    iab_ipc_mt_ready_t payload = ready_template;
    std::memset(payload.shm_name, 0, sizeof(payload.shm_name));
    std::memcpy(payload.shm_name, shm_name_.data(), std::min(shm_name_.size(), sizeof(payload.shm_name) - 1));
    payload.flags = 1U;

    iab_ipc_hdr_t hdr{};
    hdr.magic       = IAB_IPC_MAGIC;
    hdr.version     = IAB_IPC_VERSION;
    hdr.msg_type    = IAB_IPC_MSG_MT_READY;
    hdr.seq         = 1;
    hdr.payload_len = sizeof(payload);

    std::array<iovec, 2> iovs{};
    iovs[0].iov_base = &hdr;
    iovs[0].iov_len  = sizeof(hdr);
    iovs[1].iov_base = &payload;
    iovs[1].iov_len  = sizeof(payload);

    std::array<uint8_t, CMSG_SPACE(sizeof(int) * 2)> cmsg_buf{};
    msghdr                                           msg{};
    msg.msg_iov        = iovs.data();
    msg.msg_iovlen     = iovs.size();
    msg.msg_control    = cmsg_buf.data();
    msg.msg_controllen = cmsg_buf.size();

    cmsghdr* cmsg    = CMSG_FIRSTHDR(&msg);
    cmsg->cmsg_level = SOL_SOCKET;
    cmsg->cmsg_type  = SCM_RIGHTS;
    cmsg->cmsg_len   = CMSG_LEN(sizeof(int) * 2);
    int fds[2]       = {mt_to_du_efd_, du_to_mt_efd_};
    std::memcpy(CMSG_DATA(cmsg), fds, sizeof(fds));

    return ::sendmsg(client_fd_, &msg, MSG_NOSIGNAL) == static_cast<ssize_t>(sizeof(hdr) + sizeof(payload));
  }

  bool wait_du_ready(iab_ipc_du_ready_t& out)
  {
    std::array<uint8_t, 512> buf{};
    const ssize_t            n = ::recv(client_fd_, buf.data(), buf.size(), 0);
    if (n != static_cast<ssize_t>(sizeof(iab_ipc_hdr_t) + sizeof(iab_ipc_du_ready_t))) {
      return false;
    }
    iab_ipc_hdr_t hdr{};
    std::memcpy(&hdr, buf.data(), sizeof(hdr));
    if (hdr.msg_type != IAB_IPC_MSG_DU_READY) {
      return false;
    }
    std::memcpy(&out, buf.data() + sizeof(hdr), sizeof(out));
    return true;
  }

  template <typename T>
  bool wait_ctrl_msg(uint16_t expected_type, T& out, std::chrono::milliseconds timeout = std::chrono::milliseconds{1000})
  {
    pollfd pfd{client_fd_, POLLIN, 0};
    if (::poll(&pfd, 1, static_cast<int>(timeout.count())) <= 0) {
      return false;
    }
    std::array<uint8_t, 512> buf{};
    const ssize_t            n = ::recv(client_fd_, buf.data(), buf.size(), 0);
    if (n != static_cast<ssize_t>(sizeof(iab_ipc_hdr_t) + sizeof(T))) {
      return false;
    }
    iab_ipc_hdr_t hdr{};
    std::memcpy(&hdr, buf.data(), sizeof(hdr));
    if (hdr.msg_type != expected_type || hdr.payload_len != sizeof(T)) {
      return false;
    }
    std::memcpy(&out, buf.data() + sizeof(hdr), sizeof(T));
    return true;
  }

  bool send_ctrl_msg(uint16_t msg_type, const void* payload, uint32_t len)
  {
    iab_ipc_hdr_t hdr{};
    hdr.magic       = IAB_IPC_MAGIC;
    hdr.version     = IAB_IPC_VERSION;
    hdr.msg_type    = msg_type;
    hdr.seq         = ++ctrl_seq_;
    hdr.payload_len = len;
    std::array<iovec, 2> iovs{};
    iovs[0] = {&hdr, sizeof(hdr)};
    iovs[1] = {const_cast<void*>(payload), len};
    msghdr msg{};
    msg.msg_iov    = iovs.data();
    msg.msg_iovlen = 2;
    return ::sendmsg(client_fd_, &msg, MSG_NOSIGNAL) == static_cast<ssize_t>(sizeof(hdr) + len);
  }

  bool push_mt_to_du(uint16_t prior_hop, uint16_t next_hop, uint16_t ingress_ch, uint16_t egress_ch, span<const uint8_t> pdu)
  {
    auto&          ring = region_->mt_to_du;
    const uint64_t w    = ring.write_idx.load(std::memory_order_relaxed);
    const uint64_t r    = ring.read_idx.load(std::memory_order_acquire);
    if ((w - r) >= IAB_IPC_SHM_RING_CAP) {
      return false;
    }
    iab_shm_slot_t& slot = ring.slots[w & (IAB_IPC_SHM_RING_CAP - 1u)];
    slot.prior_hop_bap   = prior_hop;
    slot.next_hop_bap    = next_hop;
    slot.ingress_ch      = ingress_ch;
    slot.egress_ch       = egress_ch;
    slot.pdu_len         = static_cast<uint16_t>(pdu.size());
    slot.flags           = IAB_SHM_FLAG_NONE;
    std::memcpy(slot.data, pdu.data(), pdu.size());
    ring.write_idx.store(w + 1, std::memory_order_release);
    const uint64_t val = 1;
    const ssize_t  wr  = ::write(mt_to_du_efd_, &val, sizeof(val));
    (void)wr;
    return true;
  }

  bool pop_du_to_mt(std::vector<uint8_t>& out_pdu, iab_shm_slot_t& out_meta, std::chrono::milliseconds timeout)
  {
    auto&      ring     = region_->du_to_mt;
    const auto deadline = std::chrono::steady_clock::now() + timeout;
    for (;;) {
      const uint64_t r = ring.read_idx.load(std::memory_order_relaxed);
      const uint64_t w = ring.write_idx.load(std::memory_order_acquire);
      if (r != w) {
        const iab_shm_slot_t& slot = ring.slots[r & (IAB_IPC_SHM_RING_CAP - 1u)];
        out_meta                   = slot;
        out_pdu.assign(slot.data, slot.data + slot.pdu_len);
        ring.read_idx.store(r + 1, std::memory_order_release);
        return true;
      }
      if (std::chrono::steady_clock::now() >= deadline) {
        return false;
      }
      uint64_t val = 0;
      while (::read(du_to_mt_efd_, &val, sizeof(val)) == static_cast<ssize_t>(sizeof(val))) {
      }
      pollfd pfd{du_to_mt_efd_, POLLIN, 0};
      (void)::poll(&pfd, 1, 5);
    }
  }

  void close_client_socket()
  {
    if (client_fd_ >= 0) {
      ::close(client_fd_);
      client_fd_ = -1;
    }
  }

  void stop()
  {
    close_client_socket();
    if (listen_fd_ >= 0) {
      ::close(listen_fd_);
      listen_fd_ = -1;
    }
    if (mt_to_du_efd_ >= 0) {
      ::close(mt_to_du_efd_);
      mt_to_du_efd_ = -1;
    }
    if (du_to_mt_efd_ >= 0) {
      ::close(du_to_mt_efd_);
      du_to_mt_efd_ = -1;
    }
    if (region_ != nullptr) {
      ::munmap(region_, sizeof(iab_shm_region_t));
      region_ = nullptr;
    }
    if (shm_fd_ >= 0) {
      ::close(shm_fd_);
      shm_fd_ = -1;
    }
    if (!shm_name_.empty()) {
      ::shm_unlink(shm_name_.c_str());
      shm_name_.clear();
    }
    if (!uds_path_.empty()) {
      ::unlink(uds_path_.c_str());
      uds_path_.clear();
    }
    if (!tmp_dir_.empty()) {
      ::rmdir(tmp_dir_.c_str());
      tmp_dir_.clear();
    }
  }

private:
  inline static std::atomic<uint32_t> next_seq_{1};
  std::string                         tmp_dir_;
  std::string                         uds_path_;
  std::string                         shm_name_;
  int                                 listen_fd_    = -1;
  int                                 client_fd_    = -1;
  int                                 shm_fd_       = -1;
  int                                 mt_to_du_efd_ = -1;
  int                                 du_to_mt_efd_ = -1;
  uint32_t                            ctrl_seq_     = 10;
  iab_shm_region_t*                   region_       = nullptr;
};

} // namespace

TEST(du_iab_ipc_test, handshake_and_10k_bidirectional_transit_zero_drops)
{
  mock_iab_mt_ipc_server server;
  ASSERT_TRUE(server.start_listen());

  du_iab_ipc_client client(server.uds_path(), ocudulog::fetch_basic_logger("TEST"));

  iab_ipc_mt_ready_t mt_ready{};
  mt_ready.bap_address          = 2U;
  mt_ready.donor_bap_address    = 1U;
  mt_ready.parent_bap_address   = 1U;
  mt_ready.default_ul_path_id   = 0U;
  mt_ready.default_ul_bh_rlc_ch = 1U;
  mt_ready.has_ipv4             = 1U;
  mt_ready.f1c_ipv4_be          = htonl(0x0a35030aU); // 10.53.3.10
  mt_ready.f1u_ipv4_be          = htonl(0x0a35030aU);
  std::snprintf(mt_ready.ifname, sizeof(mt_ready.ifname), "oaibap0");

  std::thread server_thread([&]() { ASSERT_TRUE(server.accept_and_send_mt_ready(mt_ready)); });

  iab_ipc_mt_ready_t received_ready{};
  ASSERT_TRUE(client.connect_and_wait_mt_ready(
      std::chrono::milliseconds(5000), []() { return true; }, received_ready));
  server_thread.join();

  EXPECT_EQ(received_ready.bap_address, 2U);
  EXPECT_EQ(received_ready.donor_bap_address, 1U);
  EXPECT_EQ(received_ready.parent_bap_address, 1U);
  EXPECT_STREQ(received_ready.ifname, "oaibap0");

  ASSERT_TRUE(client.send_du_ready(1ULL, received_ready.bap_address, 0U));
  iab_ipc_du_ready_t du_ready{};
  ASSERT_TRUE(server.wait_du_ready(du_ready));
  EXPECT_EQ(du_ready.gnb_du_id, 1ULL);
  EXPECT_EQ(du_ready.du_bap_address, 2U);
  EXPECT_EQ(du_ready.status, 0U);

  constexpr uint32_t             kCount = 10000;
  std::atomic<uint32_t>          rx_count{0};
  std::atomic<uint32_t>          rx_corrupt{0};
  client.set_rx_pdu_callback([&](uint16_t            prior_hop,
                                 uint16_t            ingress_ch,
                                 uint16_t            next_hop,
                                 uint16_t            egress_ch,
                                 uint16_t            flags,
                                 span<const uint8_t> pdu) {
    (void)next_hop;
    (void)egress_ch;
    (void)flags;
    if (prior_hop != 1U || ingress_ch != 1U || pdu.size() != 64U) {
      rx_corrupt.fetch_add(1, std::memory_order_relaxed);
      return;
    }
    const uint32_t expected_idx = rx_count.load(std::memory_order_relaxed);
    uint32_t       got_idx      = 0;
    std::memcpy(&got_idx, pdu.data(), sizeof(got_idx));
    if (got_idx != expected_idx) {
      rx_corrupt.fetch_add(1, std::memory_order_relaxed);
    }
    rx_count.fetch_add(1, std::memory_order_release);
  });

  // 10,000 MT -> DU PDUs and 10,000 DU -> MT PDUs concurrently.
  const auto t0 = std::chrono::steady_clock::now();
  std::thread mt_prod([&]() {
    std::array<uint8_t, 64> pdu{};
    for (uint32_t i = 0; i < kCount; ++i) {
      std::memcpy(pdu.data(), &i, sizeof(i));
      while (!server.push_mt_to_du(1U, 3U, 1U, 2U, pdu)) {
        std::this_thread::yield();
      }
    }
  });
  std::thread mt_cons([&]() {
    std::vector<uint8_t> pdu;
    iab_shm_slot_t       meta{};
    for (uint32_t i = 0; i < kCount; ++i) {
      ASSERT_TRUE(server.pop_du_to_mt(pdu, meta, std::chrono::milliseconds(5000)));
      ASSERT_EQ(pdu.size(), 48U);
      uint32_t got = 0;
      std::memcpy(&got, pdu.data(), sizeof(got));
      EXPECT_EQ(got, i);
      EXPECT_EQ(meta.prior_hop_bap, 2U);
      EXPECT_EQ(meta.next_hop_bap, 1U);
      EXPECT_EQ(meta.egress_ch, 1U);
      EXPECT_NE((meta.flags & IAB_SHM_FLAG_PRE_ROUTED), 0U);
    }
  });

  std::array<uint8_t, 48> ul_pdu{};
  for (uint32_t i = 0; i < kCount; ++i) {
    std::memcpy(ul_pdu.data(), &i, sizeof(i));
    auto& du_to_mt = server.region()->du_to_mt;
    while ((du_to_mt.write_idx.load(std::memory_order_relaxed) - du_to_mt.read_idx.load(std::memory_order_acquire)) >=
           IAB_IPC_SHM_RING_CAP) {
      std::this_thread::yield();
    }
    ASSERT_TRUE(client.push_du_to_mt(2U, 1U, 0U, 1U, IAB_SHM_FLAG_PRE_ROUTED, ul_pdu));
  }

  mt_prod.join();
  mt_cons.join();

  const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(5000);
  while (rx_count.load(std::memory_order_acquire) < kCount && std::chrono::steady_clock::now() < deadline) {
    std::this_thread::sleep_for(std::chrono::milliseconds(1));
  }
  const auto elapsed_ms =
      std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count();

  EXPECT_EQ(rx_count.load(), kCount);
  EXPECT_EQ(rx_corrupt.load(), 0U);
  EXPECT_EQ(client.du_to_mt_dropped_full(), 0U);
  EXPECT_EQ(client.mt_to_du_dropped_full(), 0U);
  EXPECT_LT(elapsed_ms, 5000);

  client.stop();
}

TEST(du_iab_ipc_test, bh_rlf_and_control_msgs_drive_bap_and_callbacks)
{
  mock_iab_mt_ipc_server server;
  ASSERT_TRUE(server.start_listen());

  du_iab_ipc_client client(server.uds_path(), ocudulog::fetch_basic_logger("TEST"));
  iab_ipc_mt_ready_t mt_ready{};
  mt_ready.bap_address          = 2U;
  mt_ready.donor_bap_address    = 1U;
  mt_ready.parent_bap_address   = 1U;
  mt_ready.default_ul_path_id   = 0U;
  mt_ready.default_ul_bh_rlc_ch = 1U;
  mt_ready.has_ipv4             = 1U;
  mt_ready.f1c_ipv4_be          = htonl(0x0a35030aU);
  std::snprintf(mt_ready.ifname, sizeof(mt_ready.ifname), "oaibap0");

  std::thread server_thread([&]() { ASSERT_TRUE(server.accept_and_send_mt_ready(mt_ready)); });
  iab_ipc_mt_ready_t received_ready{};
  ASSERT_TRUE(client.connect_and_wait_mt_ready(
      std::chrono::milliseconds(5000), []() { return true; }, received_ready));
  server_thread.join();

  std::atomic<bool> timing_seen{false};
  std::atomic<bool> hsna_seen{false};

  std::vector<du_cell_config>   cells{config_helpers::make_default_du_cell_config()};
  du_manager_test_bench         bench(cells);
  du_procedure_metrics_collector proc_metrics{false};
  bench.params.ran.iab.role                 = du_iab_role::iab_du;
  bench.params.ran.iab.bap_address          = received_ready.bap_address;
  bench.params.ran.iab.donor_bap_address    = received_ready.donor_bap_address;
  bench.params.ran.iab.parent_bap_address   = received_ready.parent_bap_address;
  bench.params.ran.iab.default_ul_path_id   = received_ready.default_ul_path_id;
  bench.params.ran.iab.default_ul_bh_rlc_ch = received_ready.default_ul_bh_rlc_ch;
  bench.params.iab_ipc_client               = &client;

  auto ue_mng = std::make_unique<du_ue_manager>(
      bench.params, bench.mem_resources, bench.cell_res_alloc, bench.cell_mng, proc_metrics);
  du_iab_manager iab_mng(bench.params.ran.iab, *ue_mng, bench.logger, {}, /*auto_create_tun=*/false);
  iab_mng.set_timing_sync_handler([&](const iab_ipc_timing_sync_t& ts_rx) {
    EXPECT_EQ(ts_rx.t_delta_ns, -12500);
    EXPECT_EQ(ts_rx.sfn, 100U);
    timing_seen.store(true, std::memory_order_release);
  });
  iab_mng.set_hsna_update_handler([&](const sched_cell_iab_hsna_update& cfg_rx) {
    EXPECT_EQ(cfg_rx.period_slots, 10U);
    hsna_seen.store(true, std::memory_order_release);
  });

  bap_entity* bap = ue_mng->get_bap_entity();
  ASSERT_NE(bap, nullptr);

  // Control UDS messages: TIMING_SYNC, TDD_HSNA_CFG, BH_RLF_EVENT.
  iab_ipc_timing_sync_t ts{};
  ts.t_delta_ns = -12500;
  ts.sfn        = 100U;
  ASSERT_TRUE(server.send_ctrl_msg(IAB_IPC_MSG_TIMING_SYNC, &ts, sizeof(ts)));

  iab_ipc_tdd_hsna_cfg_t hsna{};
  hsna.period_slots = 10U;
  hsna.num_entries  = 10U;
  ASSERT_TRUE(server.send_ctrl_msg(IAB_IPC_MSG_TDD_HSNA_CFG, &hsna, sizeof(hsna)));

  iab_ipc_bh_rlf_event_t rlf{};
  rlf.parent_bap_address = 1U;
  rlf.state              = IAB_IPC_BH_RLF_DETECTED;
  ASSERT_TRUE(server.send_ctrl_msg(IAB_IPC_MSG_BH_RLF_EVENT, &rlf, sizeof(rlf)));

  for (int i = 0; i < 200; ++i) {
    bench.worker.run_pending_tasks();
    if (timing_seen.load(std::memory_order_acquire) && hsna_seen.load(std::memory_order_acquire) &&
        bap->get_bh_rlf_state(bap_address_t{1U}) == bap_bh_rlf_state_t::rlf_detected) {
      break;
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(5));
  }
  EXPECT_TRUE(timing_seen.load());
  EXPECT_TRUE(hsna_seen.load());
  EXPECT_EQ(bap->get_bh_rlf_state(bap_address_t{1U}), bap_bh_rlf_state_t::rlf_detected);

  rlf.state = IAB_IPC_BH_RLF_RECOVERING;
  ASSERT_TRUE(server.send_ctrl_msg(IAB_IPC_MSG_BH_RLF_EVENT, &rlf, sizeof(rlf)));
  for (int i = 0; i < 200; ++i) {
    bench.worker.run_pending_tasks();
    if (bap->get_bh_rlf_state(bap_address_t{1U}) == bap_bh_rlf_state_t::normal) {
      break;
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(5));
  }
  EXPECT_EQ(bap->get_bh_rlf_state(bap_address_t{1U}), bap_bh_rlf_state_t::normal);

  // UL BAP TX on non-child peer pushes into DU -> MT SHM ring.
  expected<byte_buffer> sdu = byte_buffer::create(std::array<uint8_t, 5>{0xde, 0xad, 0xbe, 0xef, 0x01});
  ASSERT_TRUE(sdu.has_value());
  EXPECT_EQ(bap->handle_tx_non_up_sdu(bap_non_up_traffic_type_t::f1ap_non_ue_associated, std::move(sdu.value())),
            bap_tx_status_t::ok);

  std::vector<uint8_t> popped;
  iab_shm_slot_t       meta{};
  ASSERT_TRUE(server.pop_du_to_mt(popped, meta, std::chrono::milliseconds(1000)));
  EXPECT_EQ(meta.prior_hop_bap, 2U);
  EXPECT_EQ(meta.next_hop_bap, 1U);
  EXPECT_EQ(meta.egress_ch, 1U);
  EXPECT_GT(popped.size(), BAP_DATA_HDR_LEN);

  iab_mng.stop();
  client.stop();
}

TEST(du_iab_ipc_test, aborts_promptly_when_keep_running_becomes_false_and_handles_disconnect)
{
  std::atomic<bool> keep_running{true};
  du_iab_ipc_client client("/tmp/nonexistent_iab_ipc_socket_999999.sock", ocudulog::fetch_basic_logger("TEST"));

  std::thread stopper([&]() {
    std::this_thread::sleep_for(std::chrono::milliseconds(80));
    keep_running.store(false, std::memory_order_release);
  });

  iab_ipc_mt_ready_t out{};
  const auto         t0 = std::chrono::steady_clock::now();
  EXPECT_FALSE(client.connect_and_wait_mt_ready(
      std::chrono::milliseconds(10000), [&]() { return keep_running.load(std::memory_order_acquire); }, out));
  const auto ms =
      std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count();
  stopper.join();
  EXPECT_LT(ms, 1000);

  // Peer disconnect resilience check.
  mock_iab_mt_ipc_server server;
  ASSERT_TRUE(server.start_listen());
  du_iab_ipc_client client2(server.uds_path(), ocudulog::fetch_basic_logger("TEST"));
  iab_ipc_mt_ready_t mt_ready{};
  mt_ready.bap_address = 2U;
  mt_ready.has_ipv4    = 1U;
  mt_ready.f1c_ipv4_be = htonl(0x0a35030aU);
  std::snprintf(mt_ready.ifname, sizeof(mt_ready.ifname), "oaibap0");
  std::thread server_thread([&]() { ASSERT_TRUE(server.accept_and_send_mt_ready(mt_ready)); });
  ASSERT_TRUE(client2.connect_and_wait_mt_ready(
      std::chrono::milliseconds(5000), []() { return true; }, out));
  server_thread.join();

  server.close_client_socket();
  for (int i = 0; i < 100 && client2.is_connected(); ++i) {
    std::this_thread::sleep_for(std::chrono::milliseconds(5));
  }
  EXPECT_FALSE(client2.is_connected());
  std::array<uint8_t, 4> dummy{1, 2, 3, 4};
  EXPECT_FALSE(client2.push_du_to_mt(2U, 1U, 0U, 1U, IAB_SHM_FLAG_PRE_ROUTED, dummy));
  client2.stop();
}

TEST(du_iab_ipc_test, parent_route_cfg_and_mt_update_round_trip)
{
  static_assert(sizeof(iab_ipc_parent_route_cfg_t) == 16, "iab_ipc_parent_route_cfg_t must be 16 bytes");

  mock_iab_mt_ipc_server server;
  ASSERT_TRUE(server.start_listen());

  du_iab_ipc_client client(server.uds_path(), ocudulog::fetch_basic_logger("TEST"));
  iab_ipc_mt_ready_t mt_ready{};
  mt_ready.bap_address          = 2U;
  mt_ready.donor_bap_address    = 1U;
  mt_ready.parent_bap_address   = 1U;
  mt_ready.default_ul_path_id   = 0U;
  mt_ready.default_ul_bh_rlc_ch = 1U;
  mt_ready.has_ipv4             = 1U;
  mt_ready.f1c_ipv4_be          = htonl(0x0a35030aU);
  mt_ready.f1u_ipv4_be          = htonl(0x0a35030aU);
  std::snprintf(mt_ready.ifname, sizeof(mt_ready.ifname), "oaibap0");

  std::thread server_thread([&]() { ASSERT_TRUE(server.accept_and_send_mt_ready(mt_ready)); });
  iab_ipc_mt_ready_t rx_ready{};
  ASSERT_TRUE(client.connect_and_wait_mt_ready(
      std::chrono::milliseconds(5000), []() { return true; }, rx_ready));
  server_thread.join();

  std::vector<du_cell_config>    cells{config_helpers::make_default_du_cell_config()};
  du_manager_test_bench          bench(cells);
  du_procedure_metrics_collector proc_metrics{false};
  bench.params.ran.iab.role                 = du_iab_role::iab_du;
  bench.params.ran.iab.bap_address          = 2U;
  bench.params.ran.iab.donor_bap_address    = 1U;
  bench.params.ran.iab.parent_bap_address   = 1U;
  bench.params.ran.iab.default_ul_path_id   = 0U;
  bench.params.ran.iab.default_ul_bh_rlc_ch = 1U;
  auto           ue_mng = std::make_unique<du_ue_manager>(
      bench.params, bench.mem_resources, bench.cell_res_alloc, bench.cell_mng, proc_metrics);
  du_iab_manager iab_mng(bench.params.ran.iab, *ue_mng, bench.logger, {}, false);
  ASSERT_TRUE(iab_mng.install_ipc_client(&client));

  // F1AP Proc 32 route update toward Donor-DU sends IAB_IPC_MSG_PARENT_ROUTE_CFG and updates BAP defaults.
  f1ap_bap_mapping_configuration_request cfg_req{};
  cfg_req.bh_routing_info_added_list.push_back(
      {.routing_id = {1U, 2U}, .next_hop_bap_address = 4U});
  const auto cfg_res = iab_mng.handle_bap_mapping_configuration(cfg_req);
  EXPECT_TRUE(cfg_res.success);

  iab_ipc_parent_route_cfg_t rx_route_cfg{};
  ASSERT_TRUE(server.wait_ctrl_msg(IAB_IPC_MSG_PARENT_ROUTE_CFG, rx_route_cfg));
  EXPECT_EQ(rx_route_cfg.parent_bap_address, 4U);
  EXPECT_EQ(rx_route_cfg.donor_bap_address, 1U);
  EXPECT_EQ(rx_route_cfg.default_ul_path_id, 2U);
  EXPECT_EQ(rx_route_cfg.default_ul_bh_rlc_ch, 1U);
  EXPECT_EQ(rx_route_cfg.replace_routes, 1U);

  bap_entity* bap = ue_mng->get_bap_entity();
  ASSERT_NE(bap, nullptr);
  EXPECT_EQ(bap->config().default_ul_next_hop, bap_address_t{4U});
  EXPECT_EQ(bap->config().default_ul_routing_id, (bap_routing_id_t{bap_address_t{1U}, bap_path_id_t{2U}}));

  // IAB_IPC_MSG_MT_UPDATE updates default UL parameters on BAP entity after handover/reestablishment.
  iab_ipc_mt_ready_t mt_upd = mt_ready;
  mt_upd.parent_bap_address   = 5U;
  mt_upd.default_ul_path_id   = 3U;
  mt_upd.default_ul_bh_rlc_ch = 2U;
  ASSERT_TRUE(server.send_ctrl_msg(IAB_IPC_MSG_MT_UPDATE, &mt_upd, sizeof(mt_upd)));

  for (int i = 0; i < 200; ++i) {
    bench.worker.run_pending_tasks();
    if (bap->config().default_ul_next_hop == bap_address_t{5U}) {
      break;
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(5));
  }
  EXPECT_EQ(bap->config().default_ul_next_hop, bap_address_t{5U});
  EXPECT_EQ(bap->config().default_ul_routing_id, (bap_routing_id_t{bap_address_t{1U}, bap_path_id_t{3U}}));
  EXPECT_EQ(bap->config().default_ul_bh_rlc_ch, bh_rlc_channel_id_t{2U});
  EXPECT_TRUE(bap->routing_table().has_route(bap_routing_id_t{bap_address_t{1U}, bap_path_id_t{3U}}));

  // Direct send_bap_route_cfg round-trip and du_iab_manager downstream child route forwarding.
  static_assert(sizeof(iab_ipc_bap_route_cfg_t) == 16, "iab_ipc_bap_route_cfg_t must be 16 bytes");

  iab_ipc_bap_route_cfg_t direct_cfg{};
  direct_cfg.bap_address          = 0x004U;
  direct_cfg.bap_path_id          = 1U;
  direct_cfg.next_hop_bap_address = 0x003U;
  direct_cfg.is_remove            = 0;
  ASSERT_TRUE(client.send_bap_route_cfg(direct_cfg));

  iab_ipc_bap_route_cfg_t rx_direct{};
  ASSERT_TRUE(server.wait_ctrl_msg(IAB_IPC_MSG_BAP_ROUTE_CFG, rx_direct));
  EXPECT_EQ(rx_direct.bap_address, 0x004U);
  EXPECT_EQ(rx_direct.bap_path_id, 1U);
  EXPECT_EQ(rx_direct.next_hop_bap_address, 0x003U);
  EXPECT_EQ(rx_direct.is_remove, 0U);

  // Proc 32 adding downstream child route (0x003, 0)->0x003 and self route (0x002, 0)->0x002 pushes ONLY 0x003.
  f1ap_bap_mapping_configuration_request dl_add_req{};
  dl_add_req.bh_routing_info_added_list.push_back({.routing_id = {2U, 0U}, .next_hop_bap_address = 2U});
  dl_add_req.bh_routing_info_added_list.push_back({.routing_id = {3U, 0U}, .next_hop_bap_address = 3U});
  EXPECT_TRUE(iab_mng.handle_bap_mapping_configuration(dl_add_req).success);

  iab_ipc_bap_route_cfg_t rx_add{};
  ASSERT_TRUE(server.wait_ctrl_msg(IAB_IPC_MSG_BAP_ROUTE_CFG, rx_add));
  EXPECT_EQ(rx_add.bap_address, 3U);
  EXPECT_EQ(rx_add.bap_path_id, 0U);
  EXPECT_EQ(rx_add.next_hop_bap_address, 3U);
  EXPECT_EQ(rx_add.is_remove, 0U);

  // Proc 32 removing downstream child route (0x003, 0) pushes is_remove=1 over UDS.
  f1ap_bap_mapping_configuration_request dl_rem_req{};
  dl_rem_req.bh_routing_info_removed_list.push_back({3U, 0U});
  EXPECT_TRUE(iab_mng.handle_bap_mapping_configuration(dl_rem_req).success);

  iab_ipc_bap_route_cfg_t rx_rem{};
  ASSERT_TRUE(server.wait_ctrl_msg(IAB_IPC_MSG_BAP_ROUTE_CFG, rx_rem));
  EXPECT_EQ(rx_rem.bap_address, 3U);
  EXPECT_EQ(rx_rem.bap_path_id, 0U);
  EXPECT_EQ(rx_rem.is_remove, 1U);

  iab_mng.stop();
  client.stop();
}

#include "ocudu/gateways/udp_network_gateway_factory.h"
#include "ocudu/support/executors/inline_task_executor.h"

TEST(du_iab_ipc_test, timing_sync_hsna_cfg_and_pre_bsr_trigger_round_trip)
{
  static_assert(sizeof(iab_ipc_timing_sync_t) == 24, "iab_ipc_timing_sync_t must be 24 bytes");
  static_assert(sizeof(iab_ipc_tdd_hsna_cfg_t) == 484, "iab_ipc_tdd_hsna_cfg_t must be 484 bytes");
  static_assert(sizeof(iab_ipc_pre_bsr_trigger_t) == 8, "iab_ipc_pre_bsr_trigger_t must be 8 bytes");

  mock_iab_mt_ipc_server server;
  ASSERT_TRUE(server.start_listen());

  du_iab_ipc_client client(server.uds_path(), ocudulog::fetch_basic_logger("TEST"));
  iab_ipc_mt_ready_t mt_ready{};
  mt_ready.bap_address = 2U;
  mt_ready.has_ipv4    = 1U;
  mt_ready.f1c_ipv4_be = htonl(0x0a35030aU);
  std::snprintf(mt_ready.ifname, sizeof(mt_ready.ifname), "oaibap0");

  std::thread server_thread([&]() {
    ASSERT_TRUE(server.accept_and_send_mt_ready(mt_ready));
    iab_ipc_du_ready_t du_ready{};
    EXPECT_TRUE(server.wait_du_ready(du_ready));
  });

  iab_ipc_mt_ready_t rx_ready{};
  ASSERT_TRUE(client.connect_and_wait_mt_ready(
      std::chrono::milliseconds(5000), []() { return true; }, rx_ready));
  ASSERT_TRUE(client.send_du_ready(1ULL, 2U, 0U));
  server_thread.join();

  std::vector<du_cell_config>    cells{config_helpers::make_default_du_cell_config()};
  du_manager_test_bench          bench(cells);
  du_procedure_metrics_collector proc_metrics{false};
  bench.params.ran.iab.role               = du_iab_role::iab_du;
  bench.params.ran.iab.bap_address        = 0x002U;
  bench.params.ran.iab.donor_bap_address  = 0x001U;
  bench.params.ran.iab.parent_bap_address = 0x001U;

  auto ue_mng = std::make_unique<du_ue_manager>(
      bench.params, bench.mem_resources, bench.cell_res_alloc, bench.cell_mng, proc_metrics);
  du_iab_manager iab_mng(bench.params.ran.iab, *ue_mng, bench.logger, {}, /*auto_create_tun=*/false);

  std::atomic<bool> got_timing{false};
  std::atomic<bool> got_hsna{false};
  iab_mng.set_timing_sync_handler([&](const iab_ipc_timing_sync_t& ts) {
    if (ts.t_delta_ns == 125000LL && ts.ta_ns == 2000U && ts.clock_offset_ppm_q8 == 64) {
      got_timing.store(true, std::memory_order_release);
    }
  });
  iab_mng.set_hsna_update_handler([&](const sched_cell_iab_hsna_update& upd) {
    if (upd.enabled && upd.period_slots == 20U && upd.slots.size() == 3U &&
        upd.slots[0].dl == iab_hsna_resource_type::hard && upd.slots[1].dl == iab_hsna_resource_type::soft &&
        upd.slots[2].dl == iab_hsna_resource_type::not_available) {
      got_hsna.store(true, std::memory_order_release);
    }
  });
  ASSERT_TRUE(iab_mng.install_ipc_client(&client));

  // Msg 3: TIMING_SYNC (MT -> DU).
  iab_ipc_timing_sync_t ts_msg{};
  ts_msg.t_delta_ns          = 125000LL;
  ts_msg.ta_ns               = 2000;
  ts_msg.sfn                 = 100U;
  ts_msg.slot                = 4U;
  ts_msg.clock_offset_ppm_q8 = 64;
  ASSERT_TRUE(server.send_ctrl_msg(IAB_IPC_MSG_TIMING_SYNC, &ts_msg, sizeof(ts_msg)));

  for (int i = 0; i < 200 && !got_timing.load(std::memory_order_acquire); ++i) {
    bench.worker.run_pending_tasks();
    std::this_thread::sleep_for(std::chrono::milliseconds(5));
  }
  EXPECT_TRUE(got_timing.load(std::memory_order_acquire));

  // Msg 4: TDD_HSNA_CFG (MT -> DU).
  iab_ipc_tdd_hsna_cfg_t hsna_msg{};
  hsna_msg.period_slots = 20U;
  hsna_msg.num_entries  = 3U;
  hsna_msg.dl_type[0]   = 0U; // Hard
  hsna_msg.dl_type[1]   = 1U; // Soft
  hsna_msg.dl_type[2]   = 2U; // N/A
  hsna_msg.ul_type[0]   = 0U;
  hsna_msg.ul_type[1]   = 1U;
  hsna_msg.ul_type[2]   = 2U;
  hsna_msg.flex_type[0] = 0U;
  hsna_msg.flex_type[1] = 1U;
  hsna_msg.flex_type[2] = 2U;
  ASSERT_TRUE(server.send_ctrl_msg(IAB_IPC_MSG_TDD_HSNA_CFG, &hsna_msg, sizeof(hsna_msg)));

  for (int i = 0; i < 200 && !got_hsna.load(std::memory_order_acquire); ++i) {
    bench.worker.run_pending_tasks();
    std::this_thread::sleep_for(std::chrono::milliseconds(5));
  }
  EXPECT_TRUE(got_hsna.load(std::memory_order_acquire));

  // Msg 5: PRE_BSR_TRIGGER (DU -> MT).
  ue_mng->handle_child_ul_bsr_trigger(/*lcg_id=*/3U, /*buffer_bytes=*/12000U, /*is_extended_lcg=*/false);
  iab_ipc_pre_bsr_trigger_t rx_bsr{};
  ASSERT_TRUE(server.wait_ctrl_msg(IAB_IPC_MSG_PRE_BSR_TRIGGER, rx_bsr));
  EXPECT_EQ(rx_bsr.lcg_id, 3U);
  EXPECT_EQ(rx_bsr.pending_bytes, 12000U);

  iab_mng.stop();
  client.stop();
}

TEST(du_iab_ipc_test, mt_update_tnl_ip_migration_and_udp_gateway_ext_bind_addr)
{
  mock_iab_mt_ipc_server server;
  ASSERT_TRUE(server.start_listen());

  du_iab_ipc_client client(server.uds_path(), ocudulog::fetch_basic_logger("TEST"));
  iab_ipc_mt_ready_t mt_ready{};
  mt_ready.bap_address = 2U;
  mt_ready.has_ipv4    = 1U;
  mt_ready.f1c_ipv4_be = htonl(0x0a35030aU); // 10.53.3.10
  mt_ready.f1u_ipv4_be = htonl(0x0a35030aU);
  std::snprintf(mt_ready.ifname, sizeof(mt_ready.ifname), "oaibap0");

  std::thread server_thread([&]() {
    ASSERT_TRUE(server.accept_and_send_mt_ready(mt_ready));
    iab_ipc_du_ready_t du_ready{};
    EXPECT_TRUE(server.wait_du_ready(du_ready));
  });

  iab_ipc_mt_ready_t rx_ready{};
  ASSERT_TRUE(client.connect_and_wait_mt_ready(
      std::chrono::milliseconds(5000), []() { return true; }, rx_ready));
  ASSERT_TRUE(client.send_du_ready(1ULL, 2U, 0U));
  server_thread.join();

  std::vector<du_cell_config>    cells{config_helpers::make_default_du_cell_config()};
  du_manager_test_bench          bench(cells);
  du_procedure_metrics_collector proc_metrics{false};
  bench.params.ran.iab.role               = du_iab_role::miab_du;
  bench.params.ran.iab.bap_address        = 0x002U;
  bench.params.ran.iab.donor_bap_address  = 0x001U;
  bench.params.ran.iab.parent_bap_address = 0x001U;

  auto ue_mng = std::make_unique<du_ue_manager>(
      bench.params, bench.mem_resources, bench.cell_res_alloc, bench.cell_mng, proc_metrics);
  du_iab_manager iab_mng(bench.params.ran.iab, *ue_mng, bench.logger, {}, /*auto_create_tun=*/false);

  // Create real UDP network gateway bound to 0.0.0.0:0 with ext_bind_addr=10.53.3.10.
  struct dummy_notifier final : public network_gateway_data_notifier_with_src_addr {
    void on_new_pdu(byte_buffer pdu, const sockaddr_storage& src_addr) override {}
  } gw_notifier;
  inline_task_executor         inline_exec;
  udp_network_gateway_config   gw_cfg{};
  gw_cfg.if_name       = "f1u-test";
  gw_cfg.bind_address  = "0.0.0.0";
  gw_cfg.bind_port     = 0;
  gw_cfg.ext_bind_addr = "10.53.3.10";
  auto gw = create_udp_network_gateway({gw_cfg, gw_notifier, inline_exec, inline_exec});
  ASSERT_NE(gw, nullptr);
  ASSERT_TRUE(gw->create_and_bind());
  std::string initial_ip;
  ASSERT_TRUE(gw->get_bind_address(initial_ip));
  EXPECT_EQ(initial_ip, "10.53.3.10");

  std::atomic<bool> migrated{false};
  std::string       migrated_f1c;
  std::string       migrated_f1u;
  iab_mng.set_tnl_ip_migration_handler([&](const std::string& new_f1c_ip, const std::string& new_f1u_ip) {
    migrated_f1c = new_f1c_ip;
    migrated_f1u = new_f1u_ip;
    if (!new_f1u_ip.empty()) {
      gw->update_ext_bind_addr(new_f1u_ip);
    }
    migrated.store(true, std::memory_order_release);
  });
  ASSERT_TRUE(iab_mng.install_ipc_client(&client));

  iab_ipc_mt_ready_t mt_upd = mt_ready;
  mt_upd.f1c_ipv4_be        = htonl(0x0a35040aU); // 10.53.4.10
  mt_upd.f1u_ipv4_be        = htonl(0x0a35040aU);
  ASSERT_TRUE(server.send_ctrl_msg(IAB_IPC_MSG_MT_UPDATE, &mt_upd, sizeof(mt_upd)));

  for (int i = 0; i < 200 && !migrated.load(std::memory_order_acquire); ++i) {
    bench.worker.run_pending_tasks();
    std::this_thread::sleep_for(std::chrono::milliseconds(5));
  }
  EXPECT_TRUE(migrated.load(std::memory_order_acquire));
  EXPECT_EQ(migrated_f1c, "10.53.4.10");
  EXPECT_EQ(migrated_f1u, "10.53.4.10");

  std::string updated_ip;
  ASSERT_TRUE(gw->get_bind_address(updated_ip));
  EXPECT_EQ(updated_ip, "10.53.4.10");

  gw->stop();
  iab_mng.stop();
  client.stop();
}

TEST(du_iab_ipc_test, concurrent_mpsc_du_to_mt_latency_and_graceful_rt_fallback)
{
  mock_iab_mt_ipc_server server;
  ASSERT_TRUE(server.start_listen());

  du_iab_ipc_client client(server.uds_path(), ocudulog::fetch_basic_logger("TEST"));
  // Graceful EPERM/RT handling: must never crash or abort even without CAP_SYS_NICE.
  client.set_rt_params(80, 0);

  iab_ipc_mt_ready_t mt_ready{};
  mt_ready.bap_address          = 2U;
  mt_ready.donor_bap_address    = 1U;
  mt_ready.parent_bap_address   = 1U;
  mt_ready.default_ul_path_id   = 0U;
  mt_ready.default_ul_bh_rlc_ch = 1U;
  mt_ready.has_ipv4             = 1U;
  mt_ready.f1c_ipv4_be          = htonl(0x0a35030aU);
  std::snprintf(mt_ready.ifname, sizeof(mt_ready.ifname), "oaibap0");

  std::thread server_thread([&]() { ASSERT_TRUE(server.accept_and_send_mt_ready(mt_ready)); });
  iab_ipc_mt_ready_t received{};
  ASSERT_TRUE(client.connect_and_wait_mt_ready(
      std::chrono::milliseconds(5000), []() { return true; }, received));
  server_thread.join();

  constexpr uint32_t nof_threads     = 4U;
  constexpr uint32_t per_thread_pdus = 2500U;
  constexpr uint32_t total_pdus      = nof_threads * per_thread_pdus;

  std::atomic<uint32_t> rx_total{0};
  std::atomic<uint32_t> bad_payloads{0};
  std::atomic<uint32_t> nonzero_ts{0};
  std::vector<uint8_t>  seen(total_pdus, 0);

  std::thread consumer([&]() {
    std::vector<uint8_t> pdu;
    iab_shm_slot_t       meta{};
    for (uint32_t i = 0; i < total_pdus; ++i) {
      ASSERT_TRUE(server.pop_du_to_mt(pdu, meta, std::chrono::milliseconds(5000)));
      if (pdu.size() != 32U) {
        bad_payloads.fetch_add(1, std::memory_order_relaxed);
        continue;
      }
      uint64_t ts_ns = 0;
      std::memcpy(&ts_ns, meta.hdr_pad, sizeof(ts_ns));
      if (ts_ns > 0) {
        nonzero_ts.fetch_add(1, std::memory_order_relaxed);
      }
      uint32_t id = 0;
      std::memcpy(&id, pdu.data(), sizeof(id));
      if (id < total_pdus) {
        seen[id] += 1;
      } else {
        bad_payloads.fetch_add(1, std::memory_order_relaxed);
      }
      rx_total.fetch_add(1, std::memory_order_relaxed);
    }
  });

  std::vector<std::thread> producers;
  producers.reserve(nof_threads);
  for (uint32_t t = 0; t < nof_threads; ++t) {
    producers.emplace_back([&, t]() {
      std::array<uint8_t, 32> pdu{};
      for (uint32_t j = 0; j < per_thread_pdus; ++j) {
        const uint32_t id = t * per_thread_pdus + j;
        std::memcpy(pdu.data(), &id, sizeof(id));
        while (!client.push_du_to_mt(2U, 1U, 0U, 1U, IAB_SHM_FLAG_PRE_ROUTED, pdu)) {
          std::this_thread::yield();
        }
      }
    });
  }

  for (auto& th : producers) {
    th.join();
  }
  consumer.join();

  EXPECT_EQ(rx_total.load(), total_pdus);
  EXPECT_EQ(bad_payloads.load(), 0U);
  EXPECT_EQ(nonzero_ts.load(), total_pdus);
  for (uint32_t id = 0; id < total_pdus; ++id) {
    EXPECT_EQ(seen[id], 1U) << "Mismatch at id=" << id;
  }
  EXPECT_EQ(client.du_to_mt_latency_histogram().count.load(), total_pdus);

  client.stop();
}

TEST(du_iab_ipc_test, mpsc_ring_full_backpressure_and_drain_recovery)
{
  mock_iab_mt_ipc_server server;
  ASSERT_TRUE(server.start_listen());

  du_iab_ipc_client  client(server.uds_path(), ocudulog::fetch_basic_logger("TEST"));
  iab_ipc_mt_ready_t mt_ready{};
  mt_ready.bap_address        = 2U;
  mt_ready.donor_bap_address  = 1U;
  mt_ready.parent_bap_address = 1U;
  std::snprintf(mt_ready.ifname, sizeof(mt_ready.ifname), "oaibap0");

  std::thread server_thread([&]() { ASSERT_TRUE(server.accept_and_send_mt_ready(mt_ready)); });
  iab_ipc_mt_ready_t received{};
  ASSERT_TRUE(client.connect_and_wait_mt_ready(
      std::chrono::milliseconds(5000), []() { return true; }, received));
  server_thread.join();

  std::array<uint8_t, 24> pdu{};
  // Fill ring completely without consuming; extra pushes must cleanly fail without underflow.
  for (uint32_t i = 0; i < IAB_IPC_SHM_RING_CAP; ++i) {
    ASSERT_TRUE(client.push_du_to_mt(2U, 1U, 0U, 1U, 0U, pdu)) << "Failed at slot=" << i;
  }
  EXPECT_FALSE(client.push_du_to_mt(2U, 1U, 0U, 1U, 0U, pdu));
  EXPECT_EQ(server.region()->du_to_mt.dropped_full.load(), 1ULL);

  // Drain all slots while producers race concurrently (exercises claim < r retry path).
  std::atomic<uint32_t> rx_count{0};
  std::thread           consumer([&]() {
    std::vector<uint8_t> rx_pdu;
    iab_shm_slot_t       meta{};
    for (uint32_t i = 0; i < IAB_IPC_SHM_RING_CAP + 512U; ++i) {
      ASSERT_TRUE(server.pop_du_to_mt(rx_pdu, meta, std::chrono::milliseconds(5000)));
      rx_count.fetch_add(1, std::memory_order_relaxed);
    }
  });

  std::vector<std::thread> producers;
  for (int t = 0; t < 4; ++t) {
    producers.emplace_back([&]() {
      for (int k = 0; k < 128; ++k) {
        while (!client.push_du_to_mt(2U, 1U, 0U, 1U, 0U, pdu)) {
          std::this_thread::yield();
        }
      }
    });
  }
  for (auto& th : producers) {
    th.join();
  }
  consumer.join();

  EXPECT_EQ(rx_count.load(), IAB_IPC_SHM_RING_CAP + 512U);
  client.stop();
}

TEST(du_iab_ipc_test, scg_status_abi_16bytes_and_uds_delivery)
{
  // Strict ABI lock: existing structs MUST keep fixed sizes, and iab_ipc_scg_status_t MUST be exactly 16 bytes.
  EXPECT_EQ(IAB_IPC_MSG_SCG_STATUS, 10U);
  EXPECT_EQ(sizeof(iab_ipc_hdr_t), 16U);
  EXPECT_EQ(sizeof(iab_ipc_scg_status_t), 16U);

  mock_iab_mt_ipc_server server;
  ASSERT_TRUE(server.start_listen());

  du_iab_ipc_client client(server.uds_path(), ocudulog::fetch_basic_logger("TEST"));

  std::mutex             mtx;
  std::condition_variable cv;
  std::optional<iab_ipc_scg_status_t> got_scg;
  client.set_scg_status_callback([&](const iab_ipc_scg_status_t& scg) {
    {
      std::lock_guard<std::mutex> lk(mtx);
      got_scg = scg;
    }
    cv.notify_all();
  });

  iab_ipc_mt_ready_t mt_ready{};
  mt_ready.bap_address        = 2U;
  mt_ready.donor_bap_address  = 1U;
  mt_ready.parent_bap_address = 1U;
  mt_ready.default_ul_bh_rlc_ch = 1U;
  mt_ready.has_ipv4           = 1U;
  mt_ready.f1c_ipv4_be        = htonl(0x0a35030aU);
  mt_ready.f1u_ipv4_be        = htonl(0x0a35030aU);
  std::thread srv_t([&]() { ASSERT_TRUE(server.accept_and_send_mt_ready(mt_ready)); });

  iab_ipc_mt_ready_t rx_ready{};
  ASSERT_TRUE(client.connect_and_wait_mt_ready(
      std::chrono::milliseconds(5000), []() { return true; }, rx_ready));
  srv_t.join();
  ASSERT_TRUE(client.send_du_ready(1ULL, rx_ready.bap_address, 0U));
  iab_ipc_du_ready_t du_ready{};
  ASSERT_TRUE(server.wait_du_ready(du_ready));

  iab_ipc_scg_status_t sent{};
  sent.active                 = 1U;
  sent.link_up                = 1U;
  sent.scg_parent_bap_address = 0x00aU;
  sent.scg_donor_bap_address  = 0x00aU;
  sent.scg_f1c_ipv4_be        = htonl(0x0a35040aU); // 10.53.4.10
  sent.scg_f1u_ipv4_be        = htonl(0x0a35040aU);
  ASSERT_TRUE(server.send_ctrl_msg(IAB_IPC_MSG_SCG_STATUS, &sent, sizeof(sent)));

  {
    std::unique_lock<std::mutex> lk(mtx);
    ASSERT_TRUE(cv.wait_for(lk, std::chrono::milliseconds(2000), [&]() { return got_scg.has_value(); }));
  }
  EXPECT_EQ(got_scg->active, 1U);
  EXPECT_EQ(got_scg->link_up, 1U);
  EXPECT_EQ(got_scg->scg_parent_bap_address, 0x00aU);
  EXPECT_EQ(got_scg->scg_donor_bap_address, 0x00aU);
  EXPECT_EQ(ntohl(got_scg->scg_f1c_ipv4_be), 0x0a35040aU);
  EXPECT_EQ(ntohl(got_scg->scg_f1u_ipv4_be), 0x0a35040aU);

  client.stop();
}
