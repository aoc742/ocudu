// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#include "du_iab_ipc_client.h"
#include <algorithm>
#include <array>
#include <cerrno>
#include <cstring>
#include <ctime>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <sched.h>
#include <sys/eventfd.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

namespace ocudu {
namespace odu {

namespace {

bool should_keep_running(const std::function<bool()>& keep_running)
{
  return !keep_running || keep_running();
}

void close_if_valid(int& fd)
{
  if (fd >= 0) {
    ::close(fd);
    fd = -1;
  }
}

void set_nonblocking(int fd)
{
  if (fd < 0) {
    return;
  }
  const int flags = ::fcntl(fd, F_GETFL, 0);
  if (flags >= 0) {
    ::fcntl(fd, F_SETFL, flags | O_NONBLOCK);
  }
}

void drain_eventfd(int fd)
{
  if (fd < 0) {
    return;
  }
  uint64_t val = 0;
  while (::read(fd, &val, sizeof(val)) == static_cast<ssize_t>(sizeof(val))) {
  }
}

uint64_t now_monotonic_ns() noexcept
{
  timespec ts{};
  ::clock_gettime(CLOCK_MONOTONIC, &ts);
  return static_cast<uint64_t>(ts.tv_sec) * 1000000000ULL + static_cast<uint64_t>(ts.tv_nsec);
}

void apply_rt_scheduling_graceful(int                     rt_priority,
                                  int                     cpu_affinity,
                                  ocudulog::basic_logger& logger,
                                  std::atomic<bool>&      warned_once)
{
  if (cpu_affinity >= 0) {
    cpu_set_t cpuset{};
    CPU_ZERO(&cpuset);
    CPU_SET(static_cast<unsigned>(cpu_affinity), &cpuset);
    const int rc = ::pthread_setaffinity_np(::pthread_self(), sizeof(cpuset), &cpuset);
    if (rc != 0 && !warned_once.exchange(true, std::memory_order_relaxed)) {
      logger.warning("IAB IPC: pthread_setaffinity_np(core={}) failed ({}), continuing unpinned",
                     cpu_affinity,
                     std::strerror(rc));
    }
  }
  if (rt_priority > 0) {
    sched_param sp{};
    sp.sched_priority = rt_priority;
    const int rc      = ::pthread_setschedparam(::pthread_self(), SCHED_FIFO, &sp);
    if (rc != 0 && !warned_once.exchange(true, std::memory_order_relaxed)) {
      logger.warning("IAB IPC: SCHED_FIFO(prio={}) unavailable ({}), degrading gracefully to SCHED_OTHER",
                     rt_priority,
                     std::strerror(rc));
    }
  }
}

} // namespace

du_iab_ipc_client::du_iab_ipc_client(std::string uds_path, ocudulog::basic_logger& logger) :
  uds_path_(std::move(uds_path)), logger_(logger)
{
}

du_iab_ipc_client::~du_iab_ipc_client()
{
  stop();
}

bool du_iab_ipc_client::connect_and_wait_mt_ready(std::chrono::milliseconds    timeout,
                                                  const std::function<bool()>& keep_running,
                                                  iab_ipc_mt_ready_t&          out_ready)
{
  stop();

  if (uds_path_.empty() || uds_path_.size() >= sizeof(sockaddr_un::sun_path)) {
    logger_.error("IAB IPC: invalid UDS path '{}' (len={})", uds_path_, uds_path_.size());
    return false;
  }

  sockaddr_un addr{};
  addr.sun_family = AF_UNIX;
  std::memcpy(addr.sun_path, uds_path_.data(), uds_path_.size());
  addr.sun_path[uds_path_.size()] = '\0';

  const auto deadline = std::chrono::steady_clock::now() + timeout;

  while (should_keep_running(keep_running)) {
    const int fd = ::socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    if (fd < 0) {
      logger_.error("IAB IPC: failed to create AF_UNIX SOCK_SEQPACKET socket: {}", std::strerror(errno));
      return false;
    }

    if (::connect(fd, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)) == 0) {
      uds_fd_ = fd;
      break;
    }

    const int err = errno;
    ::close(fd);

    if (std::chrono::steady_clock::now() >= deadline) {
      logger_.error("IAB IPC: timed out connecting to '{}': {}", uds_path_, std::strerror(err));
      return false;
    }

    std::this_thread::sleep_for(std::chrono::milliseconds(50));
  }

  if (uds_fd_ < 0 || !should_keep_running(keep_running)) {
    detach_and_close_fds();
    return false;
  }

  // Wait for IAB_IPC_MSG_MT_READY + SCM_RIGHTS [mt_to_du_efd, du_to_mt_efd].
  std::array<uint8_t, sizeof(iab_ipc_hdr_t) + 1024> rx_buf{};
  std::array<uint8_t, CMSG_SPACE(sizeof(int) * 2)>  cmsg_buf{};

  while (should_keep_running(keep_running)) {
    const auto now = std::chrono::steady_clock::now();
    if (now >= deadline) {
      logger_.error("IAB IPC: timed out waiting for MT_READY on '{}'", uds_path_);
      detach_and_close_fds();
      return false;
    }

    const auto remaining_ms =
        std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count();
    const int poll_ms = static_cast<int>(std::min<int64_t>(100, std::max<int64_t>(1, remaining_ms)));

    pollfd pfd{};
    pfd.fd     = uds_fd_;
    pfd.events = POLLIN;
    const int rc = ::poll(&pfd, 1, poll_ms);
    if (rc < 0) {
      if (errno == EINTR) {
        continue;
      }
      logger_.error("IAB IPC: poll failed while waiting for MT_READY: {}", std::strerror(errno));
      detach_and_close_fds();
      return false;
    }
    if (rc == 0) {
      continue;
    }
    if ((pfd.revents & (POLLERR | POLLHUP | POLLNVAL)) != 0 && (pfd.revents & POLLIN) == 0) {
      logger_.error("IAB IPC: control socket closed before MT_READY arrived");
      detach_and_close_fds();
      return false;
    }

    iovec iov{};
    iov.iov_base = rx_buf.data();
    iov.iov_len  = rx_buf.size();

    cmsg_buf.fill(0);
    msghdr msg{};
    msg.msg_iov        = &iov;
    msg.msg_iovlen     = 1;
    msg.msg_control    = cmsg_buf.data();
    msg.msg_controllen = cmsg_buf.size();

    const ssize_t n = ::recvmsg(uds_fd_, &msg, MSG_CMSG_CLOEXEC);
    if (n <= 0) {
      if (n < 0 && errno == EINTR) {
        continue;
      }
      logger_.error("IAB IPC: recvmsg failed while waiting for MT_READY: {}",
                    n == 0 ? "EOF" : std::strerror(errno));
      detach_and_close_fds();
      return false;
    }

    // Extract any received FDs immediately so we never leak them even on validation errors.
    for (cmsghdr* cmsg = CMSG_FIRSTHDR(&msg); cmsg != nullptr; cmsg = CMSG_NXTHDR(&msg, cmsg)) {
      if (cmsg->cmsg_level == SOL_SOCKET && cmsg->cmsg_type == SCM_RIGHTS) {
        const size_t data_len = cmsg->cmsg_len - CMSG_LEN(0);
        const size_t nfds     = data_len / sizeof(int);
        std::array<int, 4> fds{};
        const size_t       copy_nfds = std::min(nfds, fds.size());
        std::memcpy(fds.data(), CMSG_DATA(cmsg), copy_nfds * sizeof(int));
        for (size_t i = 0; i < copy_nfds; ++i) {
          if (i == 0 && mt_to_du_efd_ < 0) {
            mt_to_du_efd_ = fds[i];
          } else if (i == 1 && du_to_mt_efd_ < 0) {
            du_to_mt_efd_ = fds[i];
          } else if (fds[i] >= 0) {
            ::close(fds[i]);
          }
        }
      }
    }

    if (static_cast<size_t>(n) < sizeof(iab_ipc_hdr_t)) {
      logger_.warning("IAB IPC: ignoring undersized packet ({} bytes) before MT_READY", n);
      close_if_valid(mt_to_du_efd_);
      close_if_valid(du_to_mt_efd_);
      continue;
    }

    iab_ipc_hdr_t hdr{};
    std::memcpy(&hdr, rx_buf.data(), sizeof(hdr));
    if (hdr.magic != IAB_IPC_MAGIC || hdr.version != IAB_IPC_VERSION ||
        static_cast<size_t>(n) < sizeof(iab_ipc_hdr_t) + hdr.payload_len) {
      logger_.warning("IAB IPC: invalid header before MT_READY (magic=0x{:x}, ver={}, len={})",
                      hdr.magic,
                      hdr.version,
                      hdr.payload_len);
      close_if_valid(mt_to_du_efd_);
      close_if_valid(du_to_mt_efd_);
      continue;
    }

    if (hdr.msg_type != IAB_IPC_MSG_MT_READY) {
      logger_.debug("IAB IPC: ignoring msg_type={} while waiting for MT_READY", hdr.msg_type);
      close_if_valid(mt_to_du_efd_);
      close_if_valid(du_to_mt_efd_);
      continue;
    }

    if (hdr.payload_len != sizeof(iab_ipc_mt_ready_t)) {
      logger_.error("IAB IPC: MT_READY payload_len={} != {}", hdr.payload_len, sizeof(iab_ipc_mt_ready_t));
      detach_and_close_fds();
      return false;
    }

    std::memcpy(&out_ready, rx_buf.data() + sizeof(iab_ipc_hdr_t), sizeof(out_ready));
    {
      std::lock_guard<std::mutex> lock(cb_mutex_);
      last_mt_ready_ = out_ready;
    }
    break;
  }

  if (!should_keep_running(keep_running)) {
    detach_and_close_fds();
    return false;
  }

  // Validate MT_READY fields and ancillary eventfds.
  if (mt_to_du_efd_ < 0 || du_to_mt_efd_ < 0) {
    logger_.error("IAB IPC: MT_READY missing eventfds (mt_to_du={}, du_to_mt={})", mt_to_du_efd_, du_to_mt_efd_);
    detach_and_close_fds();
    return false;
  }
  set_nonblocking(mt_to_du_efd_);
  set_nonblocking(du_to_mt_efd_);

  if (out_ready.bap_address == 0 || out_ready.bap_address > 1023) {
    logger_.error("IAB IPC: MT_READY invalid bap_address={}", out_ready.bap_address);
    detach_and_close_fds();
    return false;
  }
  if (::strnlen(out_ready.ifname, sizeof(out_ready.ifname)) >= sizeof(out_ready.ifname) ||
      ::strnlen(out_ready.shm_name, sizeof(out_ready.shm_name)) >= sizeof(out_ready.shm_name) ||
      out_ready.shm_name[0] != '/') {
    logger_.error("IAB IPC: MT_READY malformed ifname/shm_name");
    detach_and_close_fds();
    return false;
  }

  // Attach POSIX SHM segment.
  shm_fd_ = ::shm_open(out_ready.shm_name, O_RDWR | O_CLOEXEC, 0660);
  if (shm_fd_ < 0) {
    logger_.error("IAB IPC: shm_open('{}') failed: {}", out_ready.shm_name, std::strerror(errno));
    detach_and_close_fds();
    return false;
  }

  struct stat st {};
  if (::fstat(shm_fd_, &st) != 0 || static_cast<size_t>(st.st_size) < sizeof(iab_shm_region_t)) {
    logger_.error("IAB IPC: SHM '{}' size too small ({} < {})",
                  out_ready.shm_name,
                  st.st_size,
                  sizeof(iab_shm_region_t));
    detach_and_close_fds();
    return false;
  }

  void* mapped = ::mmap(nullptr, sizeof(iab_shm_region_t), PROT_READ | PROT_WRITE, MAP_SHARED, shm_fd_, 0);
  if (mapped == MAP_FAILED) {
    logger_.error("IAB IPC: mmap('{}') failed: {}", out_ready.shm_name, std::strerror(errno));
    detach_and_close_fds();
    return false;
  }
  shm_region_ = static_cast<iab_shm_region_t*>(mapped);

  const uint32_t magic = shm_region_->magic.load(std::memory_order_acquire);
  if (magic != IAB_IPC_MAGIC || shm_region_->version != IAB_IPC_VERSION ||
      shm_region_->ring_capacity != IAB_IPC_SHM_RING_CAP || shm_region_->slot_stride != sizeof(iab_shm_slot_t)) {
    logger_.error("IAB IPC: SHM header mismatch (magic=0x{:x}, ver={}, cap={}, stride={})",
                  magic,
                  shm_region_->version,
                  shm_region_->ring_capacity,
                  shm_region_->slot_stride);
    detach_and_close_fds();
    return false;
  }

  stop_efd_ = ::eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
  wake_efd_ = ::eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
  if (stop_efd_ < 0 || wake_efd_ < 0) {
    logger_.error("IAB IPC: failed to create control eventfds: {}", std::strerror(errno));
    detach_and_close_fds();
    return false;
  }

  set_nonblocking(uds_fd_);

  claim_idx_.store(shm_region_->du_to_mt.write_idx.load(std::memory_order_acquire), std::memory_order_release);
  for (auto& flag : slot_committed_) {
    flag.store(0, std::memory_order_relaxed);
  }
  commit_lock_.clear(std::memory_order_release);

  shm_attached_.store(true, std::memory_order_release);
  running_.store(true, std::memory_order_release);
  rx_thread_ = std::thread(&du_iab_ipc_client::rx_loop, this);

  logger_.info("IAB IPC: attached SHM '{}' (bap=0x{:03x}, donor=0x{:03x}, parent=0x{:03x}, if={})",
               out_ready.shm_name,
               out_ready.bap_address,
               out_ready.donor_bap_address,
               out_ready.parent_bap_address,
               out_ready.ifname);
  return true;
}

bool du_iab_ipc_client::send_uds_msg(uint16_t msg_type, const void* payload, uint32_t payload_len)
{
  std::lock_guard<std::mutex> lock(uds_tx_mutex_);
  if (uds_fd_ < 0) {
    return false;
  }
  if (payload_len > 1024) {
    return false;
  }

  iab_ipc_hdr_t hdr{};
  hdr.magic       = IAB_IPC_MAGIC;
  hdr.version     = IAB_IPC_VERSION;
  hdr.msg_type    = msg_type;
  hdr.seq         = tx_seq_.fetch_add(1, std::memory_order_relaxed);
  hdr.payload_len = payload_len;

  std::array<iovec, 2> iovs{};
  iovs[0].iov_base = &hdr;
  iovs[0].iov_len  = sizeof(hdr);
  size_t iovcnt    = 1;
  if (payload != nullptr && payload_len > 0) {
    iovs[1].iov_base = const_cast<void*>(payload);
    iovs[1].iov_len  = payload_len;
    iovcnt           = 2;
  }

  msghdr msg{};
  msg.msg_iov    = iovs.data();
  msg.msg_iovlen = iovcnt;

  const ssize_t sent     = ::sendmsg(uds_fd_, &msg, MSG_NOSIGNAL);
  const size_t  expected = sizeof(hdr) + payload_len;
  if (sent != static_cast<ssize_t>(expected)) {
    logger_.warning("IAB IPC: sendmsg(type={}) failed (sent={}, errno={})", msg_type, sent, std::strerror(errno));
    return false;
  }
  return true;
}

bool du_iab_ipc_client::send_du_ready(uint64_t gnb_du_id, uint16_t du_bap_address, uint16_t status)
{
  iab_ipc_du_ready_t payload{};
  payload.gnb_du_id      = gnb_du_id;
  payload.du_bap_address = du_bap_address;
  payload.status         = status;
  return send_uds_msg(IAB_IPC_MSG_DU_READY, &payload, sizeof(payload));
}

bool du_iab_ipc_client::send_pre_bsr_trigger(const iab_ipc_pre_bsr_trigger_t& trigger)
{
  return send_uds_msg(IAB_IPC_MSG_PRE_BSR_TRIGGER, &trigger, sizeof(trigger));
}

bool du_iab_ipc_client::send_parent_route_cfg(const iab_ipc_parent_route_cfg_t& cfg)
{
  return send_uds_msg(IAB_IPC_MSG_PARENT_ROUTE_CFG, &cfg, sizeof(cfg));
}

bool du_iab_ipc_client::send_bap_route_cfg(const iab_ipc_bap_route_cfg_t& cfg)
{
  return send_uds_msg(IAB_IPC_MSG_BAP_ROUTE_CFG, &cfg, sizeof(cfg));
}

bool du_iab_ipc_client::push_du_to_mt(uint16_t            prior_hop,
                                      uint16_t            next_hop,
                                      uint16_t            ingress_ch,
                                      uint16_t            egress_ch,
                                      uint16_t            flags,
                                      span<const uint8_t> pdu)
{
  if (pdu.empty() || pdu.size() > IAB_IPC_MAX_PDU_BYTES) {
    return false;
  }
  if (!shm_attached_.load(std::memory_order_acquire)) {
    return false;
  }

  active_pushers_.fetch_add(1, std::memory_order_acq_rel);
  if (!shm_attached_.load(std::memory_order_acquire) || shm_region_ == nullptr || du_to_mt_efd_ < 0) {
    active_pushers_.fetch_sub(1, std::memory_order_release);
    return false;
  }

  auto& ring = shm_region_->du_to_mt;

  // Lock-free MPSC reservation via atomic claim_idx_ CAS loop bounded by read_idx.
  uint64_t claim = 0;
  for (;;) {
    claim            = claim_idx_.load(std::memory_order_acquire);
    const uint64_t r = ring.read_idx.load(std::memory_order_acquire);
    if (claim < r) {
      // Consumer drained past our stale claim snapshot; retry with a fresh claim_idx_.
      continue;
    }
    if ((claim - r) >= IAB_IPC_SHM_RING_CAP) {
      ring.dropped_full.fetch_add(1, std::memory_order_relaxed);
      active_pushers_.fetch_sub(1, std::memory_order_release);
      return false;
    }
    if (claim_idx_.compare_exchange_weak(claim, claim + 1, std::memory_order_acq_rel, std::memory_order_relaxed)) {
      break;
    }
  }

  const size_t    slot_idx = static_cast<size_t>(claim & (IAB_IPC_SHM_RING_CAP - 1u));
  iab_shm_slot_t& slot     = ring.slots[slot_idx];
  slot.prior_hop_bap       = prior_hop;
  slot.next_hop_bap        = next_hop;
  slot.ingress_ch          = ingress_ch;
  slot.egress_ch           = egress_ch;
  slot.pdu_len             = static_cast<uint16_t>(pdu.size());
  slot.flags               = flags;
  slot.reserved0           = 0;
  const uint64_t tx_ns     = now_monotonic_ns();
  std::memcpy(slot.hdr_pad, &tx_ns, sizeof(tx_ns));
  std::memcpy(slot.data, pdu.data(), pdu.size());

  // Mark slot payload committed with seq_cst before participating in the commit handshake.
  slot_committed_[slot_idx].store(1, std::memory_order_seq_cst);

  // Unlock-and-recheck MPSC write_idx advancement so out-of-order commits never miss advancing the tail.
  uint64_t advanced = 0;
  for (;;) {
    if (!commit_lock_.test_and_set(std::memory_order_seq_cst)) {
      uint64_t w = ring.write_idx.load(std::memory_order_relaxed);
      while (slot_committed_[w & (IAB_IPC_SHM_RING_CAP - 1u)].load(std::memory_order_acquire) != 0) {
        slot_committed_[w & (IAB_IPC_SHM_RING_CAP - 1u)].store(0, std::memory_order_relaxed);
        ++w;
        ++advanced;
      }
      if (advanced > 0) {
        ring.write_idx.store(w, std::memory_order_release);
      }
      commit_lock_.clear(std::memory_order_seq_cst);

      const uint64_t w_recheck = ring.write_idx.load(std::memory_order_acquire);
      if (slot_committed_[w_recheck & (IAB_IPC_SHM_RING_CAP - 1u)].load(std::memory_order_seq_cst) == 0) {
        break;
      }
      continue;
    }
    break;
  }

  if (advanced > 0) {
    const uint64_t notify = 1;
    const ssize_t  wr     = ::write(du_to_mt_efd_, &notify, sizeof(notify));
    (void)wr;
  }

  const uint64_t end_ns = now_monotonic_ns();
  if (end_ns >= tx_ns) {
    du_to_mt_hist_.record(end_ns - tx_ns);
  }
  active_pushers_.fetch_sub(1, std::memory_order_release);
  return true;
}

void du_iab_ipc_client::set_rt_params(int rt_priority, int cpu_affinity)
{
  rt_priority_  = rt_priority;
  cpu_affinity_ = cpu_affinity;
}

void du_iab_ipc_client::set_rx_pdu_callback(rx_pdu_callback_t cb)
{
  {
    std::lock_guard<std::mutex> lock(cb_mutex_);
    rx_pdu_cb_ = std::move(cb);
    has_rx_pdu_cb_.store(static_cast<bool>(rx_pdu_cb_), std::memory_order_release);
  }
  if (wake_efd_ >= 0 && has_rx_pdu_cb_.load(std::memory_order_acquire)) {
    const uint64_t val = 1;
    const ssize_t  wr  = ::write(wake_efd_, &val, sizeof(val));
    (void)wr;
  }
}

void du_iab_ipc_client::set_bh_rlf_callback(bh_rlf_callback_t cb)
{
  std::lock_guard<std::mutex> lock(cb_mutex_);
  bh_rlf_cb_ = std::move(cb);
}

void du_iab_ipc_client::set_timing_sync_callback(timing_sync_callback_t cb)
{
  std::lock_guard<std::mutex> lock(cb_mutex_);
  timing_sync_cb_ = std::move(cb);
}

void du_iab_ipc_client::set_hsna_cfg_callback(hsna_cfg_callback_t cb)
{
  std::lock_guard<std::mutex> lock(cb_mutex_);
  hsna_cfg_cb_ = std::move(cb);
}

void du_iab_ipc_client::set_mt_update_callback(mt_update_callback_t cb)
{
  std::lock_guard<std::mutex> lock(cb_mutex_);
  mt_update_cb_ = std::move(cb);
}

void du_iab_ipc_client::set_scg_status_callback(scg_status_callback_t cb)
{
  std::lock_guard<std::mutex> lock(cb_mutex_);
  scg_status_cb_ = std::move(cb);
}

std::optional<iab_ipc_mt_ready_t> du_iab_ipc_client::cached_mt_ready() const
{
  std::lock_guard<std::mutex> lock(cb_mutex_);
  return last_mt_ready_;
}

uint64_t du_iab_ipc_client::du_to_mt_dropped_full() const
{
  if (!shm_attached_.load(std::memory_order_acquire) || shm_region_ == nullptr) {
    return 0;
  }
  return shm_region_->du_to_mt.dropped_full.load(std::memory_order_relaxed);
}

uint64_t du_iab_ipc_client::mt_to_du_dropped_full() const
{
  if (!shm_attached_.load(std::memory_order_acquire) || shm_region_ == nullptr) {
    return 0;
  }
  return shm_region_->mt_to_du.dropped_full.load(std::memory_order_relaxed);
}

void du_iab_ipc_client::drain_mt_to_du_ring(const rx_pdu_callback_t& cb)
{
  if (!cb || !shm_attached_.load(std::memory_order_acquire) || shm_region_ == nullptr) {
    return;
  }

  auto& ring = shm_region_->mt_to_du;
  std::array<uint8_t, IAB_IPC_MAX_PDU_BYTES> pdu_copy{};

  for (;;) {
    uint64_t r = ring.read_idx.load(std::memory_order_relaxed);
    uint64_t w = ring.write_idx.load(std::memory_order_acquire);
    while (r != w && running_.load(std::memory_order_acquire) && shm_attached_.load(std::memory_order_acquire)) {
      const iab_shm_slot_t& slot = ring.slots[r & (IAB_IPC_SHM_RING_CAP - 1u)];
      const uint16_t prior_hop   = slot.prior_hop_bap;
      const uint16_t next_hop    = slot.next_hop_bap;
      const uint16_t ingress_ch  = slot.ingress_ch;
      const uint16_t egress_ch   = slot.egress_ch;
      const uint16_t flags       = slot.flags;
      const uint16_t pdu_len     = slot.pdu_len;

      const bool valid_len = (pdu_len > 0 && pdu_len <= IAB_IPC_MAX_PDU_BYTES);
      if (valid_len) {
        std::memcpy(pdu_copy.data(), slot.data, pdu_len);
        uint64_t tx_ns = 0;
        std::memcpy(&tx_ns, slot.hdr_pad, sizeof(tx_ns));
        if (tx_ns != 0) {
          const uint64_t rx_ns = now_monotonic_ns();
          if (rx_ns >= tx_ns) {
            mt_to_du_hist_.record(rx_ns - tx_ns);
          }
        }
      }

      ring.read_idx.store(r + 1, std::memory_order_release);
      if (valid_len) {
        cb(prior_hop, ingress_ch, next_hop, egress_ch, flags, span<const uint8_t>(pdu_copy.data(), pdu_len));
      }

      r = ring.read_idx.load(std::memory_order_relaxed);
      w = ring.write_idx.load(std::memory_order_acquire);
    }

    // Drain eventfd and re-check write_idx to avoid missed wakeups.
    drain_eventfd(mt_to_du_efd_);
    if (!running_.load(std::memory_order_acquire) || !shm_attached_.load(std::memory_order_acquire)) {
      break;
    }
    const uint64_t r_check = ring.read_idx.load(std::memory_order_relaxed);
    const uint64_t w_check = ring.write_idx.load(std::memory_order_acquire);
    if (r_check == w_check) {
      break;
    }
  }
}

void du_iab_ipc_client::handle_uds_message(const iab_ipc_hdr_t& hdr, span<const uint8_t> payload)
{
  switch (hdr.msg_type) {
    case IAB_IPC_MSG_TIMING_SYNC: {
      if (payload.size() != sizeof(iab_ipc_timing_sync_t)) {
        return;
      }
      iab_ipc_timing_sync_t msg{};
      std::memcpy(&msg, payload.data(), sizeof(msg));
      timing_sync_callback_t cb;
      {
        std::lock_guard<std::mutex> lock(cb_mutex_);
        cb = timing_sync_cb_;
      }
      if (cb) {
        cb(msg);
      }
      break;
    }
    case IAB_IPC_MSG_TDD_HSNA_CFG: {
      if (payload.size() != sizeof(iab_ipc_tdd_hsna_cfg_t)) {
        return;
      }
      iab_ipc_tdd_hsna_cfg_t msg{};
      std::memcpy(&msg, payload.data(), sizeof(msg));
      hsna_cfg_callback_t cb;
      {
        std::lock_guard<std::mutex> lock(cb_mutex_);
        cb = hsna_cfg_cb_;
      }
      if (cb) {
        cb(msg);
      }
      break;
    }
    case IAB_IPC_MSG_BH_RLF_EVENT: {
      if (payload.size() != sizeof(iab_ipc_bh_rlf_event_t)) {
        return;
      }
      iab_ipc_bh_rlf_event_t msg{};
      std::memcpy(&msg, payload.data(), sizeof(msg));
      bh_rlf_callback_t cb;
      {
        std::lock_guard<std::mutex> lock(cb_mutex_);
        cb = bh_rlf_cb_;
      }
      if (cb) {
        cb(msg);
      }
      break;
    }
    case IAB_IPC_MSG_MT_UPDATE: {
      if (payload.size() != sizeof(iab_ipc_mt_ready_t)) {
        return;
      }
      iab_ipc_mt_ready_t msg{};
      std::memcpy(&msg, payload.data(), sizeof(msg));
      mt_update_callback_t cb;
      {
        std::lock_guard<std::mutex> lock(cb_mutex_);
        last_mt_ready_ = msg;
        cb             = mt_update_cb_;
      }
      if (cb) {
        cb(msg);
      }
      break;
    }
    case IAB_IPC_MSG_SCG_STATUS: {
      if (payload.size() != sizeof(iab_ipc_scg_status_t)) {
        return;
      }
      iab_ipc_scg_status_t msg{};
      std::memcpy(&msg, payload.data(), sizeof(msg));
      scg_status_callback_t cb;
      {
        std::lock_guard<std::mutex> lock(cb_mutex_);
        cb = scg_status_cb_;
      }
      if (cb) {
        cb(msg);
      }
      break;
    }
    default:
      logger_.debug("IAB IPC: unhandled UDS msg_type={} (len={})", hdr.msg_type, payload.size());
      break;
  }
}

void du_iab_ipc_client::rx_loop()
{
  apply_rt_scheduling_graceful(rt_priority_, cpu_affinity_, logger_, rt_warned_once_);
  std::array<uint8_t, sizeof(iab_ipc_hdr_t) + 1024> rx_buf{};

  while (running_.load(std::memory_order_acquire)) {
    if (has_rx_pdu_cb_.load(std::memory_order_acquire)) {
      rx_pdu_callback_t cb;
      {
        std::lock_guard<std::mutex> lock(cb_mutex_);
        cb = rx_pdu_cb_;
      }
      if (cb) {
        drain_mt_to_du_ring(cb);
      }
    }

    std::array<pollfd, 4> pfds{};
    pfds[0] = {stop_efd_, POLLIN, 0};
    pfds[1] = {wake_efd_, POLLIN, 0};
    pfds[2] = {uds_fd_, POLLIN, 0};
    pfds[3] = {has_rx_pdu_cb_.load(std::memory_order_acquire) ? mt_to_du_efd_ : -1, POLLIN, 0};

    const int rc = ::poll(pfds.data(), pfds.size(), -1);
    if (rc < 0) {
      if (errno == EINTR) {
        continue;
      }
      break;
    }

    if ((pfds[0].revents & POLLIN) != 0 || !running_.load(std::memory_order_acquire)) {
      break;
    }

    if ((pfds[1].revents & POLLIN) != 0) {
      drain_eventfd(wake_efd_);
    }

    if ((pfds[3].revents & POLLIN) != 0) {
      rx_pdu_callback_t cb;
      {
        std::lock_guard<std::mutex> lock(cb_mutex_);
        cb = rx_pdu_cb_;
      }
      if (cb) {
        drain_mt_to_du_ring(cb);
      }
    }

    if ((pfds[2].revents & (POLLIN | POLLHUP | POLLERR | POLLNVAL)) != 0) {
      for (;;) {
        const ssize_t n = ::recv(uds_fd_, rx_buf.data(), rx_buf.size(), 0);
        if (n < 0) {
          if (errno == EAGAIN || errno == EWOULDBLOCK) {
            break;
          }
          if (errno == EINTR) {
            continue;
          }
          logger_.warning("IAB IPC: UDS recv error ({}), detaching SHM", std::strerror(errno));
          shm_attached_.store(false, std::memory_order_release);
          running_.store(false, std::memory_order_release);
          break;
        }
        if (n == 0) {
          logger_.warning("IAB IPC: peer closed control UDS socket, detaching SHM");
          shm_attached_.store(false, std::memory_order_release);
          running_.store(false, std::memory_order_release);
          break;
        }
        if (static_cast<size_t>(n) < sizeof(iab_ipc_hdr_t)) {
          continue;
        }
        iab_ipc_hdr_t hdr{};
        std::memcpy(&hdr, rx_buf.data(), sizeof(hdr));
        if (hdr.magic != IAB_IPC_MAGIC || hdr.version != IAB_IPC_VERSION ||
            static_cast<size_t>(n) < sizeof(iab_ipc_hdr_t) + hdr.payload_len) {
          continue;
        }
        handle_uds_message(
            hdr, span<const uint8_t>(rx_buf.data() + sizeof(iab_ipc_hdr_t), static_cast<size_t>(hdr.payload_len)));
      }
    }
  }
}

void du_iab_ipc_client::detach_and_close_fds()
{
  std::lock_guard<std::mutex> lock(ctrl_detach_mutex_);
  shm_attached_.exchange(false, std::memory_order_acq_rel);

  while (active_pushers_.load(std::memory_order_acquire) != 0) {
    std::this_thread::yield();
  }
  claim_idx_.store(0, std::memory_order_relaxed);
  for (auto& flag : slot_committed_) {
    flag.store(0, std::memory_order_relaxed);
  }
  commit_lock_.clear(std::memory_order_release);

  if (shm_region_ != nullptr) {
    ::munmap(shm_region_, sizeof(iab_shm_region_t));
    shm_region_ = nullptr;
  }

  close_if_valid(shm_fd_);
  close_if_valid(uds_fd_);
  close_if_valid(mt_to_du_efd_);
  close_if_valid(du_to_mt_efd_);
  close_if_valid(stop_efd_);
  close_if_valid(wake_efd_);
}

void du_iab_ipc_client::stop()
{
  running_.store(false, std::memory_order_release);
  shm_attached_.store(false, std::memory_order_release);

  if (stop_efd_ >= 0) {
    const uint64_t val = 1;
    const ssize_t  wr  = ::write(stop_efd_, &val, sizeof(val));
    (void)wr;
  }

  if (rx_thread_.joinable()) {
    rx_thread_.join();
  }

  detach_and_close_fds();
}

} // namespace odu
} // namespace ocudu
