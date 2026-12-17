// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#include "du_bap_tun_bridge.h"
#include "ocudu/bap/bap_mapping.h"
#include <arpa/inet.h>
#include <array>
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <net/if.h>
#include <linux/if_tun.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <mutex>
#include <poll.h>
#include <sys/eventfd.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>
#include <vector>

using namespace ocudu;
using namespace odu;

namespace {

constexpr int TUN_DEFAULT_MTU = 1500;

struct parsed_cidr_t {
  bool     valid      = false;
  int      family     = AF_INET;
  uint8_t  prefix_len = 24;
  uint8_t  addr_bytes[16]{};
  uint32_t addr_len = 4;
};

parsed_cidr_t parse_ip_cidr(const std::string& ip_cidr)
{
  parsed_cidr_t res{};
  const auto    slash = ip_cidr.find('/');
  if (slash == std::string::npos || slash == 0 || slash + 1 >= ip_cidr.size()) {
    return res;
  }

  const std::string ip_part  = ip_cidr.substr(0, slash);
  const std::string len_part = ip_cidr.substr(slash + 1);
  char*             end_ptr  = nullptr;
  const long        plen     = std::strtol(len_part.c_str(), &end_ptr, 10);
  if (end_ptr == len_part.c_str() || *end_ptr != '\0') {
    return res;
  }

  if (::inet_pton(AF_INET, ip_part.c_str(), res.addr_bytes) == 1) {
    if (plen < 1 || plen > 32) {
      return res;
    }
    res.valid      = true;
    res.family     = AF_INET;
    res.prefix_len = static_cast<uint8_t>(plen);
    res.addr_len   = 4;
    return res;
  }

  if (::inet_pton(AF_INET6, ip_part.c_str(), res.addr_bytes) == 1) {
    if (plen < 1 || plen > 128) {
      return res;
    }
    res.valid      = true;
    res.family     = AF_INET6;
    res.prefix_len = static_cast<uint8_t>(plen);
    res.addr_len   = 16;
    return res;
  }

  return res;
}

bool configure_tun_interface(const std::string&      ifname,
                             const parsed_cidr_t&    cidr,
                             ocudulog::basic_logger& logger)
{
  // 1. Set MTU 1500 and bring link UP via ioctl.
  const int ioctl_sock = ::socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
  if (ioctl_sock < 0) {
    logger.warning("BAP TUN {}: Failed to open ioctl socket: {}", ifname, std::strerror(errno));
    return false;
  }

  struct ifreq ifr{};
  std::snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%s", ifname.c_str());
  ifr.ifr_mtu = TUN_DEFAULT_MTU;
  if (::ioctl(ioctl_sock, SIOCSIFMTU, &ifr) < 0) {
    logger.warning("BAP TUN {}: Failed to set MTU {}: {}", ifname, TUN_DEFAULT_MTU, std::strerror(errno));
    ::close(ioctl_sock);
    return false;
  }

  // 2. Add IP address via Netlink RTM_NEWADDR.
  const unsigned int ifindex = ::if_nametoindex(ifname.c_str());
  if (ifindex == 0) {
    logger.warning("BAP TUN {}: Failed to resolve interface index: {}", ifname, std::strerror(errno));
    ::close(ioctl_sock);
    return false;
  }

  const int nl_sock = ::socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
  if (nl_sock < 0) {
    logger.warning("BAP TUN {}: Failed to open netlink socket: {}", ifname, std::strerror(errno));
    ::close(ioctl_sock);
    return false;
  }

  struct nl_addr_req {
    struct nlmsghdr  nlh;
    struct ifaddrmsg ifa;
    char             buf[256];
  } req{};

  req.nlh.nlmsg_len   = NLMSG_LENGTH(sizeof(struct ifaddrmsg));
  req.nlh.nlmsg_type  = RTM_NEWADDR;
  req.nlh.nlmsg_flags = NLM_F_REQUEST | NLM_F_CREATE | NLM_F_REPLACE | NLM_F_ACK;
  req.nlh.nlmsg_seq   = 1;

  req.ifa.ifa_family    = static_cast<unsigned char>(cidr.family);
  req.ifa.ifa_prefixlen = cidr.prefix_len;
  req.ifa.ifa_index     = ifindex;
  req.ifa.ifa_scope     = RT_SCOPE_UNIVERSE;

  auto append_rta = [&](unsigned short type, const void* data, size_t len) {
    auto* rta     = reinterpret_cast<struct rtattr*>(reinterpret_cast<char*>(&req) + NLMSG_ALIGN(req.nlh.nlmsg_len));
    rta->rta_type = type;
    rta->rta_len  = static_cast<unsigned short>(RTA_LENGTH(len));
    std::memcpy(RTA_DATA(rta), data, len);
    req.nlh.nlmsg_len = NLMSG_ALIGN(req.nlh.nlmsg_len) + RTA_ALIGN(rta->rta_len);
  };

  append_rta(IFA_LOCAL, cidr.addr_bytes, cidr.addr_len);
  append_rta(IFA_ADDRESS, cidr.addr_bytes, cidr.addr_len);

  if (::send(nl_sock, &req, req.nlh.nlmsg_len, 0) < 0) {
    logger.warning("BAP TUN {}: Netlink RTM_NEWADDR send failed: {}", ifname, std::strerror(errno));
    ::close(nl_sock);
    ::close(ioctl_sock);
    return false;
  }

  char          ack_buf[4096]{};
  const ssize_t ack_len = ::recv(nl_sock, ack_buf, sizeof(ack_buf), 0);
  ::close(nl_sock);
  if (ack_len < static_cast<ssize_t>(sizeof(struct nlmsghdr))) {
    logger.warning("BAP TUN {}: Netlink RTM_NEWADDR ack recv failed: {}", ifname, std::strerror(errno));
    ::close(ioctl_sock);
    return false;
  }
  const auto* ack_hdr = reinterpret_cast<const struct nlmsghdr*>(ack_buf);
  if (ack_hdr->nlmsg_type == NLMSG_ERROR && ack_len >= static_cast<ssize_t>(NLMSG_LENGTH(sizeof(struct nlmsgerr)))) {
    const auto* err = reinterpret_cast<const struct nlmsgerr*>(NLMSG_DATA(ack_hdr));
    if (err->error != 0 && err->error != -EEXIST) {
      logger.warning("BAP TUN {}: Netlink RTM_NEWADDR failed: {}", ifname, std::strerror(-err->error));
      ::close(ioctl_sock);
      return false;
    }
  }

  // 3. Bring interface UP | RUNNING.
  std::memset(&ifr, 0, sizeof(ifr));
  std::snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%s", ifname.c_str());
  if (::ioctl(ioctl_sock, SIOCGIFFLAGS, &ifr) < 0) {
    logger.warning("BAP TUN {}: SIOCGIFFLAGS failed: {}", ifname, std::strerror(errno));
    ::close(ioctl_sock);
    return false;
  }
  ifr.ifr_flags |= static_cast<short>(IFF_UP | IFF_RUNNING);
  if (::ioctl(ioctl_sock, SIOCSIFFLAGS, &ifr) < 0) {
    logger.warning("BAP TUN {}: SIOCSIFFLAGS UP failed: {}", ifname, std::strerror(errno));
    ::close(ioctl_sock);
    return false;
  }

  ::close(ioctl_sock);
  return true;
}

class linux_tun_io final : public du_bap_tun_io
{
public:
  linux_tun_io(int tun_fd_, int stop_efd_, std::string ifname_, ocudulog::basic_logger& logger_) :
    tun_fd(tun_fd_), stop_efd(stop_efd_), ifname(std::move(ifname_)), logger(logger_)
  {
  }

  ~linux_tun_io() override { stop(); }

  int write_packet(span<const uint8_t> pkt) override
  {
    if (pkt.empty() || stop_requested.load(std::memory_order_acquire)) {
      return -1;
    }
    std::lock_guard<std::mutex> lock(fd_mutex);
    if (tun_fd < 0) {
      return -1;
    }
    ssize_t n = -1;
    do {
      n = ::write(tun_fd, pkt.data(), pkt.size());
    } while (n < 0 && errno == EINTR);
    if (n < 0) {
      if (errno != EAGAIN && errno != EWOULDBLOCK) {
        logger.warning("BAP TUN {}: write failed ({} bytes): {}", ifname, pkt.size(), std::strerror(errno));
      }
      return -1;
    }
    return static_cast<int>(n);
  }

  void start_reader(unique_function<void(byte_buffer)> on_rx_ip_pkt) override
  {
    if (reader_started.exchange(true)) {
      return;
    }
    reader_thread = std::thread([this, cb = std::move(on_rx_ip_pkt)]() mutable {
      std::array<uint8_t, 4096> buf{};
      while (!stop_requested.load(std::memory_order_acquire)) {
        struct pollfd fds[2]{};
        fds[0].fd     = tun_fd;
        fds[0].events = POLLIN;
        fds[1].fd     = stop_efd;
        fds[1].events = POLLIN;

        const int pr = ::poll(fds, 2, -1);
        if (pr < 0) {
          if (errno == EINTR) {
            continue;
          }
          break;
        }
        if ((fds[1].revents & (POLLIN | POLLERR | POLLHUP)) != 0) {
          break;
        }
        if ((fds[0].revents & POLLIN) != 0) {
          while (!stop_requested.load(std::memory_order_acquire)) {
            const ssize_t n = ::read(tun_fd, buf.data(), buf.size());
            if (n < 0) {
              if (errno == EINTR) {
                continue;
              }
              break;
            }
            if (n == 0) {
              break;
            }
            if (auto bb = byte_buffer::create(span<const uint8_t>{buf.data(), static_cast<size_t>(n)});
                bb.has_value()) {
              cb(std::move(bb.value()));
            }
          }
        }
      }
    });
  }

  void stop() override
  {
    if (stop_requested.exchange(true, std::memory_order_acq_rel)) {
      return;
    }
    if (stop_efd >= 0) {
      const uint64_t val = 1;
      const ssize_t  wr  = ::write(stop_efd, &val, sizeof(val));
      (void)wr;
    }
    if (reader_thread.joinable()) {
      reader_thread.join();
    }
    std::lock_guard<std::mutex> lock(fd_mutex);
    if (tun_fd >= 0) {
      ::close(tun_fd);
      tun_fd = -1;
    }
    if (stop_efd >= 0) {
      ::close(stop_efd);
      stop_efd = -1;
    }
  }

private:
  std::mutex              fd_mutex;
  int                     tun_fd   = -1;
  int                     stop_efd = -1;
  std::string             ifname;
  ocudulog::basic_logger& logger;
  std::atomic<bool>       stop_requested{false};
  std::atomic<bool>       reader_started{false};
  std::thread             reader_thread;
};

} // namespace

std::unique_ptr<du_bap_tun_io>
ocudu::odu::create_linux_tun_io(const std::string& ifname, const std::string& ip_cidr, ocudulog::basic_logger& logger)
{
  const parsed_cidr_t cidr = parse_ip_cidr(ip_cidr);
  if (!cidr.valid) {
    logger.warning("BAP TUN {}: Invalid CIDR '{}'; TUN bridge disabled.", ifname, ip_cidr);
    return nullptr;
  }

  const int tun_fd = ::open("/dev/net/tun", O_RDWR | O_NONBLOCK | O_CLOEXEC);
  if (tun_fd < 0) {
    logger.warning("BAP TUN {}: Unable to open /dev/net/tun ({}); TUN bridge disabled.", ifname, std::strerror(errno));
    return nullptr;
  }

  struct ifreq ifr{};
  ifr.ifr_flags = IFF_TUN | IFF_NO_PI;
  std::snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%s", ifname.c_str());
  if (::ioctl(tun_fd, TUNSETIFF, &ifr) < 0) {
    logger.warning(
        "BAP TUN {}: ioctl(TUNSETIFF) failed ({}); TUN bridge disabled.", ifname, std::strerror(errno));
    ::close(tun_fd);
    return nullptr;
  }

  const std::string actual_ifname(ifr.ifr_name);
  if (!configure_tun_interface(actual_ifname, cidr, logger)) {
    ::close(tun_fd);
    return nullptr;
  }

  const int stop_efd = ::eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
  if (stop_efd < 0) {
    logger.warning("BAP TUN {}: eventfd failed ({}); TUN bridge disabled.", actual_ifname, std::strerror(errno));
    ::close(tun_fd);
    return nullptr;
  }

  logger.info("BAP TUN {} configured with {} (MTU {}, UP)", actual_ifname, ip_cidr, TUN_DEFAULT_MTU);
  return std::make_unique<linux_tun_io>(tun_fd, stop_efd, actual_ifname, logger);
}

du_bap_tun_bridge::du_bap_tun_bridge(std::unique_ptr<du_bap_tun_io> tun_io_,
                                     bap_entity&                    bap_,
                                     ocudulog::basic_logger&        logger_) :
  tun_io(std::move(tun_io_)), bap(bap_), logger(logger_)
{
}

du_bap_tun_bridge::~du_bap_tun_bridge()
{
  stop();
}

bool du_bap_tun_bridge::start()
{
  if (tun_io == nullptr) {
    return false;
  }
  if (started.exchange(true, std::memory_order_acq_rel)) {
    return !stopped.load(std::memory_order_acquire);
  }
  stopped.store(false, std::memory_order_release);
  tun_io->start_reader([this](byte_buffer pkt) { handle_tun_rx(std::move(pkt)); });
  return true;
}

void du_bap_tun_bridge::stop()
{
  if (stopped.exchange(true, std::memory_order_acq_rel)) {
    return;
  }
  if (tun_io != nullptr) {
    tun_io->stop();
  }
}

void du_bap_tun_bridge::handle_tun_rx(byte_buffer pkt)
{
  if (stopped.load(std::memory_order_acquire)) {
    return;
  }
  dl_tun_rx_pkts.fetch_add(1U, std::memory_order_relaxed);
  const bap_tx_status_t st = bap.handle_tx_sdu(std::move(pkt));
  if (st != bap_tx_status_t::ok) {
    logger.debug("BAP TUN DL packet not forwarded (status={})", static_cast<unsigned>(st));
  }
}

void du_bap_tun_bridge::on_new_sdu(byte_buffer sdu)
{
  if (stopped.load(std::memory_order_acquire) || tun_io == nullptr) {
    return;
  }

  const bap_parsed_ip_info_t ip_info = parse_ip_packet_header(byte_buffer_view{sdu});
  if (!ip_info.valid) {
    ul_invalid_pkts.fetch_add(1U, std::memory_order_relaxed);
    return;
  }

  const size_t sdu_len = sdu.length();
  std::array<uint8_t, 4096> linear_buf{};
  if (sdu_len == 0U || sdu_len > linear_buf.size()) {
    ul_invalid_pkts.fetch_add(1U, std::memory_order_relaxed);
    return;
  }
  const span<uint8_t> linear(linear_buf.data(), sdu_len);
  copy_segments(sdu, linear);

  if (!ip_info.is_ipv6) {
    const uint16_t total_len = static_cast<uint16_t>((static_cast<uint16_t>(linear[2]) << 8U) | linear[3]);
    if (total_len < 20U || total_len > linear.size()) {
      ul_invalid_pkts.fetch_add(1U, std::memory_order_relaxed);
      return;
    }
  } else {
    const uint16_t payload_len = static_cast<uint16_t>((static_cast<uint16_t>(linear[4]) << 8U) | linear[5]);
    if (static_cast<size_t>(payload_len) + 40U > linear.size()) {
      ul_invalid_pkts.fetch_add(1U, std::memory_order_relaxed);
      return;
    }
  }

  if (tun_io->write_packet(span<const uint8_t>{linear.data(), linear.size()}) >= 0) {
    ul_tun_tx_pkts.fetch_add(1U, std::memory_order_relaxed);
  }
}
