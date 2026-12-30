// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI

#include "udp_network_gateway_impl.h"
#include "ocudu/adt/span.h"
#include "ocudu/gateways/addr_info.h"
#include "ocudu/instrumentation/traces/tracy_profiler.h"
#include "ocudu/ocudulog/ocudulog.h"
#include "ocudu/support/io/sockets.h"
#include <algorithm>
#include <arpa/inet.h>
#include <cstring>
#include <fcntl.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>
#include <utility>

using namespace ocudu;

udp_network_gateway_impl::udp_network_gateway_impl(udp_network_gateway_config                   config_,
                                                   network_gateway_data_notifier_with_src_addr& data_notifier_,
                                                   task_executor&                               io_tx_executor_,
                                                   task_executor&                               io_rx_executor_) :
  config(std::move(config_)),
  data_notifier(data_notifier_),
  logger("UDP-GW", {config.if_name}),
  io_tx_executor(io_tx_executor_),
  io_rx_executor(io_rx_executor_),
  rx_context(config.rx_max_mmsg),
  tx_ctx(config.tx_max_mmsg, config.tx_max_segments),
  batched_queue(
      config.bind_address,
      config.tx_qsize,
      io_tx_executor,
      logger.get_basic_logger(),
      [this](span<udp_tx_pdu_t> pdus) { handle_pdu_impl(pdus); },
      config.tx_max_mmsg)
{
  logger.log_info("UDP GW configured. rx_max_mmsg={} pool_thres={} ext_bind_addr={} reuse_addr={}",
                  config.rx_max_mmsg,
                  config.pool_occupancy_threshold,
                  config.ext_bind_addr,
                  config.reuse_addr);
  if (config.ext_bind_addr != "" && config.ext_bind_addr != "auto") {
    struct in_addr addr{};
    if (::inet_pton(AF_INET, config.ext_bind_addr.c_str(), &addr) == 1) {
      active_ext_ipv4_be.store(addr.s_addr, std::memory_order_relaxed);
    }
  }
}

void udp_network_gateway_impl::update_ext_bind_addr(const std::string& new_ip)
{
  struct in_addr addr{};
  if (::inet_pton(AF_INET, new_ip.c_str(), &addr) != 1) {
    logger.log_warning("Ignoring invalid F1-U UDP ext_bind_addr update '{}'", new_ip);
    return;
  }
  active_ext_ipv4_be.store(addr.s_addr, std::memory_order_release);
  logger.log_info("F1-U UDP ext_bind_addr updated to {}", new_ip);
}

void udp_network_gateway_impl::stop()
{
  batched_queue.stop();
}

bool udp_network_gateway_impl::subscribe_to(io_broker& broker)
{
  io_subcriber = broker.register_fd(
      unique_fd(get_socket_fd()),
      io_rx_executor,
      [this]() { receive(); },
      [this](io_broker::error_code code) { handle_io_error(code); });
  if (not io_subcriber.registered()) {
    logger.log_error("Failed to register UDP network gateway at IO broker. socket_fd={}", get_socket_fd());
    return false;
  }
  logger.log_debug("Registered UDP network gateway at IO broker. socket_fd={}", get_socket_fd());
  return true;
}

void udp_network_gateway_impl::handle_pdu(byte_buffer pdu, const sockaddr_storage& dest_addr)
{
  handle_pdu(std::move(pdu), dest_addr, udp_tx_qos_params{});
}

void udp_network_gateway_impl::handle_pdu(byte_buffer             pdu,
                                          const sockaddr_storage& dest_addr,
                                          udp_tx_qos_params       qos_params)
{
  if (not batched_queue.try_push(udp_tx_pdu_t{std::move(pdu), dest_addr, qos_params})) {
    counters.nof_tx_dropped_pdus.fetch_add(1, std::memory_order_relaxed);
    if (!config.warn_on_drop) {
      logger.log_info("Dropped PDU, queue is full.");
    } else {
      logger.log_warning("Dropped PDU, queue is full.");
    }
  }
}

void udp_network_gateway_impl::build_tx_msghdr(udp_tx_pdu_t& pdu,
                                               span<::iovec> iovs,
                                               unsigned      iov_len,
                                               ::msghdr&     hdr,
                                               span<uint8_t> cmsg_buf,
                                               uint32_t      src_ipv4_be)
{
  if (pdu.dst_addr.ss_family == AF_INET6 && pdu.qos_params.ipv6_flow_label.has_value()) {
    auto* sin6          = reinterpret_cast<::sockaddr_in6*>(&pdu.dst_addr);
    sin6->sin6_flowinfo = htonl(*pdu.qos_params.ipv6_flow_label & 0xfffffU);
  }

  hdr.msg_iov        = iovs.data();
  hdr.msg_iovlen     = iov_len;
  hdr.msg_name       = static_cast<void*>(&pdu.dst_addr);
  hdr.msg_namelen    = sizeof(pdu.dst_addr);
  hdr.msg_control    = nullptr;
  hdr.msg_controllen = 0;
  hdr.msg_flags      = 0;

  const bool need_dscp =
      pdu.qos_params.dscp.has_value() && (pdu.dst_addr.ss_family == AF_INET || pdu.dst_addr.ss_family == AF_INET6);
  const bool need_pktinfo = (src_ipv4_be != 0) && (pdu.dst_addr.ss_family == AF_INET);

  if ((need_dscp || need_pktinfo) && cmsg_buf.size() >= transmit_context::cmsg_buf_size) {
    std::memset(cmsg_buf.data(), 0, transmit_context::cmsg_buf_size);
    hdr.msg_control    = cmsg_buf.data();
    hdr.msg_controllen = transmit_context::cmsg_buf_size;

    size_t     total_len = 0;
    ::cmsghdr* cmsg      = CMSG_FIRSTHDR(&hdr);
    if (need_dscp && cmsg != nullptr) {
      int tos = static_cast<int>((*pdu.qos_params.dscp & 0x3fU) << 2U);
      if (pdu.dst_addr.ss_family == AF_INET) {
        cmsg->cmsg_level = IPPROTO_IP;
        cmsg->cmsg_type  = IP_TOS;
      } else {
        cmsg->cmsg_level = IPPROTO_IPV6;
        cmsg->cmsg_type  = IPV6_TCLASS;
      }
      cmsg->cmsg_len = CMSG_LEN(sizeof(int));
      std::memcpy(CMSG_DATA(cmsg), &tos, sizeof(int));
      total_len += CMSG_SPACE(sizeof(int));
      cmsg = CMSG_NXTHDR(&hdr, cmsg);
    }
    if (need_pktinfo && cmsg != nullptr) {
      struct in_pktinfo pkt{};
      pkt.ipi_spec_dst.s_addr = src_ipv4_be;
      cmsg->cmsg_level        = IPPROTO_IP;
      cmsg->cmsg_type         = IP_PKTINFO;
      cmsg->cmsg_len          = CMSG_LEN(sizeof(struct in_pktinfo));
      std::memcpy(CMSG_DATA(cmsg), &pkt, sizeof(struct in_pktinfo));
      total_len += CMSG_SPACE(sizeof(struct in_pktinfo));
    }
    if (total_len > 0) {
      hdr.msg_controllen = total_len;
    } else {
      hdr.msg_control    = nullptr;
      hdr.msg_controllen = 0;
    }
  }
}

void udp_network_gateway_impl::handle_pdu_impl(span<udp_tx_pdu_t> pdus)
{
  OCUDU_ZONE_SCOPED_NC("udp_network_gateway_impl::handle_pdu_impl", tracy::Color::DarkSlateBlue);
  if (not sock_fd.is_open()) {
    logger.log_error("Socket not initialized");
    counters.nof_tx_dropped_pdus.fetch_add(pdus.size(), std::memory_order_relaxed);
    return;
  }

  const uint32_t effective_max_len = config.csfc_mtu_clamp_bytes.has_value()
                                         ? std::min(*config.csfc_mtu_clamp_bytes, network_gateway_udp_max_len)
                                         : network_gateway_udp_max_len;

  unsigned msg_index     = 0;
  unsigned segment_index = 0;
  for (auto& pdu : pdus) {
    if (pdu.pdu.length() > effective_max_len) {
      logger.log_warning(
          "Dropping outbound PDU of {} bytes exceeding effective max length of {} bytes (csfc_mtu_clamp={})",
          pdu.pdu.length(),
          effective_max_len,
          config.csfc_mtu_clamp_bytes.has_value() ? *config.csfc_mtu_clamp_bytes : 0u);
      continue;
    }
    for (span segment : pdu.pdu.segments()) {
      const unsigned char* data                      = segment.begin();
      unsigned             size                      = segment.size();
      tx_ctx.msgs[msg_index][segment_index].iov_base = (void*)data;
      tx_ctx.msgs[msg_index][segment_index].iov_len  = size;
      segment_index++;
      if (segment_index >= config.tx_max_segments) {
        logger.log_error("Too many segments. Truncating PDU.");
        break;
      }
    }

    const uint32_t pktinfo_ip_be =
        (config.bind_address == "0.0.0.0") ? active_ext_ipv4_be.load(std::memory_order_acquire) : 0U;
    build_tx_msghdr(pdu,
                    tx_ctx.msgs[msg_index],
                    segment_index,
                    tx_ctx.mmsg[msg_index].msg_hdr,
                    tx_ctx.cmsg_bufs[msg_index],
                    pktinfo_ip_be);

    segment_index = 0;
    msg_index++;
    if (msg_index > 256) {
      logger.log_error("Too many SDUs to send in a single burst, dropping.");
      break;
    }
    if (logger.get_basic_logger().debug.enabled()) {
      std::string local_addr_str;
      std::string dest_addr_str;
      uint16_t    dest_port = sockaddr_to_port((sockaddr*)&pdu.dst_addr, logger.get_basic_logger());
      sockaddr_to_ip_str((sockaddr*)&pdu.dst_addr, dest_addr_str, logger.get_basic_logger());
      sockaddr_to_ip_str((sockaddr*)&local_addr, local_addr_str, logger.get_basic_logger());
      logger.log_debug(
          "Sent PDU of {} bytes. local_ip={} dest={}:{}", pdu.pdu.length(), local_addr_str, dest_addr_str, dest_port);
    }
  }

  int ret = 0;
  if (msg_index > 0) {
    ret = ::sendmmsg(sock_fd.value(), tx_ctx.mmsg.data(), msg_index, 0);
    if (ret < 0) {
      logger.log_error("Could not send {} packets to socket. ret={} error={}", msg_index, ret, ::strerror(errno));
    }
  }

  // sendmmsg() returns the number of messages sent, which are the first ones of the batch. The remaining ones were
  // either not accepted by the socket or not handed to it at all, e.g. because they exceed the maximum length.
  const unsigned nof_sent  = std::max(ret, 0);
  uint64_t       nof_bytes = 0;
  for (unsigned i = 0; i != nof_sent; ++i) {
    // Bytes the socket sent, which excludes the segments of a truncated PDU.
    nof_bytes += tx_ctx.mmsg[i].msg_len;
  }
  counters.nof_tx_pdus.fetch_add(nof_sent, std::memory_order_relaxed);
  counters.nof_tx_bytes.fetch_add(nof_bytes, std::memory_order_relaxed);
  counters.nof_tx_dropped_pdus.fetch_add(pdus.size() - nof_sent, std::memory_order_relaxed);
}

void udp_network_gateway_impl::handle_io_error(io_broker::error_code code)
{
  logger.log_error("Error reading from UDP socket: {}", sock_fd.value());
}

bool udp_network_gateway_impl::create_and_bind()
{
  struct addrinfo hints;
  // support ipv4, ipv6 and hostnames
  hints.ai_family    = AF_UNSPEC;
  hints.ai_socktype  = SOCK_DGRAM;
  hints.ai_flags     = 0;
  hints.ai_protocol  = IPPROTO_UDP;
  hints.ai_canonname = nullptr;
  hints.ai_addr      = nullptr;
  hints.ai_next      = nullptr;

  std::string      bind_port = std::to_string(config.bind_port);
  struct addrinfo* results;

  int ret = ::getaddrinfo(config.bind_address.c_str(), bind_port.c_str(), &hints, &results);
  if (ret != 0) {
    logger.log_error("Getaddrinfo error: {} - {}", config.bind_address, ::gai_strerror(ret));
    return false;
  }

  struct addrinfo* result;
  for (result = results; result != nullptr; result = result->ai_next) {
    // create UDP socket
    sock_fd = unique_fd{::socket(result->ai_family, result->ai_socktype, result->ai_protocol), false};
    if (not sock_fd.is_open()) {
      ret = errno;
      continue;
    }

    char ip_addr[NI_MAXHOST];
    char port_nr[NI_MAXSERV];
    ::getnameinfo(
        result->ai_addr, result->ai_addrlen, ip_addr, NI_MAXHOST, port_nr, NI_MAXSERV, NI_NUMERICHOST | NI_NUMERICSERV);
    logger.log_debug("Binding to {} port {}", ip_addr, port_nr);

    // If the re-use sockaddr option is set, set it here so that the subsequent bind doesn't fail.
    if (config.reuse_addr) {
      if (not set_reuse_addr()) {
        logger.log_error("Couldn't set reuseaddr for socket");
        return false;
      }
    }

    if (::bind(sock_fd.value(), result->ai_addr, result->ai_addrlen) == -1) {
      // binding failed, try next address
      ret = errno;
      logger.log_debug("Failed to bind to {}:{} - {}", ip_addr, port_nr, ::strerror(ret));
      close_socket();
      continue;
    }

    // Bind socket to interface (if requested)
    if (not bind_to_interface(sock_fd, config.bind_interface, logger.get_basic_logger())) {
      close_socket();
      continue;
    }

    // store client address
    std::memcpy(&local_addr, result->ai_addr, result->ai_addrlen);
    local_addrlen     = result->ai_addrlen;
    local_ai_family   = result->ai_family;
    local_ai_socktype = result->ai_socktype;
    local_ai_protocol = result->ai_protocol;

    // set socket to non-blocking after bind is successful
    if (config.non_blocking_mode) {
      if (not set_non_blocking()) {
        // failed, try next address
        logger.log_error("Socket not non-blocking");
        close_socket();
        continue;
      }
    }

    logger.log_debug("Binding successful");
    break;
  }

  ::freeaddrinfo(results);

  if (not sock_fd.is_open()) {
    fmt::print("Failed to bind {} socket to {}:{}. {}\n",
               ipproto_to_string(hints.ai_protocol),
               config.bind_address,
               config.bind_port,
               ::strerror(ret));
    logger.log_error("Failed to bind {} socket to {}:{}. {}",
                     ipproto_to_string(hints.ai_protocol),
                     config.bind_address,
                     config.bind_port,
                     ::strerror(ret));
    return false;
  }

  // Set socket options. This is done after binding,
  // so that we can set IPv4/IPv6 options accordingly.
  if (not set_sockopts()) {
    close_socket();
    return false;
  }

  return true;
}

void udp_network_gateway_impl::receive()
{
  OCUDU_ZONE_SCOPED_NC("udp_network_gateway_impl::receive", tracy::Color::CadetBlue);
  if (!sock_fd.is_open()) {
    logger.log_error("Cannot receive on UDP gateway: Socket is not initialized.");
  }

  int rx_msgs = recvmmsg(sock_fd.value(), rx_context.rx_msghdr.data(), config.rx_max_mmsg, MSG_WAITFORONE, nullptr);
  ocudulog::fetch_basic_logger("IO-EPOLL").info("UDP rx {} packets, max is {}", rx_msgs, config.rx_max_mmsg);
  if (rx_msgs == -1 && errno != EAGAIN) {
    logger.log_error("Error reading from UDP socket: {}", ::strerror(errno));
    return;
  }
  if (rx_msgs == -1 && errno == EAGAIN) {
    if (!config.non_blocking_mode) {
      logger.log_debug("Socket timeout reached");
    }
    return;
  }

  // Check pool occupancy to avoid over-saturating the byte buffer pool.
  // This operation can be heavy, so it is done outside of the loop, improving performance at the cost of some accuracy.
  float pool_occupancy =
      (1 - (float)get_byte_buffer_segment_pool_current_size_approx() / get_byte_buffer_segment_pool_capacity());
  if (pool_occupancy >= config.pool_occupancy_threshold) {
    counters.nof_rx_dropped_pdus.fetch_add(rx_msgs, std::memory_order_relaxed);
    if (warn_low_buffer_pool) {
      logger.log_warning("Buffer pool at {:.1f}% occupancy. Dropping {} packets", pool_occupancy * 100, rx_msgs);
      warn_low_buffer_pool = false;
      return;
    }
    logger.log_info("Buffer pool at {:.1f}% occupancy. Dropping {} packets", pool_occupancy * 100, rx_msgs);
    return;
  }

  unsigned nof_rx_pdus  = 0;
  uint64_t nof_rx_bytes = 0;
  for (int i = 0; i < rx_msgs; ++i) {
    span<uint8_t> payload(rx_context.rx_mem[i].data(), rx_context.rx_msghdr[i].msg_len);

    byte_buffer pdu = {};
    if (pdu.append(payload)) {
      logger.log_debug("Received {} bytes on UDP socket. Pool occupancy {:.2f}%",
                       rx_context.rx_msghdr[i].msg_len,
                       pool_occupancy * 100);
      ++nof_rx_pdus;
      nof_rx_bytes += payload.size();
      data_notifier.on_new_pdu(std::move(pdu), *(sockaddr_storage*)rx_context.rx_msghdr[i].msg_hdr.msg_name);
    } else {
      logger.log_error("Could not allocate byte buffer. Received {} bytes on UDP socket",
                       rx_context.rx_msghdr[i].msg_len);
    }
  }
  counters.nof_rx_pdus.fetch_add(nof_rx_pdus, std::memory_order_relaxed);
  counters.nof_rx_bytes.fetch_add(nof_rx_bytes, std::memory_order_relaxed);
  counters.nof_rx_dropped_pdus.fetch_add(rx_msgs - nof_rx_pdus, std::memory_order_relaxed);
}

udp_network_gateway_metrics udp_network_gateway_impl::get_metrics() const
{
  return {counters.nof_tx_pdus.load(std::memory_order_relaxed),
          counters.nof_tx_bytes.load(std::memory_order_relaxed),
          counters.nof_tx_dropped_pdus.load(std::memory_order_relaxed),
          counters.nof_rx_pdus.load(std::memory_order_relaxed),
          counters.nof_rx_bytes.load(std::memory_order_relaxed),
          counters.nof_rx_dropped_pdus.load(std::memory_order_relaxed)};
}

int udp_network_gateway_impl::get_socket_fd()
{
  return sock_fd.value();
}

std::optional<uint16_t> udp_network_gateway_impl::get_bind_port() const
{
  if (not sock_fd.is_open()) {
    logger.log_error("Socket of UDP network gateway not initialized.");
    return {};
  }

  sockaddr_storage gw_addr_storage;
  sockaddr*        gw_addr     = (sockaddr*)&gw_addr_storage;
  socklen_t        gw_addr_len = sizeof(gw_addr_storage);

  int ret = ::getsockname(sock_fd.value(), gw_addr, &gw_addr_len);
  if (ret != 0) {
    logger.log_error(
        "Failed `getsockname` in UDP network gateway with sock_fd={}: {}", sock_fd.value(), ::strerror(errno));
    return {};
  }

  uint16_t gw_bind_port;
  if (gw_addr->sa_family == AF_INET) {
    gw_bind_port = ntohs(((sockaddr_in*)gw_addr)->sin_port);
  } else if (gw_addr->sa_family == AF_INET6) {
    gw_bind_port = ntohs(((sockaddr_in6*)gw_addr)->sin6_port);
  } else {
    logger.log_error("Unhandled address family in UDP network gateway with sock_fd={}, family={}",
                     sock_fd.value(),
                     gw_addr->sa_family);
    return {};
  }

  logger.log_debug("Read bind port of UDP network gateway: {}", gw_bind_port);
  return gw_bind_port;
}

bool udp_network_gateway_impl::get_bind_address(std::string& ip_address) const
{
  ip_address = "no address";

  if (not sock_fd.is_open()) {
    logger.log_error("Socket of UDP network gateway not initialized.");
    return false;
  }

  const uint32_t cur_be = active_ext_ipv4_be.load(std::memory_order_acquire);
  if (cur_be != 0) {
    char           buf[INET_ADDRSTRLEN] = {};
    struct in_addr in{};
    in.s_addr = cur_be;
    if (::inet_ntop(AF_INET, &in, buf, sizeof(buf)) != nullptr) {
      ip_address = buf;
      return true;
    }
  }

  if (config.ext_bind_addr != "" and config.ext_bind_addr != "auto") {
    ip_address = config.ext_bind_addr;
    return true;
  }

  sockaddr_storage gw_addr_storage = {};
  sockaddr*        gw_addr         = (sockaddr*)&gw_addr_storage;
  socklen_t        gw_addr_len     = sizeof(gw_addr_storage);

  int ret = ::getsockname(sock_fd.value(), gw_addr, &gw_addr_len);
  if (ret != 0) {
    logger.log_error(
        "Failed `getsockname` in UDP network gateway with sock_fd={}: {}", sock_fd.value(), ::strerror(errno));
    return false;
  }

  char addr_str[INET6_ADDRSTRLEN] = {};
  if (gw_addr->sa_family == AF_INET) {
    if (inet_ntop(AF_INET, &((sockaddr_in*)gw_addr)->sin_addr, addr_str, INET6_ADDRSTRLEN) == nullptr) {
      logger.log_error(
          "Could not convert sockaddr_in to string. sock_fd={}, errno={}", sock_fd.value(), ::strerror(errno));
      return false;
    }
  } else if (gw_addr->sa_family == AF_INET6) {
    if (inet_ntop(AF_INET6, &((sockaddr_in6*)gw_addr)->sin6_addr, addr_str, INET6_ADDRSTRLEN) == nullptr) {
      logger.log_error(
          "Could not convert sockaddr_in6 to string. sock_fd={}, errno={}", sock_fd.value(), ::strerror(errno));
      return false;
    }
  } else {
    logger.log_error("Unhandled address family in UDP network gateway with sock_fd={}", sock_fd.value());
    return false;
  }
  ip_address = addr_str;

  logger.log_debug("Read bind address of UDP network gateway: {}", ip_address);
  return true;
}

bool udp_network_gateway_impl::set_sockopts()
{
  if (config.rx_timeout_sec.count() > 0) {
    if (!set_receive_timeout(config.rx_timeout_sec)) {
      logger.log_error("Couldn't set receive timeout for socket");

      return false;
    }
  }

  if (config.dscp.has_value()) {
    if (not set_dscp()) {
      logger.log_error("Couldn't set DSCP for socket");
      return false;
    }
  }
#ifdef IPV6_FLOWINFO_SEND
  if (local_addr.ss_family == AF_INET6) {
    int one = 1;
    if (::setsockopt(sock_fd.value(), IPPROTO_IPV6, IPV6_FLOWINFO_SEND, &one, sizeof(one)) != 0) {
      logger.log_debug("IPV6_FLOWINFO_SEND not enabled on IPv6 UDP socket: {}", ::strerror(errno));
    }
  }
#endif
  logger.log_debug("Successfully set socket options");
  return true;
}

bool udp_network_gateway_impl::set_non_blocking()
{
  int flags = ::fcntl(sock_fd.value(), F_GETFL, 0);
  if (flags == -1) {
    logger.log_error("Error getting socket flags: {}", ::strerror(errno));
    return false;
  }

  int s = ::fcntl(sock_fd.value(), F_SETFL, flags | O_NONBLOCK);
  if (s == -1) {
    logger.log_error("Error setting socket to non-blocking mode: {}", ::strerror(errno));
    return false;
  }

  return true;
}

bool udp_network_gateway_impl::set_receive_timeout(std::chrono::seconds rx_timeout)
{
  struct timeval tv;
  tv.tv_sec  = rx_timeout.count();
  tv.tv_usec = 0;

  if (::setsockopt(sock_fd.value(), SOL_SOCKET, SO_RCVTIMEO, (const char*)&tv, sizeof tv)) {
    logger.log_error("Couldn't set receive timeout for socket: {}", ::strerror(errno));
    return false;
  }

  return true;
}

bool udp_network_gateway_impl::set_reuse_addr()
{
  int one = 1;
  if (::setsockopt(sock_fd.value(), SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one))) {
    logger.log_error("Couldn't set reuseaddr for socket: {}", ::strerror(errno));
    return false;
  }
  return true;
}

bool udp_network_gateway_impl::set_dscp()
{
  if (not config.dscp.has_value()) {
    return true; // No DSCP code to set.
  }
  if (config.dscp.value() > 63u) {
    logger.log_error("Invalid DSCP value {} (must be in range [0, 63])", config.dscp.value());
    return false;
  }
  int option = static_cast<int>((config.dscp.value() & 0x3fu) << 2u); // DSCP occupies the 6 MSBs of TOS/TCLASS.
  if (local_addr.ss_family == AF_INET) {
    if (::setsockopt(sock_fd.value(), IPPROTO_IP, IP_TOS, &option, sizeof(option))) {
      logger.log_error("Couldn't set DSCP for socket: {}", ::strerror(errno));
      return false;
    }
    logger.log_debug("Set DSCP for socket. dscp={}", config.dscp.value());
    return true;
  }
  if (local_addr.ss_family == AF_INET6) {
    if (::setsockopt(sock_fd.value(), IPPROTO_IPV6, IPV6_TCLASS, &option, sizeof(option))) {
      logger.log_error("Couldn't set DSCP for socket: {}", ::strerror(errno));
      return false;
    }
    logger.log_debug("Set DSCP for socket. dscp={}", config.dscp.value());
    return true;
  }
  logger.log_error("Unknown socket family when setting DSCP");
  return false;
}

bool udp_network_gateway_impl::close_socket()
{
  if (not sock_fd.close()) {
    logger.log_error("Error closing socket: {}", ::strerror(errno));
    return false;
  }
  return true;
}

receive_context::receive_context(unsigned rx_max_mmsg)
{
  // Allocate RX buffers.
  rx_mem.resize(rx_max_mmsg);
  for (unsigned i = 0; i != rx_max_mmsg; ++i) {
    rx_mem[i].resize(network_gateway_udp_max_len);
  }

  // Allocate context for recv_mmsg.
  rx_srcaddr.resize(rx_max_mmsg);
  rx_msghdr.resize(rx_max_mmsg);
  rx_iovecs.resize(rx_max_mmsg);

  for (unsigned i = 0; i != rx_max_mmsg; ++i) {
    rx_msghdr[i].msg_hdr             = {};
    rx_msghdr[i].msg_hdr.msg_name    = &rx_srcaddr[i];
    rx_msghdr[i].msg_hdr.msg_namelen = sizeof(::sockaddr_storage);

    rx_iovecs[i].iov_base           = rx_mem[i].data();
    rx_iovecs[i].iov_len            = network_gateway_udp_max_len;
    rx_msghdr[i].msg_hdr.msg_iov    = &rx_iovecs[i];
    rx_msghdr[i].msg_hdr.msg_iovlen = 1;
  }
}
