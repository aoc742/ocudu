// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI

#include "sctp_network_client_impl.h"
#include "sctp_dtls_ssl.h"
#include "ocudu/ocudulog/ocudulog.h"
#include "ocudu/support/io/sockets.h"
#include <algorithm>
#include <arpa/inet.h>
#include <cstring>
#include <netinet/sctp.h>
#include <signal.h>
#ifdef __linux__
#include <ifaddrs.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <net/if.h>
#include <sys/time.h>
#include <unistd.h>
#endif

using namespace ocudu;

/// Stream number to use for sending.
static constexpr unsigned stream_no = 0;

class sctp_network_client_impl::sctp_send_notifier final : public sctp_association_sdu_notifier
{
public:
  sctp_send_notifier(sctp_network_client_impl& parent_, const transport_layer_address& server_addr_) :
    parent_client(parent_),
    client_name(parent_.node_cfg.if_name),
    ppid(parent_.node_cfg.ppid),
    live_fd(parent_.live_fd),
    abort_on_close_flag(parent_.abort_on_close),
    parent_alive(parent_.client_alive),
    io_rx_executor(parent_.io_rx_executor),
    logger(parent_.logger),
    server_addr(server_addr_),
    ssl_enabled(parent_.ssl_enabled),
    ssl(parent_.ssl),
    closed_flag(parent_.shutdown_received)
  {
  }
  ~sctp_send_notifier() override { close(); }

  bool on_new_sdu(byte_buffer sdu) override
  {
    if (closed_flag->load(std::memory_order_relaxed)) {
      // Already closed.
      return false;
    }

    if (sdu.length() > network_gateway_sctp_max_len) {
      logger.error("PDU of {} bytes exceeds maximum length of {} bytes", sdu.length(), network_gateway_sctp_max_len);
      return false;
    }
    logger.debug("{}: Sending PDU of {} bytes", client_name, sdu.length());

    const int cur_fd = live_fd->load(std::memory_order_acquire);
    if (cur_fd < 0) {
      return false;
    }

    // Note: each sender needs its own buffer to avoid race conditions with the recv.
    span<const uint8_t> pdu_span   = to_span(sdu, send_buffer);
    int                 bytes_sent = -1;
    if (not ssl_enabled) {
      auto dest_addr = server_addr.native();
      bytes_sent     = ::sctp_sendmsg(cur_fd,
                                  pdu_span.data(),
                                  pdu_span.size(),
                                  const_cast<struct sockaddr*>(dest_addr.addr),
                                  dest_addr.addrlen,
                                  htonl(ppid),
                                  0,
                                  stream_no,
                                  0,
                                  0);
    } else {
      ocudu_assert(ssl, "Trying to send a PDU with SSL enabled, but no SSL association is present");
      bytes_sent = ssl->write(pdu_span);
    }
    if (bytes_sent < 0) {
      logger.error("{}: Closing SCTP association. Cause: Couldn't send {} B of data. errno={}",
                   client_name,
                   pdu_span.size_bytes(),
                   ::strerror(errno));
      close();
      return false;
    }
    return true;
  }

private:
  // Closes the SCTP association, sending an EOF, when required.
  void close()
  {
    if (closed_flag->load(std::memory_order_relaxed)) {
      // Already closed.
      return;
    }

    const bool abort_mode =
        (abort_on_close_flag != nullptr) && abort_on_close_flag->exchange(false, std::memory_order_acq_rel);
    const int cur_fd = live_fd->load(std::memory_order_acquire);
    if (abort_mode && cur_fd >= 0 && !ssl_enabled) {
      struct linger sl{1, 0};
      ::setsockopt(cur_fd, SOL_SOCKET, SO_LINGER, &sl, sizeof(sl));
      closed_flag->store(true, std::memory_order_relaxed);
      if (io_rx_executor.defer([parent = &parent_client, alive = parent_alive]() {
            if (alive->load(std::memory_order_acquire)) {
              parent->force_abort_connection();
            }
          })) {
        logger.debug("{}: scheduled immediate abortive SCTP close for controlled migration", client_name);
        return;
      }
    }

    int ret = (cur_fd >= 0) ? ::shutdown(cur_fd, SHUT_RDWR) : -1;

    if (ret == -1) {
      // Failed to send EOF.
      // Note: It may happen when the sender notifier is removed just before the SCTP shutdown event is handled in
      // the server recv thread.
      logger.info("{}: Couldn't send EOF during shut down (errno=\"{}\")", client_name, ::strerror(errno));
    } else {
      logger.debug("{}: called shutdown to SCTP client to close SCTP association", client_name);
    }

    // Signal sender closed the channel.
    closed_flag->store(true, std::memory_order_relaxed);
  }

  sctp_network_client_impl&         parent_client;
  const std::string                 client_name;
  const uint32_t                    ppid;
  std::shared_ptr<std::atomic<int>> live_fd;
  std::shared_ptr<std::atomic<bool>> abort_on_close_flag;
  std::shared_ptr<std::atomic<bool>> parent_alive;
  task_executor&                    io_rx_executor;
  ocudulog::basic_logger&           logger;
  const transport_layer_address server_addr;
  bool                          ssl_enabled;
  std::unique_ptr<dtls_ssl>&    ssl;

  std::array<uint8_t, network_gateway_sctp_max_len> send_buffer;

  std::shared_ptr<std::atomic<bool>> closed_flag;
};

sctp_network_client_impl::sctp_network_client_impl(const sctp_network_connector_config& sctp_cfg,
                                                   io_broker&                           broker_,
                                                   task_executor&                       io_rx_executor_) :
  sctp_network_gateway_common_impl(sctp_cfg),
  client_cfg(sctp_cfg),
  broker(broker_),
  io_rx_executor(io_rx_executor_),
  ssl_enabled(sctp_cfg.dtls_cfg.has_value())
{
}

sctp_network_client_impl::~sctp_network_client_impl()
{
  logger.debug("{}: Closing...", node_cfg.if_name);

  // If there is a connection on-going.
  bool eof_needed = false;
  int  cur_fd     = -1;
  {
    std::lock_guard<std::mutex> lock(connection_mutex);
    // If there is no connection, disarm parent lifetime guard and return right away.
    if (server_addr.empty()) {
      client_alive->store(false, std::memory_order_release);
      return;
    }
    eof_needed = not shutdown_received->exchange(true);
    cur_fd     = live_fd->load(std::memory_order_acquire);
  }

  // Signal that the upper layer sender should stop sending new SCTP data (including the EOF).
  if (eof_needed && cur_fd >= 0) {
    int ret = ::shutdown(cur_fd, SHUT_RDWR);

    if (ret == -1) {
      // Failed to send EOF.
      // Note: It may happen when the sender notifier is removed just before the SCTP shutdown event is handled in
      // the server recv thread.
      logger.info("{}: Couldn't send EOF during shut down (errno=\"{}\")", node_cfg.if_name, ::strerror(errno));
    } else {
      logger.debug("{}: called shutdown to SCTP client to close SCTP association", node_cfg.if_name);
    }
  }

  // Keep client_alive=true until connection termination completes so any deferred abortive close still runs.
  std::unique_lock<std::mutex> lock(connection_mutex);
  connection_cvar.wait(lock, [this]() { return server_addr.empty(); });
  client_alive->store(false, std::memory_order_release);
}

std::unique_ptr<sctp_association_sdu_notifier>
sctp_network_client_impl::connect(std::unique_ptr<sctp_association_sdu_notifier> recv_handler_)
{
  {
    std::lock_guard<std::mutex> lock(connection_mutex);
    if (not server_addr.empty()) {
      // If this is not the first connection.
      logger.error("{}: Connection to {}:{} failed. Cause: Connection is already in progress",
                   node_cfg.if_name,
                   client_cfg.connect_addresses[0],
                   client_cfg.connect_port);
      return nullptr;
    }
  }

  // If a bind address is provided, create a socket here and bind it.
  if (not node_cfg.bind_addresses.empty()) {
    if (not node_cfg.bind_addresses[0].empty()) {
      if (not create_and_bind_common(SOCK_STREAM)) {
        return nullptr;
      }
    }
  }

  auto start = std::chrono::steady_clock::now();

  // Create SCTP socket only if not created earlier during bind. Otherwise, reuse socket.
  bool reuse_socket = socket.is_open();

  // Resolve all destination addresses, remove duplicates and determine required socket family.
  // If socket was already created during bind, its family is already set and cannot be changed.
  // If it was created as an IPv4 socket, but destination addresses list contains some IPv6 addresses,
  // then those will be filtered out later to avoid "Invalid argument" error with sctp_connectx().
  bool                          has_ipv6_dest_addr = false;
  std::vector<sockaddr_storage> resolved_addrs;

  for (const auto& addr : client_cfg.connect_addresses) {
    sockaddr_searcher searcher{addr, client_cfg.connect_port, logger};

    for (struct addrinfo* result = searcher.next(); result != nullptr; result = searcher.next()) {
      struct sockaddr_storage storage;
      std::memcpy(&storage, result->ai_addr, result->ai_addrlen);
      resolved_addrs.emplace_back(storage);

      if (result->ai_family == AF_INET6) {
        has_ipv6_dest_addr = true;
      }
    }
  }

  std::sort(resolved_addrs.begin(), resolved_addrs.end(), sockaddr_storage_less{});
  auto last = std::unique(resolved_addrs.begin(), resolved_addrs.end(), sockaddr_storage_equal);
  resolved_addrs.erase(last, resolved_addrs.end());

  if (not reuse_socket) {
    // Create SCTP socket only if not created earlier through bind or another connection.
    int                   socket_family = has_ipv6_dest_addr ? AF_INET6 : AF_INET;
    expected<sctp_socket> outcome       = create_socket(socket_family, SOCK_STREAM);
    if (outcome.has_value()) {
      socket = std::move(outcome.value());
    }
  } else {
    // Socket was already created during bind. Filter out addresses that don't match the socket family.
    // An IPv4 socket cannot connect to IPv6 addresses. An IPv6 socket with IPV6_V6ONLY=0 can handle both.
    auto sock_family = socket.get_address_family();
    if (sock_family.has_value() && sock_family.value() == AF_INET) {
      auto orig_size = resolved_addrs.size();
      resolved_addrs.erase(std::remove_if(resolved_addrs.begin(),
                                          resolved_addrs.end(),
                                          [](const sockaddr_storage& addr) { return addr.ss_family == AF_INET6; }),
                           resolved_addrs.end());
      if (resolved_addrs.size() < orig_size) {
        logger.warning("{}: Filtered out {} IPv6 destination address(es) because socket is IPv4-only. "
                       "To enable IPv6, add an IPv6 bind address.",
                       node_cfg.if_name,
                       orig_size - resolved_addrs.size());
      }
      if (resolved_addrs.empty()) {
        logger.error("{}: No compatible destination addresses remain after filtering. "
                     "Socket has only IPv4 bind addresses but all destination addresses are IPv6.",
                     node_cfg.if_name);
        return nullptr;
      }
    }
  }

  /// Socket has been created, initialize DTLS context.
  if (OCUDU_DTLS_SCTP_SUPPORT and node_cfg.dtls_cfg.has_value()) {
    dtls_ctxt = create_dtls_context(*node_cfg.dtls_cfg);
    if (not dtls_ctxt->init(socket.fd().value())) {
      report_error("Could not initialize DTLS context in SCTP gateway. if={}", node_cfg.if_name);
    }
    logger.debug("Created DTLS context. if={} cert={}", node_cfg.if_name, node_cfg.dtls_cfg->cert_filename);
  }

  sctp_assoc_t assoc_id           = 0;
  bool         connection_success = socket.connectx(resolved_addrs, assoc_id);

  if (not connection_success or assoc_id == 0) {
    if (not reuse_socket) {
      // Connection failed, make sure the just created socket is deleted.
      socket.close();
    }

    auto        end    = std::chrono::steady_clock::now();
    auto        now_ms = std::chrono::duration_cast<std::chrono::milliseconds>(end - start);
    std::string cause  = ::strerror(errno);
    if (errno == 0) {
      cause = "IO broker could not register socket";
    }
    handle_connect_failure(fmt::format("error=\"{}\" timeout={}ms", cause, now_ms.count()));
    return nullptr;
  }

  // Create objects representing state of the client.
  recv_handler = std::move(recv_handler_);

  // Determine actual connected peer addresses via sctp_getpaddrs.
  std::vector<transport_layer_address> peer_addrs;
  struct sockaddr*                     paddrs = nullptr;

  int paddr_count = ::sctp_getpaddrs(socket.fd().value(), assoc_id, &paddrs);
  if (paddr_count > 0 && paddrs != nullptr) {
    const sockaddr* current = paddrs;
    for (int i = 0; i < paddr_count; ++i) {
      if (current->sa_family != AF_INET && current->sa_family != AF_INET6) {
        break;
      }
      socklen_t peer_len = (current->sa_family == AF_INET) ? sizeof(sockaddr_in) : sizeof(sockaddr_in6);
      peer_addrs.push_back(transport_layer_address::create_from_sockaddr(*current, peer_len));
      current = reinterpret_cast<const sockaddr*>(reinterpret_cast<const uint8_t*>(current) + peer_len);
    }
    ::sctp_freepaddrs(paddrs);
  }

  if (peer_addrs.empty()) {
    handle_connect_failure("Failed to get peer addresses.");
    return nullptr;
  }

  {
    // Save server address and create a shutdown context flag.
    std::unique_lock<std::mutex> lock(connection_mutex);
    server_addr       = peer_addrs[0];
    current_assoc_id  = assoc_id;
    live_fd->store(socket.fd().value(), std::memory_order_release);
    shutdown_received = std::make_shared<std::atomic<bool>>(false);
  }

  // Log configured and established addresses.
  {
    std::vector<std::string> established_addrs;
    established_addrs.reserve(peer_addrs.size());
    for (const auto& peer_addr : peer_addrs) {
      established_addrs.push_back(peer_addr.to_string());
    }

    // Report how long the connection took to establish, if it was retried.
    const std::string retry_info = nof_consecutive_connect_failures == 0
                                       ? std::string{}
                                       : fmt::format(" after {} failed attempt{}",
                                                     nof_consecutive_connect_failures,
                                                     nof_consecutive_connect_failures == 1 ? "" : "s");

    // fmt::format of fmt::join view is required before passing to the logger, otherwise TSAN may report use-after-free.
    logger.info("{}: SCTP connection to {} established{}. Configured: [{}]:{}, established: [{}]",
                node_cfg.if_name,
                client_cfg.dest_name,
                retry_info,
                fmt::format("{}", fmt::join(client_cfg.connect_addresses, ", ")),
                client_cfg.connect_port,
                fmt::format("{}", fmt::join(established_addrs, ", ")));
  }

  dtls_connect();

  // Register the socket in the IO broker.
  socket.release();
  io_sub = broker.register_fd(
      unique_fd(socket.fd().value()),
      io_rx_executor,
      [this]() { receive(); },
      [this](io_broker::error_code code) {
        std::string cause = fmt::format("IO error code={}", (int)code);
        handle_connection_terminated(cause);
      });
  if (not io_sub.registered()) {
    // IO subscription failed.
    {
      std::unique_lock<std::mutex> lock(connection_mutex);
      server_addr = {};
      shutdown_received.reset();
    }
    if (not reuse_socket) {
      socket.close();
    }
    recv_handler.reset();
    return nullptr;
  }

  // The connection is up, so a failure of a future one is worth announcing again.
  nof_consecutive_connect_failures = 0;

  return std::make_unique<sctp_send_notifier>(*this, peer_addrs[0]);
}

void sctp_network_client_impl::handle_connect_failure(const std::string& cause)
{
  // fmt::format of the fmt::join view is required before passing it to the logger, otherwise TSAN may report a
  // use-after-free.
  const std::string msg = fmt::format("{}: Failed to connect to {} on [{}]:{}. {}",
                                      node_cfg.if_name,
                                      client_cfg.dest_name,
                                      fmt::format("{}", fmt::join(client_cfg.connect_addresses, ", ")),
                                      client_cfg.connect_port,
                                      cause);

  ++nof_consecutive_connect_failures;

  if (nof_consecutive_connect_failures == 1) {
    // First failure of this outage. Announce it in STDOUT as well, so that it is not missed. A failure that is not
    // retried is final, so it is reported as an error.
    fmt::print("{}\n", msg);
    if (client_cfg.connection_is_retried) {
      logger.warning("{}", msg);
    } else {
      logger.error("{}", msg);
    }
    return;
  }

  // The connection is being retried. Only report once every period, so that the log is not flooded but a lasting
  // outage stays visible.
  if (nof_consecutive_connect_failures % connect_failure_log_period == 0) {
    logger.warning("{} Attempt {}.", msg, nof_consecutive_connect_failures);
    return;
  }

  logger.debug("{}", msg);
}

void sctp_network_client_impl::receive()
{
  if (not node_cfg.dtls_cfg.has_value() || shutdown_received->load()) {
    receive_plain();
  } else {
    receive_dtls();
  }
}

void sctp_network_client_impl::receive_plain()
{
  struct sctp_sndrcvinfo                            sri       = {};
  int                                               msg_flags = 0;
  std::array<uint8_t, network_gateway_sctp_max_len> temp_recv_buffer;

  // fromlen is an in/out variable in sctp_recvmsg.
  sockaddr_storage msg_src_addr;
  socklen_t        msg_src_addrlen = sizeof(msg_src_addr);

  int rx_bytes = ::sctp_recvmsg(socket.fd().value(),
                                temp_recv_buffer.data(),
                                temp_recv_buffer.size(),
                                reinterpret_cast<sockaddr*>(&msg_src_addr),
                                &msg_src_addrlen,
                                &sri,
                                &msg_flags);

  // Handle error.
  if (rx_bytes == -1) {
    if (errno != EAGAIN) {
      std::string cause = fmt::format("Error reading from SCTP socket: {}", ::strerror(errno));
      handle_connection_terminated(cause);
    } else {
      if (!node_cfg.non_blocking_mode) {
        logger.debug("{}: Socket timeout reached", node_cfg.if_name);
      }
    }
    return;
  }

  if (rx_bytes == 0) {
    logger.debug("{}: Received EOF. Terminating association", node_cfg.if_name);
    handle_connection_terminated("Received SCTP EOF");
    return;
  }

  span<const uint8_t> payload(temp_recv_buffer.data(), rx_bytes);
  if (msg_flags & MSG_NOTIFICATION) {
    handle_notification(payload);
  } else {
    handle_data(payload);
  }
}

void sctp_network_client_impl::receive_dtls()
{
  if (ssl == nullptr) {
    return;
  }
  if (not ssl->is_init_finished()) {
    /// Client is used in blocking mode. As such initialization must be finished by now.
    return;
  }

  expected<byte_buffer, dtls_ssl_read_error> plain = ssl->receive();
  if (not plain.has_value()) {
    logger.warning("DTLS receive returned error. err={}", plain.error());
    return;
  }

  recv_handler->on_new_sdu(std::move(plain.value()));
}

void sctp_network_client_impl::handle_dtls_notification(const union sctp_notification* notif, int assoc)
{
  logger.debug("{}: received SCTP notification from DTLS association. type={}",
               node_cfg.if_name,
               static_cast<sctp_sn_type>(notif->sn_header.sn_type));

  if (notif->sn_header.sn_length > sizeof(sctp_notification)) {
    logger.error("{}: received SCTP notification with larger length then allowed. type={} len={}",
                 node_cfg.if_name,
                 static_cast<sctp_sn_type>(notif->sn_header.sn_type),
                 notif->sn_header.sn_length);
    return;
  }

  // Copy notification from DTLS buffers to our own.
  std::vector<uint8_t> payload;
  payload.resize(notif->sn_header.sn_length);
  memcpy(payload.data(), notif, payload.size());

  handle_notification(payload);
}

void sctp_network_client_impl::handle_connection_shutdown(const char* cause)
{
  // Signal that the upper layer sender should stop sending new SCTP data (including the EOF, which would fail
  // anyway).
  bool prev = shutdown_received->exchange(true);

  if (not prev and cause != nullptr) {
    // The SCTP sender (the upper layers) didn't yet close the connection.
    logger.info("{}: SCTP connection was shut down. Cause: {}", node_cfg.if_name, cause);
  }
}

void sctp_network_client_impl::dtls_connect()
{
  if (ssl_enabled) {
    ssl = create_dtls_ssl(dtls_ssl_config{dtls_mode::client, 0}, {*dtls_ctxt, *this});
    if (not ssl->init(socket.fd().value())) {
      logger.error("{} assoc={}: Could not initialize DTLS context for new association", node_cfg.if_name, 0);
      /// Remove association as if it was lost. Do it directly, as we are running in the app executor already.
      handle_connection_shutdown("DTLS initialization error");
      return;
    }
  }
}

void sctp_network_client_impl::handle_connection_terminated(const std::string& cause)
{
  {
    std::lock_guard<std::mutex> lock(connection_mutex);
    if (server_addr.empty()) {
      return;
    }
  }

  logger.info("{}: {}. Notifying connection drop to upper layers", node_cfg.if_name, cause);

  // Notify SCTP sender that there is no need to send EOF.
  if (shutdown_received != nullptr) {
    shutdown_received->store(true);
  }

  // Notify the connection drop to the upper layers.
  recv_handler.reset();

  // Unsubscribe from listening to new IO events and clear the released socket wrapper so reconnect creates a new fd.
  io_sub.reset();
  socket = sctp_socket{};

  // Erase server_addr and notify dtor that connection is closed.
  std::unique_lock<std::mutex> lock(connection_mutex);
  server_addr       = {};
  current_assoc_id  = 0;
  live_fd->store(-1, std::memory_order_release);
  shutdown_received = nullptr;
  connection_cvar.notify_one();
}

void sctp_network_client_impl::set_local_bind_addresses(std::vector<std::string> bind_addrs)
{
  std::lock_guard<std::mutex> lock(connection_mutex);
  node_cfg.bind_addresses = std::move(bind_addrs);
}

void sctp_network_client_impl::set_abort_on_close(bool enable)
{
  abort_on_close->store(enable, std::memory_order_release);
}

void sctp_network_client_impl::force_abort_connection()
{
  {
    std::lock_guard<std::mutex> lock(connection_mutex);
    if (server_addr.empty()) {
      return;
    }
  }
  const int cur_fd = live_fd->load(std::memory_order_acquire);
  if (cur_fd >= 0) {
    struct linger sl{1, 0};
    ::setsockopt(cur_fd, SOL_SOCKET, SO_LINGER, &sl, sizeof(sl));
  }
  handle_connection_terminated("Controlled F1-C TNL migration abort");
}

namespace {

#ifdef __linux__
void append_rtattr(struct nlmsghdr* nlh, size_t max_len, unsigned short type, const void* data, size_t data_len)
{
  const size_t rta_len = RTA_LENGTH(data_len);
  if (NLMSG_ALIGN(nlh->nlmsg_len) + RTA_ALIGN(rta_len) > max_len) {
    return;
  }
  auto* rta     = reinterpret_cast<struct rtattr*>(reinterpret_cast<uint8_t*>(nlh) + NLMSG_ALIGN(nlh->nlmsg_len));
  rta->rta_type = type;
  rta->rta_len  = static_cast<unsigned short>(rta_len);
  if (data_len > 0 && data != nullptr) {
    std::memcpy(RTA_DATA(rta), data, data_len);
  }
  nlh->nlmsg_len = static_cast<uint32_t>(NLMSG_ALIGN(nlh->nlmsg_len) + RTA_ALIGN(rta_len));
}

bool ifindex_owns_ipv4(int oif, uint32_t ipv4_be)
{
  if (oif <= 0 || ipv4_be == 0) {
    return false;
  }
  char ifname[IF_NAMESIZE] = {};
  if (::if_indextoname(static_cast<unsigned>(oif), ifname) == nullptr) {
    return false;
  }
  struct ifaddrs* ifas = nullptr;
  if (::getifaddrs(&ifas) != 0 || ifas == nullptr) {
    return false;
  }
  bool matched = false;
  for (const struct ifaddrs* ifa = ifas; ifa != nullptr; ifa = ifa->ifa_next) {
    if (ifa->ifa_name == nullptr || ifa->ifa_addr == nullptr) {
      continue;
    }
    if ((ifa->ifa_flags & IFF_LOOPBACK) != 0) {
      continue;
    }
    if (ifa->ifa_addr->sa_family == AF_INET && std::strcmp(ifa->ifa_name, ifname) == 0) {
      const auto* sin4 = reinterpret_cast<const struct sockaddr_in*>(ifa->ifa_addr);
      if (sin4->sin_addr.s_addr == ipv4_be) {
        matched = true;
        break;
      }
    }
  }
  ::freeifaddrs(ifas);
  return matched;
}

/// If the kernel has an explicit /32 host route to \c dst_ipv4_be on the interface owning \c new_src_ipv4_be,
/// atomically update its preferred source (RTA_PREFSRC) to \c new_src_ipv4_be before SCTP ADDIP fires ASCONF so
/// ASCONF goes out with the new source IP and ASCONF_ACK returns over the migrated backhaul path.
void refresh_ipv4_host_route_prefsrc(uint32_t                dst_ipv4_be,
                                     uint32_t                new_src_ipv4_be,
                                     ocudulog::basic_logger& logger,
                                     const std::string&      if_name)
{
  if (dst_ipv4_be == 0 || new_src_ipv4_be == 0) {
    return;
  }
  const int nl_fd = ::socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
  if (nl_fd < 0) {
    return;
  }
  struct timeval tv{0, 200000};
  ::setsockopt(nl_fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

  alignas(NLMSG_ALIGNTO) uint8_t req_buf[256] = {};
  auto*                          nlh          = reinterpret_cast<struct nlmsghdr*>(req_buf);
  nlh->nlmsg_len                              = NLMSG_LENGTH(sizeof(struct rtmsg));
  nlh->nlmsg_type                             = RTM_GETROUTE;
  nlh->nlmsg_flags                            = NLM_F_REQUEST;
  nlh->nlmsg_seq                              = 1;

  auto* rtm           = reinterpret_cast<struct rtmsg*>(NLMSG_DATA(nlh));
  rtm->rtm_family     = AF_INET;
  rtm->rtm_dst_len    = 32;
  rtm->rtm_table      = RT_TABLE_UNSPEC;
  append_rtattr(nlh, sizeof(req_buf), RTA_DST, &dst_ipv4_be, sizeof(dst_ipv4_be));

  if (::send(nl_fd, req_buf, nlh->nlmsg_len, 0) < 0) {
    ::close(nl_fd);
    return;
  }

  alignas(NLMSG_ALIGNTO) uint8_t resp_buf[4096] = {};
  const ssize_t                  n              = ::recv(nl_fd, resp_buf, sizeof(resp_buf), 0);
  if (n <= 0) {
    ::close(nl_fd);
    return;
  }

  int      oif     = 0;
  uint32_t gw      = 0;
  bool     has_gw  = false;
  uint32_t prefsrc = 0;
  uint32_t table   = RT_TABLE_MAIN;
  bool     is_host = false;

  int rem = static_cast<int>(n);
  for (auto* r_nlh = reinterpret_cast<struct nlmsghdr*>(resp_buf); NLMSG_OK(r_nlh, rem);
       r_nlh       = NLMSG_NEXT(r_nlh, rem)) {
    if (r_nlh->nlmsg_type != RTM_NEWROUTE) {
      continue;
    }
    const auto* r_rtm = reinterpret_cast<const struct rtmsg*>(NLMSG_DATA(r_nlh));
    if (r_rtm->rtm_family != AF_INET || r_rtm->rtm_dst_len != 32 || r_rtm->rtm_type != RTN_UNICAST) {
      continue;
    }
    is_host     = true;
    table       = r_rtm->rtm_table;
    int rta_len = static_cast<int>(RTM_PAYLOAD(r_nlh));
    for (const struct rtattr* rta = RTM_RTA(r_rtm); RTA_OK(rta, rta_len); rta = RTA_NEXT(rta, rta_len)) {
      if (rta->rta_type == RTA_OIF && RTA_PAYLOAD(rta) >= sizeof(int)) {
        std::memcpy(&oif, RTA_DATA(rta), sizeof(oif));
      } else if (rta->rta_type == RTA_GATEWAY && RTA_PAYLOAD(rta) >= sizeof(uint32_t)) {
        std::memcpy(&gw, RTA_DATA(rta), sizeof(gw));
        has_gw = true;
      } else if (rta->rta_type == RTA_PREFSRC && RTA_PAYLOAD(rta) >= sizeof(uint32_t)) {
        std::memcpy(&prefsrc, RTA_DATA(rta), sizeof(prefsrc));
      } else if (rta->rta_type == RTA_TABLE && RTA_PAYLOAD(rta) >= sizeof(uint32_t)) {
        std::memcpy(&table, RTA_DATA(rta), sizeof(table));
      }
    }
    break;
  }

  if (!is_host || oif <= 0 || prefsrc == new_src_ipv4_be || !ifindex_owns_ipv4(oif, new_src_ipv4_be)) {
    ::close(nl_fd);
    return;
  }

  alignas(NLMSG_ALIGNTO) uint8_t upd_buf[256] = {};
  auto*                          u_nlh        = reinterpret_cast<struct nlmsghdr*>(upd_buf);
  u_nlh->nlmsg_len                            = NLMSG_LENGTH(sizeof(struct rtmsg));
  u_nlh->nlmsg_type                           = RTM_NEWROUTE;
  u_nlh->nlmsg_flags                          = NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE;
  u_nlh->nlmsg_seq                            = 2;

  auto* u_rtm        = reinterpret_cast<struct rtmsg*>(NLMSG_DATA(u_nlh));
  u_rtm->rtm_family  = AF_INET;
  u_rtm->rtm_dst_len = 32;
  u_rtm->rtm_table   = static_cast<unsigned char>(table <= 255U ? table : RT_TABLE_MAIN);
  u_rtm->rtm_protocol = RTPROT_BOOT;
  u_rtm->rtm_scope    = has_gw ? RT_SCOPE_UNIVERSE : RT_SCOPE_LINK;
  u_rtm->rtm_type     = RTN_UNICAST;

  append_rtattr(u_nlh, sizeof(upd_buf), RTA_DST, &dst_ipv4_be, sizeof(dst_ipv4_be));
  append_rtattr(u_nlh, sizeof(upd_buf), RTA_OIF, &oif, sizeof(oif));
  if (has_gw) {
    append_rtattr(u_nlh, sizeof(upd_buf), RTA_GATEWAY, &gw, sizeof(gw));
  }
  append_rtattr(u_nlh, sizeof(upd_buf), RTA_PREFSRC, &new_src_ipv4_be, sizeof(new_src_ipv4_be));
  if (table > 255U) {
    append_rtattr(u_nlh, sizeof(upd_buf), RTA_TABLE, &table, sizeof(table));
  }

  if (::send(nl_fd, upd_buf, u_nlh->nlmsg_len, 0) >= 0) {
    alignas(NLMSG_ALIGNTO) uint8_t ack_buf[512] = {};
    const ssize_t                  an             = ::recv(nl_fd, ack_buf, sizeof(ack_buf), 0);
    if (an > 0) {
      const auto* ack_nlh = reinterpret_cast<const struct nlmsghdr*>(ack_buf);
      if (NLMSG_OK(ack_nlh, static_cast<size_t>(an)) && ack_nlh->nlmsg_type == NLMSG_ERROR) {
        const auto* err = reinterpret_cast<const struct nlmsgerr*>(NLMSG_DATA(ack_nlh));
        if (err->error == 0) {
          char src_buf[INET_ADDRSTRLEN] = {};
          ::inet_ntop(AF_INET, &new_src_ipv4_be, src_buf, sizeof(src_buf));
          logger.debug("{}: Refreshed host route prefsrc to {} before SCTP ADDIP", if_name, src_buf);
        }
      }
    }
  }
  ::close(nl_fd);
}
#else
void refresh_ipv4_host_route_prefsrc(uint32_t, uint32_t, ocudulog::basic_logger&, const std::string&) {}
#endif

} // namespace

bool sctp_network_client_impl::migrate_local_address(const std::string& new_ip)
{
  if (new_ip.empty()) {
    return false;
  }

  int          fd           = -1;
  sctp_assoc_t assoc_id     = 0;
  uint32_t     peer_ipv4_be = 0;
  {
    std::lock_guard<std::mutex> lock(connection_mutex);
    node_cfg.bind_addresses = {new_ip};
    fd                      = socket.fd().value();
    assoc_id                = current_assoc_id;
    if (not socket.is_open() or fd < 0 or assoc_id == 0 or server_addr.empty()) {
      logger.info("{}: SCTP ADDIP deferred/unavailable (socket_open={} assoc_id={})",
                  node_cfg.if_name,
                  socket.is_open(),
                  assoc_id);
      return false;
    }
    if (const auto peer_native = server_addr.native();
        peer_native.addr != nullptr && peer_native.addr->sa_family == AF_INET) {
      peer_ipv4_be = reinterpret_cast<const struct sockaddr_in*>(peer_native.addr)->sin_addr.s_addr;
    }
  }

  struct sockaddr_storage local_ss{};
  socklen_t               local_len  = sizeof(local_ss);
  uint16_t                local_port = htons(node_cfg.bind_port);
  if (::getsockname(fd, reinterpret_cast<struct sockaddr*>(&local_ss), &local_len) == 0 &&
      local_ss.ss_family == AF_INET) {
    local_port = reinterpret_cast<const struct sockaddr_in*>(&local_ss)->sin_port;
  }

  struct sockaddr_in new_sin{};
  new_sin.sin_family = AF_INET;
  new_sin.sin_port   = local_port;
  if (::inet_pton(AF_INET, new_ip.c_str(), &new_sin.sin_addr) != 1) {
    logger.warning("{}: Invalid IPv4 address '{}' for SCTP ADDIP migration", node_cfg.if_name, new_ip);
    return false;
  }

  // No-op if new_ip is already bound to this association/socket (prevents sctp_bindx ADD_ADDR EINVAL),
  // while recording prior bound IPv4 addresses for best-effort cleanup after ADDIP.
  std::vector<struct sockaddr_in> old_ipv4_addrs;
  struct sockaddr*                laddrs     = nullptr;
  const int                       nof_laddrs = ::sctp_getladdrs(fd, assoc_id, &laddrs);
  if (nof_laddrs > 0 && laddrs != nullptr) {
    bool        already_bound = false;
    const char* ptr           = reinterpret_cast<const char*>(laddrs);
    for (int i = 0; i < nof_laddrs; ++i) {
      const auto* sa = reinterpret_cast<const struct sockaddr*>(ptr);
      if (sa->sa_family == AF_INET) {
        const auto* sin4 = reinterpret_cast<const struct sockaddr_in*>(sa);
        if (sin4->sin_addr.s_addr == new_sin.sin_addr.s_addr) {
          already_bound = true;
        } else if (sin4->sin_addr.s_addr != htonl(INADDR_ANY)) {
          old_ipv4_addrs.push_back(*sin4);
        }
        ptr += sizeof(struct sockaddr_in);
      } else if (sa->sa_family == AF_INET6) {
        ptr += sizeof(struct sockaddr_in6);
      } else {
        break;
      }
    }
    ::sctp_freeladdrs(laddrs);
    if (already_bound) {
      logger.debug("{}: Local address {} is already bound on SCTP socket (assoc_id={}); skipping migration",
                   node_cfg.if_name,
                   new_ip,
                   assoc_id);
      return true;
    }
  }

  if (peer_ipv4_be != 0) {
    refresh_ipv4_host_route_prefsrc(peer_ipv4_be, new_sin.sin_addr.s_addr, logger, node_cfg.if_name);
  }

  if (::sctp_bindx(fd, reinterpret_cast<struct sockaddr*>(&new_sin), 1, SCTP_BINDX_ADD_ADDR) != 0) {
    logger.warning("{}: sctp_bindx(SCTP_BINDX_ADD_ADDR, {}) failed: {}", node_cfg.if_name, new_ip, ::strerror(errno));
    return false;
  }

  struct sctp_setpeerprim setpp{};
  setpp.sspp_assoc_id = assoc_id;
  std::memcpy(&setpp.sspp_addr, &new_sin, sizeof(new_sin));
  if (::setsockopt(fd, IPPROTO_SCTP, SCTP_SET_PEER_PRIMARY_ADDR, &setpp, sizeof(setpp)) != 0) {
    logger.warning("{}: setsockopt(SCTP_SET_PEER_PRIMARY_ADDR, {}) failed: {}",
                   node_cfg.if_name,
                   new_ip,
                   ::strerror(errno));
    return false;
  }

  // Best-effort removal of superseded local IPv4 address(es) so peer drops stale BH path cleanly.
  for (struct sockaddr_in old_sin : old_ipv4_addrs) {
    if (::sctp_bindx(fd, reinterpret_cast<struct sockaddr*>(&old_sin), 1, SCTP_BINDX_REM_ADDR) != 0) {
      logger.debug("{}: best-effort sctp_bindx(SCTP_BINDX_REM_ADDR) deferred/skipped: {}",
                   node_cfg.if_name,
                   ::strerror(errno));
    }
  }

  logger.info("F1-C SCTP migrated local address to {} (assoc_id={}, port={})",
              new_ip,
              assoc_id,
              ntohs(local_port));
  return true;
}

bool sctp_network_client_impl::add_local_address(const std::string& add_ip)
{
  if (add_ip.empty()) {
    return false;
  }

  int          fd       = -1;
  sctp_assoc_t assoc_id = 0;
  {
    std::lock_guard<std::mutex> lock(connection_mutex);
    if (std::find(node_cfg.bind_addresses.begin(), node_cfg.bind_addresses.end(), add_ip) ==
        node_cfg.bind_addresses.end()) {
      node_cfg.bind_addresses.push_back(add_ip);
    }
    fd       = socket.fd().value();
    assoc_id = current_assoc_id;
    if (not socket.is_open() or fd < 0) {
      return false;
    }
  }

  struct sockaddr_storage local_ss{};
  socklen_t               local_len  = sizeof(local_ss);
  uint16_t                local_port = htons(node_cfg.bind_port);
  if (::getsockname(fd, reinterpret_cast<struct sockaddr*>(&local_ss), &local_len) == 0 &&
      local_ss.ss_family == AF_INET) {
    local_port = reinterpret_cast<const struct sockaddr_in*>(&local_ss)->sin_port;
  }

  struct sockaddr_in add_sin{};
  add_sin.sin_family = AF_INET;
  add_sin.sin_port   = local_port;
  if (::inet_pton(AF_INET, add_ip.c_str(), &add_sin.sin_addr) != 1) {
    logger.warning("{}: Invalid IPv4 address '{}' for SCTP ADD_ADDR", node_cfg.if_name, add_ip);
    return false;
  }

  // Idempotent check: skip if already bound so SCTP_BINDX_ADD_ADDR does not fail with EINVAL.
  struct sockaddr* laddrs     = nullptr;
  const int        nof_laddrs = ::sctp_getladdrs(fd, assoc_id, &laddrs);
  if (nof_laddrs > 0 && laddrs != nullptr) {
    bool        already_bound = false;
    const char* ptr           = reinterpret_cast<const char*>(laddrs);
    for (int i = 0; i < nof_laddrs; ++i) {
      const auto* sa = reinterpret_cast<const struct sockaddr*>(ptr);
      if (sa->sa_family == AF_INET) {
        const auto* sin4 = reinterpret_cast<const struct sockaddr_in*>(sa);
        if (sin4->sin_addr.s_addr == add_sin.sin_addr.s_addr) {
          already_bound = true;
          break;
        }
        ptr += sizeof(struct sockaddr_in);
      } else if (sa->sa_family == AF_INET6) {
        ptr += sizeof(struct sockaddr_in6);
      } else {
        break;
      }
    }
    ::sctp_freeladdrs(laddrs);
    if (already_bound) {
      return true;
    }
  }

  if (::sctp_bindx(fd, reinterpret_cast<struct sockaddr*>(&add_sin), 1, SCTP_BINDX_ADD_ADDR) != 0) {
    logger.warning("{}: sctp_bindx(SCTP_BINDX_ADD_ADDR, {}) failed: {}", node_cfg.if_name, add_ip, ::strerror(errno));
    return false;
  }

  logger.info("F1-C SCTP added secondary multihomed local address {} (assoc_id={}, port={})",
              add_ip,
              assoc_id,
              ntohs(local_port));
  return true;
}

void sctp_network_client_impl::handle_data(span<const uint8_t> payload)
{
  logger.debug("{}: Received {} bytes", node_cfg.if_name, payload.size());

  // Note: For SCTP, we avoid byte buffer allocation failures by resorting to fallback allocation.
  recv_handler->on_new_sdu(byte_buffer{byte_buffer::fallback_allocation_tag{}, payload});
}

void sctp_network_client_impl::handle_notification(span<const uint8_t> payload)
{
  const auto* notif = reinterpret_cast<const union sctp_notification*>(payload.data());
  if (not validate_and_log_sctp_notification(payload)) {
    // Handle error.
    handle_connection_terminated("Received invalid message");
    return;
  }

  switch (notif->sn_header.sn_type) {
    case SCTP_ASSOC_CHANGE: {
      const struct sctp_assoc_change* n = &notif->sn_assoc_change;
      switch (n->sac_state) {
        case SCTP_COMM_UP:
          break;
        case SCTP_COMM_LOST:
          handle_connection_terminated("Communication to the server was lost");
          break;
        case SCTP_SHUTDOWN_COMP:
          handle_connection_terminated("Received SCTP shutdown completed");
          break;
        case SCTP_CANT_STR_ASSOC:
          handle_connection_terminated("Can't start association");
          break;
        default:
          break;
      }
      break;
    }
    case SCTP_SHUTDOWN_EVENT: {
      handle_connection_shutdown("Server closed SCTP association");
      break;
    }
    default:
      break;
  }
}

std::unique_ptr<sctp_network_client> sctp_network_client_impl::create(const sctp_network_connector_config& sctp_cfg,
                                                                      io_broker&                           broker_,
                                                                      task_executor& io_rx_executor)
{
  // Validate arguments.
  if (sctp_cfg.if_name.empty()) {
    ocudulog::fetch_basic_logger("SCTP-GW").error("Cannot create SCTP client. Cause: No name was provided");
    return nullptr;
  }

  // Create a SCTP client instance.
  std::unique_ptr<sctp_network_client_impl> client{new sctp_network_client_impl(sctp_cfg, broker_, io_rx_executor)};
  return client;
}
