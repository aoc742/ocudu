// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI

#pragma once

#include "ocudu/gateways/network_gateway.h"
#include "ocudu/gateways/udp_network_gateway_metrics.h"
#include "ocudu/support/io/io_broker.h"
#include <cstdint>
#include <netdb.h>
#include <optional>

struct sockaddr_storage;

namespace ocudu {

struct udp_network_gateway_config : common_network_gateway_config {
  /// Name provided to the interface node.
  std::string if_name;
  /// Bind address to use for the socket. If left empty, the socket can only be used with an implicit `bind()` using
  /// `connect()`.
  std::string            bind_address;
  unsigned               rx_max_mmsg              = 256;
  unsigned               tx_qsize                 = 4096;
  unsigned               tx_max_mmsg              = 256;
  unsigned               tx_max_segments          = 256;
  float                  pool_occupancy_threshold = 0.9;
  std::optional<uint8_t> dscp;
  /// Optional maximum outbound UDP payload length in bytes to stay below CSfC outer IPsec/GRE/ESP tunnel MTU.
  std::optional<uint32_t> csfc_mtu_clamp_bytes;
  std::string             ext_bind_addr = "auto";
  bool                    warn_on_drop  = false; ///< Log a warning instead of an info message whenever a PDU is dropped.
};

/// Per-PDU QoS parameters for UDP socket ancillary transmission (DSCP and IPv6 Flow Label).
struct udp_tx_qos_params {
  std::optional<uint8_t>  dscp;
  std::optional<uint32_t> ipv6_flow_label;
};

/// Interface to inject PDUs into gateway entity.
class udp_network_gateway_data_handler
{
public:
  virtual ~udp_network_gateway_data_handler() = default;

  /// \brief handle_pdu Transmit a new PDU.
  /// \param pdu The PDU to be transmitted.
  /// \param dest_addr The destination address of that PDU.
  virtual void handle_pdu(byte_buffer pdu, const sockaddr_storage& dest_addr) = 0;

  /// \brief handle_pdu Transmit a new PDU with optional per-PDU DSCP and IPv6 Flow Label.
  virtual void handle_pdu(byte_buffer pdu, const sockaddr_storage& dest_addr, udp_tx_qos_params qos_params)
  {
    (void)qos_params;
    handle_pdu(std::move(pdu), dest_addr);
  }
};

/// Interface to trigger bind/listen/connect operations on gateway socket.
class udp_network_gateway_controller
{
public:
  virtual ~udp_network_gateway_controller() = default;

  /// \brief Create and bind the configured address and port.
  virtual bool create_and_bind() = 0;

  /// \brief Trigger receive call on socket.
  virtual void receive() = 0;

  /// \brief Return socket file descriptor.
  virtual int get_socket_fd() = 0;

  /// \brief Return the port to which the socket is bound.
  ///
  /// In case the gateway was configured to bind to port 0, i.e. the operating system shall pick a random free port,
  /// this function can be used to get the actual port number.
  virtual std::optional<uint16_t> get_bind_port() const = 0;

  /// \brief Return the address to which the socket is bound.
  ///
  /// In case the gateway was configured to use a hostname,
  /// this function can be used to get the actual IP address in string form.
  virtual bool get_bind_address(std::string& ip_address) const = 0;

  /// \brief Register the UDP gateway in the IO broker for automatic handling of notifications.
  virtual bool subscribe_to(io_broker& broker) = 0;

  /// \brief Return the traffic counters of the socket, counted since the gateway was created.
  ///
  /// Thread-safe: it may be called from any execution context while the gateway transmits and receives.
  virtual udp_network_gateway_metrics get_metrics() const = 0;

  /// \brief Stop the UDP gateway.
  ///
  /// This will make sure that no more packets will be enqueued for transmission to ensure safe destruction.
  virtual void stop() = 0;

  /// \brief Dynamically update the external source IPv4 address used in IP_PKTINFO / bind-address queries.
  virtual void update_ext_bind_addr(const std::string& new_ip) { (void)new_ip; }
};

class udp_network_gateway : public udp_network_gateway_data_handler, public udp_network_gateway_controller
{};

} // namespace ocudu
