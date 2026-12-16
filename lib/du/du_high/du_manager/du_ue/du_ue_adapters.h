// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#pragma once

#include "ocudu/bap/bap_entity.h"
#include "ocudu/f1ap/du/f1c_bearer.h"
#include "ocudu/f1ap/du/f1c_rx_sdu_notifier.h"
#include "ocudu/f1u/du/f1u_gateway.h"
#include "ocudu/f1u/du/f1u_rx_sdu_notifier.h"
#include "ocudu/mac/mac_sdu_handler.h"
#include "ocudu/mac/mac_ue_control_information_handler.h"
#include "ocudu/ran/logical_channel/lcid.h"
#include "ocudu/rlc/rlc_rx.h"
#include "ocudu/rlc/rlc_tx.h"

namespace ocudu {
namespace odu {

// F1AP

/// \brief Adapter to connect F1AP Rx SDU notifier to RLC Tx SDU handler.
class f1c_rx_sdu_rlc_adapter final : public f1c_rx_sdu_notifier
{
public:
  void connect(rlc_tx_upper_layer_data_interface& rlc_tx_) { rlc_tx = &rlc_tx_; }

  void disconnect();

  void on_new_sdu(byte_buffer pdu) override
  {
    ocudu_assert(rlc_tx != nullptr, "RLC Tx PDU notifier is disconnected");

    rlc_tx->handle_sdu(std::move(pdu), /* is_retx = */ false);
  }

private:
  rlc_tx_upper_layer_data_interface* rlc_tx = nullptr;
};

// F1-U

/// \brief Adapter to connect F1-U Rx SDU notifier to RLC Tx SDU handler.
class f1u_rx_rlc_sdu_adapter final : public f1u_rx_sdu_notifier
{
public:
  void connect(rlc_tx_upper_layer_data_interface& rlc_tx_) { rlc_tx = &rlc_tx_; }

  /// \brief Stop forwarding SDUs to the RLC layer.
  void disconnect();

  void on_new_sdu(byte_buffer sdu, bool is_retx) override
  {
    ocudu_assert(rlc_tx != nullptr, "RLC Tx SDU notifier is disconnected");
    rlc_tx->handle_sdu(std::move(sdu), is_retx);
  }

  void on_discard_sdu(uint32_t pdcp_sn_start, uint32_t block_size) override
  {
    rlc_tx->discard_sdu(pdcp_sn_start, block_size);
  }

private:
  rlc_tx_upper_layer_data_interface* rlc_tx = nullptr;
};

// F1-U Gateway
class f1u_gateway_nru_rx_adapter final : public f1u_du_gateway_bearer_rx_notifier
{
public:
  void connect(odu::f1u_rx_pdu_handler& nru_rx_) { nru_rx = &nru_rx_; }

  /// \brief Stop forwarding SDUs to the RLC layer.
  void disconnect();

  void on_new_pdu(nru_dl_message msg) override
  {
    ocudu_assert(nru_rx != nullptr, "NR-U RX PDU notifier is disconnected");
    nru_rx->handle_pdu(std::move(msg));
  }

private:
  odu::f1u_rx_pdu_handler* nru_rx = nullptr;
};

// RLC
class rlc_rx_rrc_sdu_adapter : public rlc_rx_upper_layer_data_notifier
{
public:
  void connect(f1c_bearer& bearer_) { f1bearer = &bearer_; }

  void disconnect();

  void on_new_sdu(byte_buffer_chain pdu) override
  {
    ocudu_assert(f1bearer != nullptr, "RLC Rx Bearer notifier is disconnected");
    f1bearer->handle_sdu(std::move(pdu));
  }

private:
  f1c_bearer* f1bearer = nullptr;
};

class rlc_f1u_tx_sdu_adapter : public rlc_rx_upper_layer_data_notifier
{
public:
  void connect(f1u_tx_sdu_handler& bearer_) { f1bearer = &bearer_; }

  void disconnect();

  void on_new_sdu(byte_buffer_chain sdu) override
  {
    ocudu_assert(f1bearer != nullptr, "RLC Rx bearer notifier is disconnected");
    f1bearer->handle_sdu(std::move(sdu));
  }

private:
  f1u_tx_sdu_handler* f1bearer = nullptr;
};

class rlc_f1c_tx_data_notifier : public rlc_tx_upper_layer_data_notifier
{
public:
  void connect(f1c_bearer& bearer_) { bearer.store(&bearer_, std::memory_order_relaxed); }

  void disconnect();

  void on_transmitted_sdu(uint32_t max_deliv_pdcp_sn, uint32_t desired_buf_size) override
  {
    f1c_bearer* b = bearer.load(std::memory_order_relaxed);
    ocudu_assert(b != nullptr, "RLC to F1-C TX data notifier is disconnected");
    b->handle_transmit_notification(max_deliv_pdcp_sn);
  }

  void on_delivered_sdu(uint32_t max_deliv_pdcp_sn) override
  {
    f1c_bearer* b = bearer.load(std::memory_order_relaxed);
    ocudu_assert(b != nullptr, "RLC to F1-C TX data notifier is disconnected");
    b->handle_delivery_notification(max_deliv_pdcp_sn);
  }

  void on_retransmitted_sdu(uint32_t max_retx_pdcp_sn) override
  {
    ocudu_assertion_failure("Unexpected call of on_retransmitted_sdu on SRB. max_retx_pdcp_sn={}", max_retx_pdcp_sn);
  }

  void on_delivered_retransmitted_sdu(uint32_t max_deliv_retx_pdcp_sn) override
  {
    ocudu_assertion_failure("Unexpected call of on_delivered_retransmitted_sdu on SRB. max_deliv_retx_pdcp_sn={}",
                            max_deliv_retx_pdcp_sn);
  }

private:
  /// An atomic pointer to the handler. This pointer may be changed by \c disconnect from UE thread while the cell
  /// thread still uses this to notify F1 of transmitted/delivered PDCP SNs.
  /// The lifetime of the F1 bearer exceeds the \c disconnect and is synchronized with the scheduler.
  std::atomic<f1c_bearer*> bearer = nullptr;
};

class rlc_f1u_tx_data_notifier : public rlc_tx_upper_layer_data_notifier
{
public:
  void connect(f1u_tx_delivery_handler& handler_) { handler.store(&handler_, std::memory_order_relaxed); }

  void disconnect();

  void on_transmitted_sdu(uint32_t max_deliv_pdcp_sn, uint32_t desired_buf_size) override
  {
    f1u_tx_delivery_handler* h = handler.load(std::memory_order_relaxed);
    ocudu_assert(h != nullptr, "RLC to F1-U TX data notifier is disconnected");
    h->handle_transmit_notification(max_deliv_pdcp_sn, desired_buf_size);
  }

  void on_delivered_sdu(uint32_t max_deliv_pdcp_sn) override
  {
    f1u_tx_delivery_handler* h = handler.load(std::memory_order_relaxed);
    ocudu_assert(h != nullptr, "RLC to F1-U TX data notifier is disconnected");
    h->handle_delivery_notification(max_deliv_pdcp_sn);
  }

  void on_retransmitted_sdu(uint32_t max_retx_pdcp_sn) override
  {
    f1u_tx_delivery_handler* h = handler.load(std::memory_order_relaxed);
    ocudu_assert(h != nullptr, "RLC to F1-U TX data notifier is disconnected");
    h->handle_retransmit_notification(max_retx_pdcp_sn);
  }

  void on_delivered_retransmitted_sdu(uint32_t max_deliv_retx_pdcp_sn) override
  {
    f1u_tx_delivery_handler* h = handler.load(std::memory_order_relaxed);
    ocudu_assert(h != nullptr, "RLC to F1-U TX data notifier is disconnected");
    h->handle_delivery_retransmitted_notification(max_deliv_retx_pdcp_sn);
  }

private:
  /// An atomic pointer to the handler. This pointer may be changed by \c disconnect from UE thread while the cell
  /// thread still uses this to notify F1 of transmitted/delivered PDCP SNs.
  /// The lifetime of the F1 bearer exceeds the \c disconnect and is synchronized with the scheduler.
  std::atomic<f1u_tx_delivery_handler*> handler = nullptr;
};

class rlc_tx_mac_buffer_state_updater : public rlc_tx_lower_layer_notifier
{
public:
  void connect(du_ue_index_t ue_index_, lcid_t lcid_, mac_ue_control_information_handler& mac_)
  {
    ocudu_assert(ue_index_ != INVALID_DU_UE_INDEX, "Invalid UE index");
    ocudu_assert(lcid_ != INVALID_LCID, "Invalid UE index");
    ue_index = ue_index_;
    lcid     = lcid_;
    mac      = &mac_;
  }

  void disconnect()
  {
    if (connected.exchange(false, std::memory_order_relaxed)) {
      // Push an empty buffer state update to MAC, so the scheduler doesn't keep allocating grants for this bearer.
      mac->handle_dl_buffer_state_update(mac_dl_buffer_state_indication_message{ue_index, lcid, 0});
    }
  }

  void on_buffer_state_update(const rlc_buffer_state& rlc_bs) override
  {
    ocudu_assert(mac != nullptr, "RLC Tx Buffer State notifier is disconnected");
    mac_dl_buffer_state_indication_message bs{};
    bs.ue_index = ue_index;
    bs.lcid     = lcid;
    bs.bs       = rlc_bs.pending_bytes;
    // TODO: set hol_toa
    if (OCUDU_UNLIKELY(not connected.load(std::memory_order_relaxed))) {
      // Discard.
      bs.bs = 0;
    }
    mac->handle_dl_buffer_state_update(bs);
  }

private:
  du_ue_index_t                       ue_index = INVALID_DU_UE_INDEX;
  std::atomic<bool>                   connected{true};
  lcid_t                              lcid;
  mac_ue_control_information_handler* mac = nullptr;
};

// MAC

class mac_sdu_rx_adapter : public mac_sdu_rx_notifier
{
public:
  void connect(rlc_rx_lower_layer_interface& rlc_rx_) { rlc_handler = &rlc_rx_; }

  void disconnect();

  void on_new_sdu(byte_buffer_slice sdu) override
  {
    ocudu_assert(rlc_handler != nullptr, "MAC Rx SDU notifier is disconnected");
    rlc_handler->handle_pdu(std::move(sdu));
  }

private:
  rlc_rx_lower_layer_interface* rlc_handler = nullptr;
};

class mac_sdu_tx_adapter : public mac_sdu_tx_builder
{
public:
  void connect(rlc_tx_lower_layer_interface& rlc_tx) { rlc_handler = &rlc_tx; }

  void disconnect() { connected = false; }

  size_t on_new_tx_sdu(span<uint8_t> mac_sdu_buf) override
  {
    ocudu_assert(rlc_handler != nullptr, "MAC Rx SDU notifier is disconnected");
    return OCUDU_LIKELY(connected.load(std::memory_order_relaxed)) ? rlc_handler->pull_pdu(mac_sdu_buf) : 0;
  }

  rlc_buffer_state on_buffer_state_update() override
  {
    ocudu_assert(rlc_handler != nullptr, "MAC Rx SDU notifier is disconnected");
    return OCUDU_LIKELY(connected.load(std::memory_order_relaxed)) ? rlc_handler->get_buffer_state()
                                                                   : rlc_buffer_state{};
  }

private:
  std::atomic<bool>             connected{true};
  rlc_tx_lower_layer_interface* rlc_handler = nullptr;
};

// IAB Backhaul RLC <-> BAP Adapters (bypassing PDCP / SDAP / F1-U)

/// \brief Adapter connecting BH RLC RX upper-layer SDU notifier directly to BAP RX PDU handler.
class bh_rlc_rx_bap_adapter final : public rlc_rx_upper_layer_data_notifier
{
public:
  void connect(bap_address_t prior_hop_, bh_rlc_channel_id_t ingress_ch_, bap_entity& bap_)
  {
    prior_hop  = prior_hop_;
    ingress_ch = ingress_ch_;
    bap.store(&bap_, std::memory_order_release);
  }

  void disconnect() { bap.store(nullptr, std::memory_order_release); }

  void on_new_sdu(byte_buffer_chain pdu) override
  {
    bap_entity* b = bap.load(std::memory_order_acquire);
    if (b == nullptr) {
      return;
    }
    auto pdu_buf = pdu.deep_copy();
    if (not pdu_buf.has_value()) {
      return;
    }
    b->handle_rx_pdu(prior_hop, ingress_ch, std::move(pdu_buf.value()));
  }

private:
  bap_address_t            prior_hop = INVALID_BAP_ADDRESS;
  bh_rlc_channel_id_t      ingress_ch{0};
  std::atomic<bap_entity*> bap{nullptr};
};

/// \brief Adapter connecting BAP TX PDU notifier directly to BH RLC TX SDU handler.
class bap_tx_bh_rlc_adapter final : public bap_tx_pdu_notifier
{
public:
  void connect(rlc_tx_upper_layer_data_interface& rlc_tx_) { rlc_tx.store(&rlc_tx_, std::memory_order_release); }

  void disconnect();

  void on_new_pdu(bap_address_t /*next_hop_bap_addr*/, bh_rlc_channel_id_t /*egress_ch*/, byte_buffer pdu) override
  {
    rlc_tx_upper_layer_data_interface* tx = rlc_tx.load(std::memory_order_acquire);
    if (tx == nullptr) {
      return;
    }
    tx->handle_sdu(std::move(pdu), /* is_retx = */ false);
  }

private:
  std::atomic<rlc_tx_upper_layer_data_interface*> rlc_tx{nullptr};
};

/// \brief Adapter connecting BH RLC AM max-retx / protocol failure notifications directly to BAP BH RLF trigger.
class bh_rlc_tx_control_adapter final : public rlc_tx_upper_layer_control_notifier
{
public:
  void connect(bap_address_t peer_addr_, bap_entity& bap_)
  {
    peer_addr = peer_addr_;
    bap.store(&bap_, std::memory_order_release);
  }

  void disconnect() { bap.store(nullptr, std::memory_order_release); }

  void on_protocol_failure(rb_id_t /*rb_id*/) override
  {
    if (bap_entity* b = bap.load(std::memory_order_acquire); b != nullptr) {
      b->trigger_bh_rlf(peer_addr);
    }
  }

  void on_max_retx(rb_id_t /*rb_id*/) override
  {
    if (bap_entity* b = bap.load(std::memory_order_acquire); b != nullptr) {
      b->trigger_bh_rlf(peer_addr);
    }
  }

private:
  bap_address_t            peer_addr = INVALID_BAP_ADDRESS;
  std::atomic<bap_entity*> bap{nullptr};
};

/// \brief Adapter forwarding BH RLC TX buffer state to MAC BH DL buffer state & BAP available buffer capacity.
class bh_rlc_tx_buffer_state_adapter final : public rlc_tx_lower_layer_notifier
{
public:
  void connect(du_ue_index_t                       ue_index_,
               ext_lcid_t                          elcid_,
               bh_rlc_channel_id_t                 bh_ch_id_,
               mac_ue_control_information_handler& mac_,
               bap_entity*                         bap_               = nullptr,
               uint32_t                            max_rlc_buf_bytes_ = 1024U * 1024U)
  {
    ocudu_assert(ue_index_ != INVALID_DU_UE_INDEX, "Invalid UE index");
    ocudu_assert(is_bh_elcid(elcid_), "Invalid BH eLCID={}", elcid_);
    ue_index          = ue_index_;
    elcid             = elcid_;
    bh_ch_id          = bh_ch_id_;
    max_rlc_buf_bytes = max_rlc_buf_bytes_;
    mac               = &mac_;
    bap.store(bap_, std::memory_order_release);
    connected.store(true, std::memory_order_release);
  }

  void disconnect()
  {
    bap.store(nullptr, std::memory_order_release);
    if (connected.exchange(false, std::memory_order_relaxed) and mac != nullptr) {
      mac->handle_bh_dl_buffer_state_update(mac_bh_dl_buffer_state_indication_message{ue_index, elcid, 0});
    }
  }

  void on_buffer_state_update(const rlc_buffer_state& rlc_bs) override
  {
    ocudu_assert(mac != nullptr, "BH RLC Tx Buffer State notifier is disconnected");
    mac_bh_dl_buffer_state_indication_message bs{};
    bs.ue_index = ue_index;
    bs.lcid     = elcid;
    bs.bs       = OCUDU_LIKELY(connected.load(std::memory_order_relaxed)) ? rlc_bs.pending_bytes : 0U;
    mac->handle_bh_dl_buffer_state_update(bs);

    if (bap_entity* b = bap.load(std::memory_order_acquire);
        b != nullptr and connected.load(std::memory_order_relaxed)) {
      const uint32_t avail_bytes =
          rlc_bs.pending_bytes < max_rlc_buf_bytes ? (max_rlc_buf_bytes - rlc_bs.pending_bytes) : 0U;
      b->set_local_bh_rlc_avail_buf_kb(bh_ch_id, avail_bytes / 1024U);
    }
  }

private:
  du_ue_index_t                       ue_index = INVALID_DU_UE_INDEX;
  std::atomic<bool>                   connected{true};
  ext_lcid_t                          elcid{INVALID_EXT_LCID};
  bh_rlc_channel_id_t                 bh_ch_id{0};
  uint32_t                            max_rlc_buf_bytes = 1024U * 1024U;
  mac_ue_control_information_handler* mac               = nullptr;
  std::atomic<bap_entity*>            bap{nullptr};
};

/// \brief No-op TX upper data notifier for BH RLC channels (BAP uses TX status / FC rather than PDCP SN acks).
class bh_rlc_tx_data_notifier final : public rlc_tx_upper_layer_data_notifier
{
public:
  void on_transmitted_sdu(uint32_t /*max_tx_pdcp_sn*/, uint32_t /*desired_buf_size*/) override {}
  void on_delivered_sdu(uint32_t /*max_deliv_pdcp_sn*/) override {}
  void on_retransmitted_sdu(uint32_t /*max_retx_pdcp_sn*/) override {}
  void on_delivered_retransmitted_sdu(uint32_t /*max_deliv_retx_pdcp_sn*/) override {}
};

} // namespace odu
} // namespace ocudu
