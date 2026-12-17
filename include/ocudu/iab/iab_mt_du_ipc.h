// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#pragma once

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
#include <atomic>
#define IAB_IPC_ALIGNAS(n) alignas(n)
#define IAB_IPC_ATOMIC(T) std::atomic<T>
#define IAB_IPC_STATIC_ASSERT(cond, msg) static_assert(cond, msg)
extern "C" {
#else
#include <stdatomic.h>
#define IAB_IPC_ALIGNAS(n) _Alignas(n)
#define IAB_IPC_ATOMIC(T) _Atomic(T)
#define IAB_IPC_STATIC_ASSERT(cond, msg) _Static_assert(cond, msg)
#endif

#define IAB_IPC_MAGIC 0x49414235u /* "IAB5" */
#define IAB_IPC_VERSION 1u
#define IAB_IPC_SHM_RING_CAP 1024u    /* power of 2 */
#define IAB_IPC_SHM_SLOT_BYTES 2112u  /* 64B metadata + 2048B max BAP PDU (33 * 64B) */
#define IAB_IPC_MAX_PDU_BYTES 2048u
#define IAB_IPC_MAX_HSNA_SLOTS 160u
#define IAB_IPC_DEFAULT_UDS_PATH "/run/iab-ipc/iab_ctrl.sock"

enum iab_ipc_msg_type {
  IAB_IPC_MSG_MT_READY        = 1,
  IAB_IPC_MSG_DU_READY        = 2,
  IAB_IPC_MSG_TIMING_SYNC     = 3,
  IAB_IPC_MSG_TDD_HSNA_CFG    = 4,
  IAB_IPC_MSG_PRE_BSR_TRIGGER = 5,
  IAB_IPC_MSG_BH_RLF_EVENT    = 6,
  IAB_IPC_MSG_MT_UPDATE        = 7,
  IAB_IPC_MSG_PARENT_ROUTE_CFG = 8,
  IAB_IPC_MSG_BAP_ROUTE_CFG    = 9,
  IAB_IPC_MSG_SCG_STATUS       = 10,
};

enum iab_ipc_bh_rlf_state {
  IAB_IPC_BH_RLF_NORMAL     = 0,
  IAB_IPC_BH_RLF_DETECTED   = 1,
  IAB_IPC_BH_RLF_RECOVERING = 2,
};

enum iab_shm_slot_flags {
  IAB_SHM_FLAG_NONE       = 0u,
  IAB_SHM_FLAG_CTRL_PDU   = 1u << 0,
  IAB_SHM_FLAG_PRE_ROUTED = 1u << 1, /* egress_ch + next_hop already resolved */
};

typedef struct iab_ipc_hdr {
  uint32_t magic;       /* IAB_IPC_MAGIC */
  uint16_t version;     /* IAB_IPC_VERSION */
  uint16_t msg_type;    /* enum iab_ipc_msg_type */
  uint32_t seq;         /* monotonic per-sender sequence */
  uint32_t payload_len; /* bytes following header */
} iab_ipc_hdr_t;        /* 16 bytes */

typedef struct iab_ipc_mt_ready {
  uint16_t bap_address;          /* 10-bit assigned BAP address [1..1023] */
  uint16_t donor_bap_address;    /* 10-bit Donor-DU BAP address */
  uint16_t parent_bap_address;   /* 10-bit serving parent DU BAP address */
  uint16_t default_ul_path_id;   /* 10-bit default UL path ID */
  uint16_t default_ul_bh_rlc_ch; /* 16-bit default UL BH-RLC channel ID */
  uint8_t  has_ipv4;             /* 1 if f1c_ipv4_be valid */
  uint8_t  has_ipv6;             /* 1 if ipv6_addr valid */
  uint32_t f1c_ipv4_be;          /* network byte order */
  uint32_t f1u_ipv4_be;          /* network byte order (equals f1c_ipv4_be if shared 'all' IP) */
  uint8_t  ipv6_addr[16];
  char     ifname[16];   /* NUL-terminated, e.g. "oaibap0" */
  char     shm_name[64]; /* NUL-terminated POSIX shm name, e.g. "/iab_bap_1234_1" */
  uint8_t  flags;        /* bit0: has_eventfds */
  uint8_t  reserved[3];
} iab_ipc_mt_ready_t; /* 120 bytes */

typedef struct iab_ipc_du_ready {
  uint64_t gnb_du_id;
  uint16_t du_bap_address;
  uint16_t status; /* 0 = OK */
  uint32_t reserved;
} iab_ipc_du_ready_t; /* 16 bytes */

typedef struct iab_ipc_timing_sync {
  int64_t  t_delta_ns; /* Case 6/7 signed TA delta */
  uint64_t ta_ns;
  uint16_t sfn;
  uint16_t slot;
  int32_t  clock_offset_ppm_q8;
} iab_ipc_timing_sync_t; /* 24 bytes */

typedef struct iab_ipc_tdd_hsna_cfg {
  uint16_t period_slots;
  uint16_t num_entries;
  uint8_t  dl_type[IAB_IPC_MAX_HSNA_SLOTS];   /* 0=H, 1=S, 2=NA */
  uint8_t  ul_type[IAB_IPC_MAX_HSNA_SLOTS];   /* 0=H, 1=S, 2=NA */
  uint8_t  flex_type[IAB_IPC_MAX_HSNA_SLOTS]; /* 0=H, 1=S, 2=NA */
} iab_ipc_tdd_hsna_cfg_t; /* 484 bytes */

typedef struct iab_ipc_pre_bsr_trigger {
  uint8_t  lcg_id;
  uint8_t  delay_budget_ms;
  uint16_t reserved;
  uint32_t pending_bytes;
} iab_ipc_pre_bsr_trigger_t; /* 8 bytes */

typedef struct iab_ipc_bh_rlf_event {
  uint16_t parent_bap_address;
  uint8_t  state; /* enum iab_ipc_bh_rlf_state */
  uint8_t  reserved;
  uint32_t cause;
} iab_ipc_bh_rlf_event_t; /* 8 bytes */

typedef struct iab_ipc_parent_route_cfg {
  uint16_t parent_bap_address;
  uint16_t donor_bap_address;
  uint16_t default_ul_path_id;
  uint16_t default_ul_bh_rlc_ch;
  uint8_t  replace_routes;
  uint8_t  reserved[7];
} iab_ipc_parent_route_cfg_t; /* 16 bytes */

typedef struct iab_ipc_bap_route_cfg {
  uint16_t bap_address;
  uint16_t bap_path_id;
  uint16_t next_hop_bap_address;
  uint8_t  is_remove; /* 0 = add/update, 1 = remove */
  uint8_t  reserved[9];
} iab_ipc_bap_route_cfg_t; /* 16 bytes */

typedef struct iab_ipc_scg_status {
  uint16_t scg_parent_bap_address;
  uint16_t scg_donor_bap_address;
  uint32_t scg_f1c_ipv4_be;
  uint32_t scg_f1u_ipv4_be;
  uint8_t  active;
  uint8_t  link_up;
  uint8_t  reserved[2];
} iab_ipc_scg_status_t; /* 16 bytes */

typedef struct iab_shm_slot {
  uint16_t prior_hop_bap;
  uint16_t next_hop_bap;
  uint16_t ingress_ch;
  uint16_t egress_ch;
  uint16_t pdu_len;
  uint16_t flags; /* enum iab_shm_slot_flags */
  uint32_t reserved0;
  uint8_t  hdr_pad[48];                   /* pads metadata to exact 64B cache line */
  uint8_t  data[IAB_IPC_MAX_PDU_BYTES]; /* 2048 bytes */
} iab_shm_slot_t;                         /* 2112 bytes */

typedef struct iab_shm_spsc_ring {
  IAB_IPC_ALIGNAS(64) IAB_IPC_ATOMIC(uint64_t) write_idx;    /* producer-owned */
  IAB_IPC_ALIGNAS(64) IAB_IPC_ATOMIC(uint64_t) read_idx;     /* consumer-owned */
  IAB_IPC_ALIGNAS(64) IAB_IPC_ATOMIC(uint64_t) dropped_full; /* overflow counter */
  IAB_IPC_ALIGNAS(64) iab_shm_slot_t slots[IAB_IPC_SHM_RING_CAP];
} iab_shm_spsc_ring_t;

typedef struct iab_shm_region {
  IAB_IPC_ALIGNAS(64) IAB_IPC_ATOMIC(uint32_t) magic; /* written last with release barrier */
  uint32_t version;
  uint32_t ring_capacity; /* IAB_IPC_SHM_RING_CAP */
  uint32_t slot_stride;   /* sizeof(iab_shm_slot_t) */
  uint64_t reserved[6];
  iab_shm_spsc_ring_t mt_to_du; /* MT producer -> DU consumer */
  iab_shm_spsc_ring_t du_to_mt; /* DU producer -> MT consumer */
} iab_shm_region_t;

IAB_IPC_STATIC_ASSERT(sizeof(iab_ipc_hdr_t) == 16, "iab_ipc_hdr_t must be 16 bytes");
IAB_IPC_STATIC_ASSERT(sizeof(iab_ipc_mt_ready_t) == 120, "iab_ipc_mt_ready_t must be 120 bytes");
IAB_IPC_STATIC_ASSERT(sizeof(iab_ipc_du_ready_t) == 16, "iab_ipc_du_ready_t must be 16 bytes");
IAB_IPC_STATIC_ASSERT(sizeof(iab_ipc_timing_sync_t) == 24, "iab_ipc_timing_sync_t must be 24 bytes");
IAB_IPC_STATIC_ASSERT(sizeof(iab_ipc_tdd_hsna_cfg_t) == 484, "iab_ipc_tdd_hsna_cfg_t must be 484 bytes");
IAB_IPC_STATIC_ASSERT(sizeof(iab_ipc_pre_bsr_trigger_t) == 8, "iab_ipc_pre_bsr_trigger_t must be 8 bytes");
IAB_IPC_STATIC_ASSERT(sizeof(iab_ipc_bh_rlf_event_t) == 8, "iab_ipc_bh_rlf_event_t must be 8 bytes");
IAB_IPC_STATIC_ASSERT(sizeof(iab_ipc_parent_route_cfg_t) == 16, "iab_ipc_parent_route_cfg_t must be 16 bytes");
IAB_IPC_STATIC_ASSERT(sizeof(iab_ipc_bap_route_cfg_t) == 16, "iab_ipc_bap_route_cfg_t must be 16 bytes");
IAB_IPC_STATIC_ASSERT(sizeof(iab_ipc_scg_status_t) == 16, "iab_ipc_scg_status_t must be 16 bytes");
IAB_IPC_STATIC_ASSERT(sizeof(iab_shm_slot_t) == IAB_IPC_SHM_SLOT_BYTES, "iab_shm_slot_t must be 2112 bytes");
IAB_IPC_STATIC_ASSERT(offsetof(iab_shm_slot_t, data) == 64, "iab_shm_slot_t.data must be at offset 64");
IAB_IPC_STATIC_ASSERT(offsetof(iab_ipc_mt_ready_t, f1c_ipv4_be) == 12, "f1c_ipv4_be offset mismatch");
IAB_IPC_STATIC_ASSERT(offsetof(iab_ipc_mt_ready_t, shm_name) == 52, "shm_name offset mismatch");
IAB_IPC_STATIC_ASSERT(offsetof(iab_shm_spsc_ring_t, read_idx) == 64, "read_idx must be 64B aligned");
IAB_IPC_STATIC_ASSERT(offsetof(iab_shm_spsc_ring_t, dropped_full) == 128, "dropped_full must be 64B aligned");
IAB_IPC_STATIC_ASSERT(offsetof(iab_shm_spsc_ring_t, slots) == 192, "slots must be 64B aligned");
IAB_IPC_STATIC_ASSERT(offsetof(iab_shm_region_t, mt_to_du) == 64, "mt_to_du must be 64B aligned");
IAB_IPC_STATIC_ASSERT((IAB_IPC_SHM_RING_CAP & (IAB_IPC_SHM_RING_CAP - 1u)) == 0u, "Ring cap must be power of 2");

#ifdef __cplusplus
static_assert(std::atomic<uint64_t>::is_always_lock_free, "64-bit atomics must be lock-free for cross-process SHM");
static_assert(std::atomic<uint32_t>::is_always_lock_free, "32-bit atomics must be lock-free for cross-process SHM");
}
#endif
