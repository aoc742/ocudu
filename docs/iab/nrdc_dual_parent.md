# NR-DC Simultaneous Dual-Parent IAB-MT Backhaul Redundancy (Phase 8)

This document summarizes OCUDU's Rel-16/17/18 NR-DC dual-parent IAB architecture implemented for `REQ-IAB-NRDC-001`.

## Overview

An IAB-MT/mIAB-MT can attach simultaneously to:
- **MCG parent (Primary)**: Donor-DU 1 (`0x001`, F1-C/F1-U on `ip_mcg`, `path_id = 0`).
- **SCG parent (Secondary)**: Donor-DU 2 (`0x00a`, optional secondary `ip_scg` on `10.53.4.y`, `path_id = 1`), either **intra-donor** (both Donor-DUs under one Donor-CU) or **inter-donor** (MN Donor-CU + SN Donor-CU connected over Xn-C).

Both backhaul legs operate simultaneously without tearing down the active F1-C/F1-U association or child IAB-DU cells.

## Key Protocols & Components

1. **XnAP S-Node & Fast MCG Recovery (`include/ocudu/xnap/xnap_snode.h`, `lib/xnap/procedures/xnap_snode_procedures.{h,cpp}`)**
   - **Proc 7**: `SNodeAdditionRequest` / `Acknowledge` / `Reject` carrying `S-NG-RANnode-Security-Key`, `PSCell-ID`, and `SN-to-MN-Container` (`NR-SCG` `RRCReconfiguration`).
   - **Proc 8**: `SNodeReconfigurationComplete` (`RRCReconfigurationComplete-v1560-IEs` `nr-scg-Response`).
   - **Proc 9 / 11**: `SNodeModification` & `SNodeRelease`.
   - **Proc 15**: `RRCTransfer` (`fastMCGRecoveryRRCTransferSN-to-MN` / `MN-to-SN`).
   - **Proc 40 / 42**: `ScgFailureInformationReport` & `ScgFailureTransfer`.

2. **NR-RRC (`include/ocudu/rrc/rrc_types.h`, `lib/rrc/ue/`)**
   - `RRCReconfiguration-v1560-IEs` (`mrdc-SecondaryCellGroupConfig` `nr-SCG`, `radioBearerConfig2` for SRB3, `sk-Counter`).
   - `RRCReconfigurationComplete-v1560-IEs` (`scg-Response.nr-SCG-Response`).
   - UL `SCGFailureInformation` & `MCGFailureInformation-r16` handled in CU-CP without tearing down IAB-DU F1 or UE context.

3. **CU-CP Topology, Route Synthesis & IPsec (`lib/cu_cp/`)**
   - `iab_nrdc_scg_routine.{h,cpp}` orchestrates both intra-donor dual-DU SCG and inter-donor MN/SN SCG addition.
   - `iab_route_calculator.{h,cpp}` computes symmetric primary (`path_id = 0`) and SCG (`path_id = 1`) routes, DSCP->SCG IP-to-L2 traffic maps (`scg_dscp_list`, default `[46, 34, 26]`), and Rel-17 `BAP-Header-Rewriting-Added-List` rules via F1AP Proc 32.
   - When `ipsec_enabled: true`, `ip_scg` (`10.53.4.y`) XFRM SAs/SPDs and E1AP Proc 28 (`IABPSKNotification`) + Proc 24 (`IAB-UPTNLAddressUpdate`) are provisioned alongside `ip_mcg` (`ipsec_enabled: false` and `iab_allow_unauth_open5gs: false` remain defaults).

4. **DU-High, SCTP Multihoming & Inter-Donor-DU UDP Transit (`lib/du/du_high/iab/`, `lib/gateways/`)**
   - `iab_mt_du_ipc.h`: `IAB_IPC_MSG_SCG_STATUS = 10` (`iab_ipc_scg_status_t`, 16 bytes) notifies the colocated IAB-DU of SCG activation/link-up and `ip_scg`.
   - `sctp_network_client_impl::add_local_address(ip_scg)` performs non-destructive `SCTP_BINDX_ADD_ADDR` while `apps/du/du.cpp` binds F1-U UDP to `"0.0.0.0"` when `nrdc_enabled` or `du_role == "miab_du"`.
   - `du_iab_manager` runs a zero-alloc pre-allocated `SOCK_DGRAM` Inter-Donor-DU BAP-over-UDP transit link (`inter_du_bap_port = 38474`) preserving IP DSCP via `IP_TOS` and fast `nrdc_fast_bh_rlf_ms` (default `20 ms`) leg-down failover.

## Configuration Keys

### CU-CP (`cu_cp.iab`)
- `nrdc_enabled: false`
- `scg_dscp_list: [46, 34, 26]`
- `scg_default_bap_address: 10`
- `scg_tnl_ip_prefix: "10.53.4."`

### DU (`du.iab`)
- `nrdc_enabled: false`
- `nrdc_fast_bh_rlf_ms: 20`
- `scg_dscp_list: [46, 34, 26]`
- `inter_du_bap_bind_addr: ""`
- `inter_du_bap_port: 38474`
- `inter_du_bap_peers: []` (entries `"<bap_addr>@<ipv4>:<port>"`)
