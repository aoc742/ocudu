# OCUDU Backhaul Adaptation Protocol (BAP) Sublayer

**3GPP Baseline:** TS 38.340 (Rel-16 / Rel-17 / Rel-18)  
**Requirements Covered:** `REQ-IAB-BAP-001` through `REQ-IAB-BAP-006`  
**Library Target:** `ocudu_bap` (`src/ocudu/lib/bap/`)

---

## 1. Overview & Architecture

The `ocudu_bap` library implements the standalone 3GPP TS 38.340 Backhaul Adaptation Protocol (BAP) sublayer for OCUDU IAB-Donor-DU and IAB-DU/IAB-node deployments.

| Component | Header | Implementation | 3GPP Clauses |
| :--- | :--- | :--- | :--- |
| Strong types & notifiers | `include/ocudu/bap/bap_types.h` | — | TS 38.340 §6, TS 38.473 §9.3.1 |
| Data & Control PDU codec | `include/ocudu/bap/bap_pdu.h` | `lib/bap/bap_pdu.cpp` | TS 38.340 §6.1, §6.2.1–§6.2.7 |
| Routing, rerouting, Rel-17 rewrite | `include/ocudu/bap/bap_routing_table.h` | `lib/bap/bap_routing_table.cpp` | TS 38.340 §5.2.1.1, §5.2.1.2, §5.2.1.2a |
| Traffic & transit BH-RLC mapping | `include/ocudu/bap/bap_mapping.h` | `lib/bap/bap_mapping.cpp` | TS 38.340 §5.2.1.3, §5.2.1.4 |
| BAP entity (TX/RX, FC, BH RLF) | `include/ocudu/bap/bap_entity.h` | `lib/bap/bap_entity.cpp` | TS 38.340 §5.2–§5.4 |
| BAP PCAP capture | `include/ocudu/bap/bap_pcap.h` | `lib/bap/bap_pcap.cpp` | `PCAP_EXPORT_PDU_DLT` (`"bap"`) |

---

## 2. Wire Format (TS 38.340 §6.2)

### 2.1 BAP Data PDU (§6.2.2)

All multi-byte fields use network byte order (big-endian, MSB first). The BAP Data PDU header is **3 octets (24 bits)**:

- **Octet 1:** `[D/C=1 (1b) | R=000 (3b) | DESTINATION[9..6] (4b)]`
- **Octet 2:** `[DESTINATION[5..0] (6b) | PATH[9..8] (2b)]`
- **Octet 3:** `[PATH[7..0] (8b)]`

On RX, reserved `R` bits are ignored per TS 38.340 §6.2.2; on TX, `R` bits are set to `0` and `DESTINATION`/`PATH` are validated against `[0, 1023]`.

### 2.2 BAP Control PDUs (§6.2.1, §6.2.3–§6.2.7)

Common **Octet 1:** `[D/C=0 (1b) | PDU Type (4b) | R=000 (3b)]` (`R` bits ignored on RX):

| PDU Type | Name | Clause | Wire Size |
| :---: | :--- | :---: | :--- |
| `0x0` | Flow Control Feedback per BH RLC channel | §6.2.3 | `1 + 5 * N` (`N >= 1`) |
| `0x1` | Flow Control Feedback per BAP Routing ID | §6.2.4 | `1 + 6 * N` (`N >= 1`) |
| `0x2` | Flow Control Polling | §6.2.5 | `1` (`0x10`) |
| `0x3` | BH RLF Indication | §6.2.6 | `1` (`0x18`) |
| `0x4` | BH RLF Recovery Indication (Rel-17) | §6.2.7 | `1` (`0x20`) |
| `0x5`–`0xF` | Reserved | §6.2.1 | Ignored cleanly (`reserved_pdu_type`) |

---

## 3. Zero-Alloc Hot Path Design

`ocudu_bap` avoids dynamic heap allocations on all per-packet hot paths:
- **Header prepend (`prepend_bap_data_header`):** Writes the 3-byte BAP Data PDU header into `byte_buffer::DEFAULT_FIRST_SEGMENT_HEADROOM` (`16` bytes) without segment allocation when headroom >= 3 bytes.
- **Header strip (`strip_bap_data_header`):** Decodes from `byte_buffer_view` via `copy_segments` into a 3-byte stack array and calls `byte_buffer::trim_head(3)` in $O(1)$.
- **In-place header rewrite (`rewrite_bap_data_header_in_place`):** Mutates the first 3 octets via `byte_buffer::iterator` without copying or reallocating segments.
- **Tables & containers:** `bap_routing_table`, `bap_traffic_map_table`, `bap_transit_map_table`, and `bap_entity` store all routing, rewrite, mapping, flow-control, and RLF state inside fixed-capacity `static_flat_map` and `static_vector` structures.
- **PCAP capture (`write_pcap`):** Checks `pcap->is_write_enabled()` before calling `deep_copy()`, incurring zero copies when PCAP logging is disabled.

---

## 4. Routing, Rewriting, Mapping, Flow Control & BH RLF

1. **Rel-17 Header Rewriting (§5.2.1.2a):** `bap_routing_table::resolve_rx_pdu()` evaluates `rewrites` first; if an ingress `(bap_address, path_id)` matches, `effective_routing_id` is updated before local delivery check and routing lookup.
2. **Local Delivery vs. Forwarding & Fast Rerouting (§5.2.1.2):**
   - If `effective_routing_id.bap_address == local_addr`, returns `local_delivery` and strips the 3-byte header before invoking `bap_rx_sdu_notifier::on_new_sdu()`.
   - If the primary route's `next_hop` is marked down (or absent), `resolve_rx_pdu()` scans alternate paths to the same `bap_address` whose `next_hop` is UP and `next_hop != prior_hop` (2-hop loop prevention), selecting the lowest `path_id` deterministically and rewriting the header in-place.
3. **Traffic & Transit Mapping (§5.2.1.3–§5.2.1.4):**
   - `parse_ip_packet_header()` extracts IPv4/IPv6 destination IP, 6-bit DSCP (masking ECN), and 20-bit IPv6 Flow Label from contiguous spans or multi-segment `byte_buffer_view` using a 40-byte stack buffer.
   - `bap_traffic_map_table` resolves longest IP prefix, then `(flow_label + dscp)` specificity, then `default_ul`. Non-UP traffic resolves `exact -> all -> default_ul`.
   - `bap_transit_map_table` resolves `(prior_hop, ingress_ch, next_hop)` **after** routing/rerouting selects `next_hop`, following 5-level specificity: exact -> wildcard ingress -> wildcard prior -> wildcard both -> `default_ul_ch`.
4. **Flow Control (§5.3):** Tracks per-`(peer, ch_id)` and per-`(peer, routing_id)` `avail_buf_size_kb`; decrements on TX dispatch, throttles TX (`bap_tx_status_t::fc_throttled`) when `0`, and auto-replies to `fc_polling` (`0x10`) honoring `fc_poll_prohibit_ms` and periodic `fc_feedback_period_ms` via deterministic `on_timer_tick_ms()`.
5. **BH RLF State Machine (§5.4):** Tracks `normal -> rlf_detected -> recovering -> normal` per peer, updates `bap_routing_table` link state to trigger fast rerouting, and propagates `0x18` / `0x20` to `child_peers` when no alternate UP parent path remains.

---

## 5. Verification

- **Unit Tests:** `tests/unittests/bap/` (`bap_pdu_test.cpp`, `bap_routing_test.cpp`, `bap_mapping_test.cpp`, `bap_entity_test.cpp`), target `bap_test`.
- **Fuzz Harness:** `tests/fuzz/bap/bap_pdu_fuzzer.cpp` with canonical seed corpus `tests/fuzz/bap/seeds.py`.
