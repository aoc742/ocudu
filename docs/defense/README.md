# OCUDU Defense-Ready 5G RAN Software Suite

This directory documents the defense-grade software capabilities integrated into OCUDU on branch `feat/defense-ready` (built atop the Rel-18 IAB/mIAB, NR-DC dual-parent, Rel-17 NTN, and NETLINK_XFRM IPsec baseline on `feat/iab-rel18`).

## 1. Capability Summary & Feature Branches

Each capability set is maintained on its own dedicated feature branch and integrated cleanly into `feat/defense-ready`:

| Workstream | Feature Branch | Requirement IDs | Summary | Detailed Guide |
| :--- | :--- | :--- | :--- | :--- |
| **1. Crypto Compliance, Zeroization, OFH MACsec & CSfC** | `feat/defense-crypto-zeroize` | `DEF-SEC-001` .. `DEF-SEC-004` | FIPS 140-3 / CNSA 2.0 AES-only enforcement (ZUC/SNOW3G/NEA0 lockout incl. Xn retrieval), key log redaction, deterministic zeroization + `emergency_zeroize`, Split 7.2x L2 MACsec AES-256-GCM with anti-replay, DTLS 1.2+/CNSA hardening, UDP CSfC MTU clamp & DSCP, AES-256-GCM XFRM | [01_crypto_zeroize_ofh_csfc.md](01_crypto_zeroize_ofh_csfc.md) |
| **2. EW Resilience: EMCON, LPI/LPD & Stealth Power** | `feat/defense-ew-emcon-lpi` | `DEF-EW-001` .. `DEF-EW-004` | Instant zero-emission `rx_only_silent` EMCON (lower-PHY IQ mute + RF blanking + RLF holdover preserving UE contexts), LPI/LPD SSB duty-cycle reduction & 64-bit beam masking, on-demand SIB1 gating, PUSCH/PUCCH + RU stealth power backoff & caps | [02_ew_emcon_lpi_stealth.md](02_ew_emcon_lpi_stealth.md) |
| **3. EW Anti-Jam, Dynamic PRB Notching & Frequency Agility** | `feat/defense-ew-antijam` | `DEF-AJ-001` .. `DEF-AJ-004` | Real-time per-PRB UL interference/jammer detector (EMA + hysteresis + CRC bursts), persistent MAC resource-grid PRB notching (PDSCH/PUSCH/PUCCH/SIB1 safe + SSB/CORESET#0 guardrails), EW-adaptive link adaptation, escape-channel agility + ZMQ center-frequency control | [03_ew_antijam_prb_notching.md](03_ew_antijam_prb_notching.md) |
| **4. GNSS-Denied PNT Timing Holdover & Anti-Spoofing** | `feat/defense-gnss-holdover` | `DEF-PNT-001` .. `DEF-PNT-004` | Multi-source prioritized supervisor (`gnss_ptp -> csac_holdover -> ota_iab_sync -> freerun_degraded`), oscillator drift/budget model (TS 38.104 +/-1.5 us), phase-step & frequency-slew GPS spoofing detection + quarantine, 70% guard-expand & >100% RF blanking, DU IAB timing bridge gating | [04_gnss_denied_pnt_holdover.md](04_gnss_denied_pnt_holdover.md) |
| **5. DDIL Survivability, SATCOM, Mission QoS & ISR TDD** | `feat/defense-ddil-mission-qos` | `DEF-DDIL-001` .. `DEF-DDIL-004` | AMF N2 disconnect session holdover & backup/IOPS AMF failover, LEO/MEO/GEO SATCOM SCTP & RAN procedure timer profiles, intra-UE & cross-UE ARP preemption admission control, live SIB1 UAC Access-Identity barring (`AI 11-15` mission exemptions), uplink-heavy tactical ISR TDD presets (`isr_ul_heavy_5ms`, `isr_ul_heavy_2p5ms`) | [05_ddil_iops_mission_qos.md](05_ddil_iops_mission_qos.md) |
| **6. Tactical Spectrum Presets, Hardened OAM & Watchdog** | `feat/defense-tactical-oam-spectrum` | `DEF-SPEC-001`, `DEF-OAM-001` .. `DEF-OAM-002` | One-line NATO Band IV / DoD S-band / DoD C-band / UHF-L non-3GPP presets, hardened WebSocket OAM (constant-time bearer & MbedTLS HMAC-SHA256 auth, viewer/operator/admin RBAC, rate limiting, redacted SIEM/TAK JSON audit trail), defense health watchdog & `NOTIFY_SOCKET` integration | [06_tactical_spectrum_oam_watchdog.md](06_tactical_spectrum_oam_watchdog.md) |

See [REQUIREMENTS_TRACEABILITY.md](REQUIREMENTS_TRACEABILITY.md) for the complete requirement-to-code-to-test verification matrix across all 23 defense requirements.

---

## 2. Unified Defense Remote Control Command Catalog

All defense commands are exposed over OCUDU's WebSocket JSON remote control server (`remote_control.enabled: true`) and governed by RBAC + audit logging when `remote_control.auth_enabled: true`:

| Command | Node(s) | Minimum RBAC Role | Requirement | Purpose |
| :--- | :---: | :---: | :---: | :--- |
| `emergency_zeroize` | CU-CP, DU | `admin` | `DEF-SEC-002` | Deterministically wipes all registered cryptographic key stores (requires `{"confirm": true}`). |
| `emcon_set` | DU | `operator` | `DEF-EW-001`, `DEF-EW-004` | Switches RF posture (`active`, `tx_minimal_beacon`, `rx_only_silent`) and UE holdover window. |
| `emcon_status` | DU | `viewer` | `DEF-EW-001`, `DEF-EW-004` | Returns active EMCON posture, TX mute state, suppressed slot/SSB/SIB1 counts, and holdover timer. |
| `lpi_set` | DU | `operator` | `DEF-EW-002`, `DEF-EW-004` | Sets runtime SSB periodicity override, 64-bit SSB beam mask, SIB1 period, and on-demand SIB1 gating. |
| `stealth_power_set` | DU | `operator` | `DEF-EW-003`, `DEF-EW-004` | Sets coordinated DL RU TX gain backoff, UL PUSCH/PUCCH SINR target backoff, and UL closed-loop power cap. |
| `antijam_notch_set` | DU | `operator` | `DEF-AJ-002`, `DEF-AJ-004` | Configures manual or auto-detect UL/DL PRB notch masks live without cell restart. |
| `antijam_status` | DU | `viewer` | `DEF-AJ-001`, `DEF-AJ-004` | Returns jammer state (`clean`/`narrowband_jamming`/`wideband_jamming`), active notches, baseline noise floor, and escape state. |
| `antijam_escape_trigger` | DU | `operator` | `DEF-AJ-003`, `DEF-AJ-004` | Retunes DU/RU to an explicit or highest-priority clean pre-cleared escape channel. |
| `pnt_status` | DU | `viewer` | `DEF-PNT-001`, `DEF-PNT-004` | Returns active timing source, operating state, holdover drift/phase error, budget remaining %, and spoofing quarantine status. |
| `pnt_source_override` | DU | `operator` | `DEF-PNT-004` | Forces timing source priority override or clears GNSS quarantine after operator verification. |
| `uac_barring_set` | DU | `operator` | `DEF-DDIL-003` | Live-updates SIB1 Unified Access Control barring (exempting Mission Priority Access Identities `11-15`) without cell restart. |
| `defense_health` | CU-CP, DU | `viewer` | `DEF-OAM-002` | Returns defense watchdog aggregate health (`healthy`/`degraded`/`critical`), active alarms, link/executor/late-TX probes, and systemd status. |

---

## 3. Deployable Reference Configurations

Turnkey defense deployment profiles are provided under `configs/defense/`:

1. **`configs/defense/garrison_fips_cu_cp.yml`** — Base/garrison private 5G CU-CP enforcing CNSA 2.0 / FIPS 140-3 AES-only AS crypto (`NEA2`/`NIA2`), mandatory UP integrity & confidentiality, mandatory key log redaction, and hardened HMAC/RBAC/audited remote control.
2. **`configs/defense/tactical_ddil_cu_cp.yml`** — Expeditionary DDIL CU-CP combining CNSA 2.0 security, `geo_satcom` SCTP/RAN timeout scaling, AMF N2 loss session holdover + backup IOPS AMF failover, and Mission Priority ARP preemption admission control.
3. **`configs/defense/tactical_ew_isr_du.yml`** — Expeditionary EW/ISR DU combining NATO Band IV / DoD S-band tactical spectrum presets, uplink-heavy `isr_ul_heavy_5ms` TDD (72.9% UL duty cycle), CSAC GNSS-denied PNT holdover & anti-spoofing guard, CSfC UDP MTU clamping & EF DSCP, and hardened remote control.

---

## 4. Building, Testing, and Traceability Verification

Build production binaries (`ocucp`, `ocuup`, `odu`) and all defense test targets:

```bash
cmake -S . -B build -GNinja -DCMAKE_BUILD_TYPE=RelWithDebInfo -DBUILD_TESTING=ON -DENABLE_ZEROMQ=ON
cmake --build build --target \
  ocucp ocuup odu \
  defense_crypto_policy_test macsec_protector_test defense_transport_security_test \
  defense_emcon_lpi_test defense_antijam_test defense_timing_sync_supervisor_test \
  defense_ddil_test defense_uac_sib_test defense_isr_tdd_test \
  tactical_bands_test defense_remote_control_test defense_watchdog_test -j4
```

Run the automated requirements traceability audit:

```bash
python3 scripts/verify_defense_traceability.py --check
```
