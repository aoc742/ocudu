// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#include "ocudu/security/iab_ipsec_xfrm.h"
#include "ocudu/ocudulog/ocudulog.h"
#include "ocudu/security/ssl.h"
#include "ocudu/security/zeroize.h"
#include "ocudu/support/ocudu_assert.h"
#include <arpa/inet.h>
#include <cctype>
#include <cerrno>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <linux/netlink.h>
#include <linux/xfrm.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#if !OCUDU_MBEDTLS_PSA
#include <mbedtls/md.h>
#endif

namespace ocudu::security {

namespace {

constexpr uint8_t  ipproto_sctp_num  = 132;
constexpr uint16_t f1u_gtpu_port     = 2152;
constexpr char     kdf_tag_f1c[]     = "IAB-F1C-GCM";
constexpr char     kdf_tag_f1u[]     = "IAB-F1U-GCM";
constexpr char     kdf_tag_f1c_256[] = "IAB-F1C-GCM256";
constexpr char     kdf_tag_f1u_256[] = "IAB-F1U-GCM256";

template <typename T>
size_t align_nl(size_t len)
{
  return (len + NLMSG_ALIGNTO - 1) & ~(size_t{NLMSG_ALIGNTO} - 1);
}

size_t align_nla(size_t len)
{
  return (len + NLA_ALIGNTO - 1) & ~(size_t{NLA_ALIGNTO} - 1);
}

void append_nla(std::vector<uint8_t>& buf, uint16_t type, const void* data, size_t payload_len)
{
  const size_t nla_len    = NLA_HDRLEN + payload_len;
  const size_t padded_len = align_nla(nla_len);
  const size_t old_size   = buf.size();
  buf.resize(old_size + padded_len, 0);

  nlattr hdr{};
  hdr.nla_len  = static_cast<uint16_t>(nla_len);
  hdr.nla_type = type;
  std::memcpy(buf.data() + old_size, &hdr, sizeof(hdr));
  if (payload_len > 0 && data != nullptr) {
    std::memcpy(buf.data() + old_size + NLA_HDRLEN, data, payload_len);
  }
}

void finalize_nlmsg_len(std::vector<uint8_t>& buf)
{
  nlmsghdr hdr{};
  std::memcpy(&hdr, buf.data(), sizeof(hdr));
  hdr.nlmsg_len = static_cast<uint32_t>(buf.size());
  std::memcpy(buf.data(), &hdr, sizeof(hdr));
}

xfrm_selector make_selector(uint32_t src_be, uint32_t dst_be, bool is_f1u, bool donor_to_iab)
{
  xfrm_selector sel{};
  sel.family      = AF_INET;
  sel.saddr.a4    = src_be;
  sel.daddr.a4    = dst_be;
  sel.prefixlen_s = 32;
  sel.prefixlen_d = 32;
  sel.proto       = is_f1u ? IPPROTO_UDP : ipproto_sctp_num;
  if (is_f1u) {
    // Donor CU-UP binds UDP port 2152: Donor->IAB matches sport=2152; IAB->Donor matches dport=2152.
    if (donor_to_iab) {
      sel.sport      = htons(f1u_gtpu_port);
      sel.sport_mask = 0xFFFFu;
    } else {
      sel.dport      = htons(f1u_gtpu_port);
      sel.dport_mask = 0xFFFFu;
    }
  }
  return sel;
}

std::vector<uint8_t> build_newsa_msg(uint32_t                      seq,
                                     uint32_t                      src_be,
                                     uint32_t                      dst_be,
                                     uint32_t                      spi,
                                     const iab_ipsec_kdf_material& kdf)
{
  std::vector<uint8_t> msg(NLMSG_HDRLEN + NLMSG_ALIGN(sizeof(xfrm_usersa_info)), 0);

  nlmsghdr nlh{};
  nlh.nlmsg_type  = XFRM_MSG_NEWSA;
  nlh.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE;
  nlh.nlmsg_seq   = seq;
  std::memcpy(msg.data(), &nlh, sizeof(nlh));

  xfrm_usersa_info sa{};
  sa.sel.family            = AF_INET;
  sa.id.daddr.a4           = dst_be;
  sa.id.spi                = htonl(spi);
  sa.id.proto              = IPPROTO_ESP;
  sa.saddr.a4              = src_be;
  sa.lft.soft_byte_limit   = XFRM_INF;
  sa.lft.hard_byte_limit   = XFRM_INF;
  sa.lft.soft_packet_limit = XFRM_INF;
  sa.lft.hard_packet_limit = XFRM_INF;
  sa.reqid                 = spi;
  sa.family                = AF_INET;
  sa.mode                  = XFRM_MODE_TUNNEL;
  sa.replay_window         = 32;
  sa.flags                 = XFRM_STATE_NOPMTUDISC;
  std::memcpy(msg.data() + NLMSG_HDRLEN, &sa, sizeof(sa));

  auto                 combined = kdf.combined_bytes();
  std::vector<uint8_t> aead_buf(sizeof(xfrm_algo_aead) + combined.size(), 0);
  xfrm_algo_aead       aead{};
  std::strncpy(aead.alg_name, "rfc4106(gcm(aes))", sizeof(aead.alg_name) - 1);
  aead.alg_key_len = static_cast<uint32_t>(combined.size() * 8u); // 160 bits (AES-128) or 288 bits (AES-256).
  aead.alg_icv_len = 128u;                                        // 128 bits.
  std::memcpy(aead_buf.data(), &aead, sizeof(aead));
  std::memcpy(aead_buf.data() + sizeof(xfrm_algo_aead), combined.data(), combined.size());

  append_nla(msg, XFRMA_ALG_AEAD, aead_buf.data(), aead_buf.size());
  secure_zeroize(combined.data(), combined.size());
  secure_zeroize(aead_buf.data(), aead_buf.size());
  finalize_nlmsg_len(msg);
  return msg;
}

std::vector<uint8_t> build_newpolicy_msg(uint32_t seq,
                                         uint32_t src_be,
                                         uint32_t dst_be,
                                         uint32_t spi,
                                         bool     is_f1u,
                                         bool     donor_to_iab,
                                         bool     is_outbound)
{
  std::vector<uint8_t> msg(NLMSG_HDRLEN + NLMSG_ALIGN(sizeof(xfrm_userpolicy_info)), 0);

  nlmsghdr nlh{};
  nlh.nlmsg_type  = XFRM_MSG_NEWPOLICY;
  nlh.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE;
  nlh.nlmsg_seq   = seq;
  std::memcpy(msg.data(), &nlh, sizeof(nlh));

  xfrm_userpolicy_info pol{};
  pol.sel                   = make_selector(src_be, dst_be, is_f1u, donor_to_iab);
  pol.lft.soft_byte_limit   = XFRM_INF;
  pol.lft.hard_byte_limit   = XFRM_INF;
  pol.lft.soft_packet_limit = XFRM_INF;
  pol.lft.hard_packet_limit = XFRM_INF;
  pol.priority              = 100;
  pol.dir                   = is_outbound ? XFRM_POLICY_OUT : XFRM_POLICY_IN;
  pol.action                = XFRM_POLICY_ALLOW;
  std::memcpy(msg.data() + NLMSG_HDRLEN, &pol, sizeof(pol));

  xfrm_user_tmpl tmpl{};
  tmpl.id.daddr.a4 = dst_be;
  tmpl.id.proto    = IPPROTO_ESP;
  tmpl.family      = AF_INET;
  tmpl.saddr.a4    = src_be;
  tmpl.reqid       = spi;
  tmpl.mode        = XFRM_MODE_TUNNEL;
  tmpl.aalgos      = ~uint32_t{0};
  tmpl.ealgos      = ~uint32_t{0};
  tmpl.calgos      = ~uint32_t{0};

  append_nla(msg, XFRMA_TMPL, &tmpl, sizeof(tmpl));
  finalize_nlmsg_len(msg);
  return msg;
}

std::vector<uint8_t> build_delsa_msg(uint32_t seq, uint32_t dst_be, uint32_t spi)
{
  std::vector<uint8_t> msg(NLMSG_HDRLEN + align_nl<xfrm_usersa_id>(sizeof(xfrm_usersa_id)), 0);

  nlmsghdr nlh{};
  nlh.nlmsg_type  = XFRM_MSG_DELSA;
  nlh.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
  nlh.nlmsg_seq   = seq;
  std::memcpy(msg.data(), &nlh, sizeof(nlh));

  xfrm_usersa_id sid{};
  sid.daddr.a4 = dst_be;
  sid.spi      = htonl(spi);
  sid.family   = AF_INET;
  sid.proto    = IPPROTO_ESP;
  std::memcpy(msg.data() + NLMSG_HDRLEN, &sid, sizeof(sid));
  finalize_nlmsg_len(msg);
  return msg;
}

std::vector<uint8_t> build_delpolicy_msg(uint32_t seq,
                                         uint32_t src_be,
                                         uint32_t dst_be,
                                         bool     is_f1u,
                                         bool     donor_to_iab,
                                         bool     is_outbound)
{
  std::vector<uint8_t> msg(NLMSG_HDRLEN + align_nl<xfrm_userpolicy_id>(sizeof(xfrm_userpolicy_id)), 0);

  nlmsghdr nlh{};
  nlh.nlmsg_type  = XFRM_MSG_DELPOLICY;
  nlh.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
  nlh.nlmsg_seq   = seq;
  std::memcpy(msg.data(), &nlh, sizeof(nlh));

  xfrm_userpolicy_id pid{};
  pid.sel = make_selector(src_be, dst_be, is_f1u, donor_to_iab);
  pid.dir = is_outbound ? XFRM_POLICY_OUT : XFRM_POLICY_IN;
  std::memcpy(msg.data() + NLMSG_HDRLEN, &pid, sizeof(pid));
  finalize_nlmsg_len(msg);
  return msg;
}

expected<void, std::string>
send_xfrm_messages(const std::vector<std::vector<uint8_t>>& msgs, int& out_errno, bool ignore_missing = false)
{
  out_errno = 0;
  int fd    = ::socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_XFRM);
  if (fd < 0) {
    out_errno = errno;
    return make_unexpected(std::string("Failed to open NETLINK_XFRM socket: ") + std::strerror(out_errno));
  }

  sockaddr_nl local{};
  local.nl_family = AF_NETLINK;
  if (::bind(fd, reinterpret_cast<const sockaddr*>(&local), sizeof(local)) < 0) {
    out_errno = errno;
    ::close(fd);
    return make_unexpected(std::string("Failed to bind NETLINK_XFRM socket: ") + std::strerror(out_errno));
  }

  sockaddr_nl kernel{};
  kernel.nl_family = AF_NETLINK;

  std::array<uint8_t, 4096> rx_buf{};
  for (const auto& msg : msgs) {
    ssize_t sent = ::sendto(
        fd, msg.data(), msg.size(), 0, reinterpret_cast<const sockaddr*>(&kernel), sizeof(kernel));
    if (sent < 0 || static_cast<size_t>(sent) != msg.size()) {
      out_errno = errno;
      ::close(fd);
      return make_unexpected(std::string("Failed to send NETLINK_XFRM message: ") + std::strerror(out_errno));
    }

    ssize_t rcvd = ::recv(fd, rx_buf.data(), rx_buf.size(), 0);
    if (rcvd < 0) {
      out_errno = errno;
      ::close(fd);
      return make_unexpected(std::string("Failed to recv NETLINK_XFRM ACK: ") + std::strerror(out_errno));
    }
    if (static_cast<size_t>(rcvd) >= sizeof(nlmsghdr)) {
      nlmsghdr rnl{};
      std::memcpy(&rnl, rx_buf.data(), sizeof(rnl));
      if (rnl.nlmsg_type == NLMSG_ERROR && static_cast<size_t>(rcvd) >= sizeof(nlmsghdr) + sizeof(nlmsgerr)) {
        nlmsgerr err{};
        std::memcpy(&err, rx_buf.data() + sizeof(nlmsghdr), sizeof(err));
        if (err.error != 0) {
          const int net_err = -err.error;
          if (ignore_missing && (net_err == ENOENT || net_err == ESRCH)) {
            continue;
          }
          out_errno = net_err;
          ::close(fd);
          return make_unexpected(std::string("NETLINK_XFRM rejected message: ") + std::strerror(out_errno));
        }
      }
    }
  }

  ::close(fd);
  return {};
}

std::string bytes_to_hex(const uint8_t* data, size_t len)
{
  static constexpr char hex_chars[] = "0123456789abcdef";
  std::string           out;
  out.reserve(len * 2);
  for (size_t i = 0; i < len; ++i) {
    out.push_back(hex_chars[(data[i] >> 4) & 0x0Fu]);
    out.push_back(hex_chars[data[i] & 0x0Fu]);
  }
  return out;
}

} // namespace

expected<std::array<uint8_t, 32>, std::string> parse_iab_psk_hex(const std::string& psk_hex)
{
  if (psk_hex.size() != 64) {
    return make_unexpected(std::string("IAB IPsec PSK hex must be exactly 64 hex characters (32 bytes)"));
  }
  std::array<uint8_t, 32> out{};
  auto                    hex_val = [](char c) -> int {
    if (c >= '0' && c <= '9') {
      return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
      return 10 + (c - 'a');
    }
    if (c >= 'A' && c <= 'F') {
      return 10 + (c - 'A');
    }
    return -1;
  };
  for (size_t i = 0; i < 32; ++i) {
    int hi = hex_val(psk_hex[2 * i]);
    int lo = hex_val(psk_hex[2 * i + 1]);
    if (hi < 0 || lo < 0) {
      return make_unexpected(std::string("IAB IPsec PSK contains non-hex characters"));
    }
    out[i] = static_cast<uint8_t>((hi << 4) | lo);
  }
  return out;
}

bool is_valid_iab_ipsec_ipv4_be(uint32_t ipv4_be)
{
  uint32_t host = ntohl(ipv4_be);
  if (host == 0u) {
    return false;
  }
  // Reject full 127.0.0.0/8 loopback block.
  if (((host >> 24) & 0xFFu) == 127u) {
    return false;
  }
  return true;
}

bool is_valid_iab_ipsec_ipv4(const std::string& ip_str)
{
  if (ip_str.empty()) {
    return false;
  }
  in_addr addr{};
  if (::inet_pton(AF_INET, ip_str.c_str(), &addr) != 1) {
    return false;
  }
  return is_valid_iab_ipsec_ipv4_be(addr.s_addr);
}

expected<uint32_t, std::string> parse_ipv4_be(const std::string& ip_str)
{
  in_addr addr{};
  if (::inet_pton(AF_INET, ip_str.c_str(), &addr) != 1) {
    return make_unexpected(std::string("Invalid IPv4 address: '") + ip_str + "'");
  }
  return addr.s_addr;
}

std::string format_ipv4_be(uint32_t ipv4_be)
{
  char    buf[INET_ADDRSTRLEN] = {};
  in_addr addr{};
  addr.s_addr = ipv4_be;
  if (::inet_ntop(AF_INET, &addr, buf, sizeof(buf)) == nullptr) {
    return {};
  }
  return std::string(buf);
}

iab_ipsec_kdf_material derive_iab_ipsec_kdf(const std::array<uint8_t, 32>& psk_raw,
                                            uint32_t                       src_ipv4_be,
                                            uint32_t                       dst_ipv4_be,
                                            bool                           is_f1u,
                                            iab_ipsec_aead_cipher          cipher)
{
  auto compute_sha256 = [](const uint8_t* data, size_t len, std::array<uint8_t, 32>& digest) {
#if OCUDU_MBEDTLS_PSA
    ocudu_assert(crypto_init() == 0, "Failure initializing PSA crypto");
    size_t out_len = 0;
    psa_hash_compute(PSA_ALG_SHA_256, data, len, digest.data(), digest.size(), &out_len);
#else
    mbedtls_md(mbedtls_md_info_from_type(MBEDTLS_MD_SHA256), data, len, digest.data());
#endif
  };

  iab_ipsec_kdf_material out{};

  if (cipher == iab_ipsec_aead_cipher::aes_256_gcm) {
    const char*  tag     = is_f1u ? kdf_tag_f1u_256 : kdf_tag_f1c_256;
    const size_t tag_len = 14u;

    // Derive 256-bit key (counter=0x01) and 32-bit salt (counter=0x02) for RFC 4106 AES-256-GCM.
    std::array<uint8_t, 32 + 4 + 4 + 14 + 1> input{};
    std::memcpy(input.data(), psk_raw.data(), 32);
    std::memcpy(input.data() + 32, &src_ipv4_be, 4);
    std::memcpy(input.data() + 36, &dst_ipv4_be, 4);
    std::memcpy(input.data() + 40, tag, tag_len);

    std::array<uint8_t, 32> digest{};
    input[54] = 0x01u;
    compute_sha256(input.data(), input.size(), digest);
    std::memcpy(out.key_256.data(), digest.data(), 32);
    std::memcpy(out.key.data(), digest.data(), 16);

    input[54] = 0x02u;
    compute_sha256(input.data(), input.size(), digest);
    std::memcpy(out.salt.data(), digest.data(), 4);
    out.key_len = 32u;

    secure_zeroize(input);
    secure_zeroize(digest);
    return out;
  }

  const char*  tag     = is_f1u ? kdf_tag_f1u : kdf_tag_f1c;
  const size_t tag_len = 11u;

  std::array<uint8_t, 32 + 4 + 4 + 11> input{};
  std::memcpy(input.data(), psk_raw.data(), 32);
  std::memcpy(input.data() + 32, &src_ipv4_be, 4);
  std::memcpy(input.data() + 36, &dst_ipv4_be, 4);
  std::memcpy(input.data() + 40, tag, tag_len);

  std::array<uint8_t, 32> digest{};
  compute_sha256(input.data(), input.size(), digest);

  std::memcpy(out.key.data(), digest.data(), 16);
  std::memcpy(out.key_256.data(), digest.data(), 16);
  std::memcpy(out.salt.data(), digest.data() + 16, 4);
  out.key_len = 16u;

  secure_zeroize(input);
  secure_zeroize(digest);
  return out;
}

uint32_t derive_iab_ipsec_spi(uint32_t spi_base, uint32_t iab_du_ipv4_be, bool is_f1u, bool donor_to_iab)
{
  const uint32_t id16     = static_cast<uint16_t>(ntohl(iab_du_ipv4_be) & 0xFFFFu);
  const uint32_t dir_role = (is_f1u ? 2u : 0u) + (donor_to_iab ? 1u : 0u);
  return spi_base + (id16 << 2u) + dir_role;
}

expected<std::vector<std::vector<uint8_t>>, std::string>
build_iab_xfrm_tunnel_pair_messages(const iab_ipsec_xfrm_config& cfg,
                                    const iab_ipsec_tunnel_spec& spec,
                                    iab_ipsec_provision_result*  out_details)
{
  if (!is_valid_iab_ipsec_ipv4_be(spec.local_ipv4_be)) {
    return make_unexpected(std::string("Invalid local IPsec endpoint (zero or 127.0.0.0/8 loopback rejected)"));
  }
  if (!is_valid_iab_ipsec_ipv4_be(spec.remote_ipv4_be)) {
    return make_unexpected(std::string("Invalid remote IPsec endpoint (zero or 127.0.0.0/8 loopback rejected)"));
  }
  if (spec.iab_du_ipv4_be == 0) {
    return make_unexpected(std::string("Invalid iab_du_ipv4_be (zero)"));
  }

  auto psk_res = parse_iab_psk_hex(cfg.psk_hex);
  if (!psk_res.has_value()) {
    return make_unexpected(psk_res.error());
  }
  auto psk_raw = psk_res.value();

  const bool out_donor_to_iab = spec.local_is_donor;
  const bool in_donor_to_iab  = !spec.local_is_donor;

  const uint32_t out_spi = derive_iab_ipsec_spi(cfg.spi_base, spec.iab_du_ipv4_be, spec.is_f1u, out_donor_to_iab);
  const uint32_t in_spi  = derive_iab_ipsec_spi(cfg.spi_base, spec.iab_du_ipv4_be, spec.is_f1u, in_donor_to_iab);

  const auto out_kdf = derive_iab_ipsec_kdf(psk_raw, spec.local_ipv4_be, spec.remote_ipv4_be, spec.is_f1u, cfg.cipher);
  const auto in_kdf  = derive_iab_ipsec_kdf(psk_raw, spec.remote_ipv4_be, spec.local_ipv4_be, spec.is_f1u, cfg.cipher);
  secure_zeroize(psk_raw);

  std::vector<std::vector<uint8_t>> msgs;
  msgs.reserve(4);
  msgs.push_back(build_newsa_msg(1, spec.local_ipv4_be, spec.remote_ipv4_be, out_spi, out_kdf));
  msgs.push_back(
      build_newpolicy_msg(2, spec.local_ipv4_be, spec.remote_ipv4_be, out_spi, spec.is_f1u, out_donor_to_iab, true));
  msgs.push_back(build_newsa_msg(3, spec.remote_ipv4_be, spec.local_ipv4_be, in_spi, in_kdf));
  msgs.push_back(
      build_newpolicy_msg(4, spec.remote_ipv4_be, spec.local_ipv4_be, in_spi, spec.is_f1u, in_donor_to_iab, false));

  if (out_details != nullptr) {
    out_details->outbound_spi   = out_spi;
    out_details->inbound_spi    = in_spi;
    out_details->outbound_kdf   = out_kdf;
    out_details->inbound_kdf    = in_kdf;
    out_details->netlink_frames = msgs;
  }

  return msgs;
}

iab_ipsec_xfrm_manager::iab_ipsec_xfrm_manager(iab_ipsec_xfrm_config cfg) : cfg_(std::move(cfg))
{
  zeroize_reg_ = scoped_zeroize_registration(
      emergency_zeroize_registry::instance(), "iab_ipsec_xfrm_manager", [this]() { zeroize(); });
}

iab_ipsec_xfrm_manager::~iab_ipsec_xfrm_manager()
{
  zeroize_reg_.reset();
  zeroize();
}

void iab_ipsec_xfrm_manager::zeroize() noexcept
{
  if (!cfg_.psk_hex.empty()) {
    secure_zeroize(cfg_.psk_hex.data(), cfg_.psk_hex.size());
    cfg_.psk_hex.clear();
  }
}

expected<iab_ipsec_provision_result, std::string>
iab_ipsec_xfrm_manager::provision_tunnel_pair(const iab_ipsec_tunnel_spec& spec)
{
  auto& logger = ocudulog::fetch_basic_logger("SEC");

  iab_ipsec_provision_result res{};
  if (!cfg_.enabled) {
    return res;
  }

  auto msgs_res = build_iab_xfrm_tunnel_pair_messages(cfg_, spec, &res);
  if (!msgs_res.has_value()) {
    return make_unexpected(msgs_res.error());
  }

  if (cfg_.backend == iab_ipsec_backend::strongswan) {
    auto sw_res = write_strongswan_config(spec, res);
    if (!sw_res.has_value()) {
      return make_unexpected(sw_res.error());
    }
    return res;
  }

  if (cfg_.dry_run) {
    res.applied_to_kernel = false;
    return res;
  }

  int  err = 0;
  auto tx  = send_xfrm_messages(res.netlink_frames, err);
  if (!tx.has_value()) {
    res.applied_to_kernel = false;
    res.last_errno        = err;
    logger.warning("IAB IPsec NETLINK_XFRM programming failed (errno={}): {}", err, tx.error());
    return make_unexpected(tx.error());
  }

  res.applied_to_kernel = true;
  logger.info("IAB IPsec XFRM {} tunnel provisioned: local={} remote={} out_spi=0x{:x} in_spi=0x{:x}",
              spec.is_f1u ? "F1-U" : "F1-C",
              format_ipv4_be(spec.local_ipv4_be),
              format_ipv4_be(spec.remote_ipv4_be),
              res.outbound_spi,
              res.inbound_spi);
  return res;
}

expected<void, std::string>
iab_ipsec_xfrm_manager::remove_tunnel_pair(const iab_ipsec_tunnel_spec&        spec,
                                           std::vector<std::vector<uint8_t>>* out_frames)
{
  if (!cfg_.enabled || cfg_.backend != iab_ipsec_backend::xfrm) {
    return {};
  }
  if (!is_valid_iab_ipsec_ipv4_be(spec.local_ipv4_be) || !is_valid_iab_ipsec_ipv4_be(spec.remote_ipv4_be) ||
      !is_valid_iab_ipsec_ipv4_be(spec.iab_du_ipv4_be)) {
    return make_unexpected(std::string("Invalid or loopback IPv4 address in remove_tunnel_pair"));
  }

  const bool     out_donor_to_iab = spec.local_is_donor;
  const bool     in_donor_to_iab  = !spec.local_is_donor;
  const uint32_t out_spi          = derive_iab_ipsec_spi(cfg_.spi_base, spec.iab_du_ipv4_be, spec.is_f1u, out_donor_to_iab);
  const uint32_t in_spi           = derive_iab_ipsec_spi(cfg_.spi_base, spec.iab_du_ipv4_be, spec.is_f1u, in_donor_to_iab);

  std::vector<std::vector<uint8_t>> msgs;
  msgs.reserve(4);
  msgs.push_back(build_delpolicy_msg(1, spec.local_ipv4_be, spec.remote_ipv4_be, spec.is_f1u, out_donor_to_iab, true));
  msgs.push_back(build_delsa_msg(2, spec.remote_ipv4_be, out_spi));
  msgs.push_back(build_delpolicy_msg(3, spec.remote_ipv4_be, spec.local_ipv4_be, spec.is_f1u, in_donor_to_iab, false));
  msgs.push_back(build_delsa_msg(4, spec.local_ipv4_be, in_spi));

  if (out_frames != nullptr) {
    *out_frames = msgs;
  }

  if (cfg_.dry_run) {
    return {};
  }

  int err = 0;
  return send_xfrm_messages(msgs, err, /*ignore_missing=*/true);
}

expected<void, std::string> iab_ipsec_xfrm_manager::write_strongswan_config(const iab_ipsec_tunnel_spec&      spec,
                                                                            const iab_ipsec_provision_result& res)
{
  std::error_code       ec;
  std::filesystem::path conf_path(cfg_.strongswan_conf_path);
  if (conf_path.has_parent_path()) {
    std::filesystem::create_directories(conf_path.parent_path(), ec);
    if (ec) {
      return make_unexpected(std::string("Failed to create strongswan config directory: ") + ec.message());
    }
  }

  const std::string local_ip  = format_ipv4_be(spec.local_ipv4_be);
  const std::string remote_ip = format_ipv4_be(spec.remote_ipv4_be);
  const std::string proto_str = spec.is_f1u ? "udp/2152" : "sctp";
  const std::string conn_name = (spec.is_f1u ? std::string("iab-f1u-") : std::string("iab-f1c-")) + remote_ip;

  const bool existed_non_empty = std::filesystem::exists(conf_path, ec) && !ec &&
                                 std::filesystem::file_size(conf_path, ec) > 0 && !ec;
  std::ofstream ofs(conf_path, std::ios::out | std::ios::app);
  if (!ofs.is_open()) {
    return make_unexpected(std::string("Failed to open strongswan config file: ") + cfg_.strongswan_conf_path);
  }

  auto        out_comb      = res.outbound_kdf.combined_bytes();
  auto        in_comb       = res.inbound_kdf.combined_bytes();
  const char* esp_proposals = (cfg_.cipher == iab_ipsec_aead_cipher::aes_256_gcm) ? "aes256gcm16" : "aes128gcm16";

  if (!existed_non_empty) {
    ofs << "# Auto-generated by OCUDU IAB NDS/IP strongSwan backend\n";
  }
  ofs << "connections {\n"
      << "  " << conn_name << " {\n"
      << "    version = 2\n"
      << "    local_addrs = " << local_ip << "\n"
      << "    remote_addrs = " << remote_ip << "\n"
      << "    local {\n"
      << "      auth = psk\n"
      << "      id = " << local_ip << "\n"
      << "    }\n"
      << "    remote {\n"
      << "      auth = psk\n"
      << "      id = " << remote_ip << "\n"
      << "    }\n"
      << "    children {\n"
      << "      " << conn_name << "-child {\n"
      << "        mode = tunnel\n"
      << "        local_ts = " << local_ip << "/32[" << proto_str << "]\n"
      << "        remote_ts = " << remote_ip << "/32[" << proto_str << "]\n"
      << "        esp_proposals = " << esp_proposals << "\n"
      << "        # Derived XFRM metadata: out_spi=0x" << std::hex << res.outbound_spi << " in_spi=0x" << res.inbound_spi
      << std::dec << "\n"
      << "        # out_key_salt=0x" << bytes_to_hex(out_comb.data(), out_comb.size()) << "\n"
      << "        # in_key_salt=0x" << bytes_to_hex(in_comb.data(), in_comb.size()) << "\n"
      << "      }\n"
      << "    }\n"
      << "  }\n"
      << "}\n"
      << "secrets {\n"
      << "  ike-" << conn_name << " {\n"
      << "    id-local = " << local_ip << "\n"
      << "    id-remote = " << remote_ip << "\n"
      << "    secret = 0x" << cfg_.psk_hex << "\n"
      << "  }\n"
      << "}\n";
  secure_zeroize(out_comb.data(), out_comb.size());
  secure_zeroize(in_comb.data(), in_comb.size());
  ofs.flush();
  ofs.close();

  std::filesystem::permissions(
      conf_path, std::filesystem::perms::owner_read | std::filesystem::perms::owner_write, std::filesystem::perm_options::replace, ec);
  if (ec) {
    return make_unexpected(std::string("Failed to set 0600 permissions on strongswan config file: ") + ec.message());
  }
  return {};
}

} // namespace ocudu::security
