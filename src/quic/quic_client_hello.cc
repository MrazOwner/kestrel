#include "quic/quic_client_hello.h"

#include <array>
#include <cstddef>
#include <cstdint>
#include <string_view>
#include <vector>

#include "util/rand.h"

namespace kestrel::quic {

namespace {

constexpr std::uint16_t k_ext_server_name = 0x0000;
constexpr std::uint16_t k_ext_supported_groups = 0x000A;
constexpr std::uint16_t k_ext_signature_algorithms = 0x000D;
constexpr std::uint16_t k_ext_alpn = 0x0010;
constexpr std::uint16_t k_ext_supported_versions = 0x002B;
constexpr std::uint16_t k_ext_psk_key_exchange_modes = 0x002D;
constexpr std::uint16_t k_ext_key_share = 0x0033;
constexpr std::uint16_t k_ext_quic_transport_parameters = 0x0039;
constexpr std::uint16_t k_ext_application_settings = 0x4469;
constexpr std::uint16_t k_ext_grease = 0x1A1A;
constexpr std::uint16_t k_grease_cipher = 0x0A0A;
constexpr std::uint16_t k_tls_aes_128_gcm_sha256 = 0x1301;
constexpr std::uint16_t k_tls_aes_256_gcm_sha384 = 0x1302;
constexpr std::uint16_t k_tls_chacha20_poly1305_sha256 = 0x1303;
constexpr std::uint16_t k_group_x25519 = 0x001D;
constexpr std::uint16_t k_group_secp256r1 = 0x0017;
constexpr std::uint16_t k_group_secp384r1 = 0x0018;
constexpr std::uint16_t k_sig_rsa_pss_sha256 = 0x0804;
constexpr std::uint16_t k_sig_rsa_pss_sha384 = 0x0805;
constexpr std::uint16_t k_sig_rsa_pss_sha512 = 0x0806;
constexpr std::uint16_t k_sig_ecdsa_sha256 = 0x0403;
constexpr std::uint16_t k_sig_ecdsa_sha384 = 0x0503;
constexpr std::uint16_t k_sig_ed25519 = 0x0807;
constexpr std::uint16_t k_sig_rsa_pkcs1_sha256 = 0x0401;
constexpr std::uint16_t k_sig_rsa_pkcs1_sha384 = 0x0501;
constexpr std::uint16_t k_sig_rsa_pkcs1_sha512 = 0x0601;
constexpr std::uint16_t k_tls13 = 0x0304;

void append_u16(std::vector<std::uint8_t>& out, std::uint16_t value) {
  out.push_back(static_cast<std::uint8_t>(value >> 8U));
  out.push_back(static_cast<std::uint8_t>(value & 0xFFU));
}

void append_u24(std::vector<std::uint8_t>& out, std::uint32_t value) {
  out.push_back(static_cast<std::uint8_t>((value >> 16U) & 0xFFU));
  out.push_back(static_cast<std::uint8_t>((value >> 8U) & 0xFFU));
  out.push_back(static_cast<std::uint8_t>(value & 0xFFU));
}

// RFC 9000 varint writer (up to 4 bytes is enough for our parameters).
void append_quic_varint(std::vector<std::uint8_t>& out, std::uint64_t value) {
  if (value < 0x40) {
    out.push_back(static_cast<std::uint8_t>(value));
    return;
  }
  if (value < 0x4000) {
    out.push_back(static_cast<std::uint8_t>(0x40U | (value >> 8U)));
    out.push_back(static_cast<std::uint8_t>(value & 0xFFU));
    return;
  }
  out.push_back(static_cast<std::uint8_t>(0x80U | (value >> 24U)));
  out.push_back(static_cast<std::uint8_t>((value >> 16U) & 0xFFU));
  out.push_back(static_cast<std::uint8_t>((value >> 8U) & 0xFFU));
  out.push_back(static_cast<std::uint8_t>(value & 0xFFU));
}

void append_extension(std::vector<std::uint8_t>& extensions, std::uint16_t type,
                      const std::vector<std::uint8_t>& data) {
  append_u16(extensions, type);
  append_u16(extensions, static_cast<std::uint16_t>(data.size()));
  extensions.insert(extensions.end(), data.begin(), data.end());
}

std::vector<std::uint8_t> server_name_extension(std::string_view sni) {
  std::vector<std::uint8_t> name(sni.begin(), sni.end());
  std::vector<std::uint8_t> entry;
  entry.push_back(0);  // host_name
  append_u16(entry, static_cast<std::uint16_t>(name.size()));
  entry.insert(entry.end(), name.begin(), name.end());

  std::vector<std::uint8_t> data;
  append_u16(data, static_cast<std::uint16_t>(entry.size()));
  data.insert(data.end(), entry.begin(), entry.end());
  return data;
}

std::vector<std::uint8_t> alpn_extension(std::string_view alpn) {
  std::vector<std::uint8_t> data;
  const auto list_length = static_cast<std::uint16_t>(1 + alpn.size());
  append_u16(data, list_length);
  data.push_back(static_cast<std::uint8_t>(alpn.size()));
  data.insert(data.end(), alpn.begin(), alpn.end());
  return data;
}

std::vector<std::uint8_t> supported_groups_extension() {
  std::vector<std::uint8_t> data;
  constexpr std::uint16_t k_grease_group = 0x2A2A;
  append_u16(data, 10);  // GREASE, x25519, secp256r1, secp384r1, GREASE
  append_u16(data, k_grease_group);
  append_u16(data, k_group_x25519);
  append_u16(data, k_group_secp256r1);
  append_u16(data, k_group_secp384r1);
  append_u16(data, 0x4A4A);
  return data;
}

std::vector<std::uint8_t> signature_algorithms_extension() {
  std::vector<std::uint8_t> data;
  append_u16(data, 18);
  append_u16(data, k_sig_ecdsa_sha256);
  append_u16(data, k_sig_rsa_pss_sha256);
  append_u16(data, k_sig_rsa_pkcs1_sha256);
  append_u16(data, k_sig_ecdsa_sha384);
  append_u16(data, k_sig_rsa_pss_sha384);
  append_u16(data, k_sig_rsa_pkcs1_sha384);
  append_u16(data, k_sig_rsa_pss_sha512);
  append_u16(data, k_sig_rsa_pkcs1_sha512);
  append_u16(data, k_sig_ed25519);
  return data;
}

std::vector<std::uint8_t> supported_versions_extension() {
  std::vector<std::uint8_t> data;
  data.push_back(4);  // list length: GREASE + TLS 1.3
  append_u16(data, 0x2A2A);
  append_u16(data, k_tls13);
  return data;
}

std::vector<std::uint8_t> key_share_extension() {
  std::array<std::uint8_t, 32> public_key{};
  rand::fill(public_key);
  std::array<std::uint8_t, 1> grease_key{};
  rand::fill(grease_key);

  std::vector<std::uint8_t> share;
  append_u16(share, 0x2A2A);  // GREASE key share
  append_u16(share, 1);
  share.insert(share.end(), grease_key.begin(), grease_key.end());
  append_u16(share, k_group_x25519);
  append_u16(share, 32);
  share.insert(share.end(), public_key.begin(), public_key.end());

  std::vector<std::uint8_t> data;
  append_u16(data, static_cast<std::uint16_t>(share.size()));
  data.insert(data.end(), share.begin(), share.end());
  return data;
}

std::vector<std::uint8_t> psk_key_exchange_modes_extension() {
  return {1, 1};  // list length 1, psk_dhe_ke
}

// HTTP/3 application settings (RFC 9297): an empty QPACK table and no dynamic
// table, the values a Chrome-like client sends in its Initial.
std::vector<std::uint8_t> application_settings_extension() {
  std::vector<std::uint8_t> data;
  const auto add = [&data](std::uint64_t id, std::uint64_t value) {
    append_quic_varint(data, id);
    append_quic_varint(data, value);
  };
  add(0x01, 0);  // SETTINGS_QPACK_MAX_TABLE_CAPACITY
  add(0x06, 0);  // SETTINGS_MAX_FIELD_SECTION_SIZE
  add(0x07, 0);  // SETTINGS_QPACK_BLOCKED_STREAMS
  return data;
}

// RFC 9000 section 18.2 client transport parameters.
std::vector<std::uint8_t> transport_parameters_extension() {
  std::vector<std::uint8_t> data;
  const auto add = [&data](std::uint64_t id, std::uint64_t value) {
    append_quic_varint(data, id);
    std::vector<std::uint8_t> encoded;
    append_quic_varint(encoded, value);
    append_quic_varint(data, encoded.size());
    data.insert(data.end(), encoded.begin(), encoded.end());
  };
  const auto add_empty = [&data](std::uint64_t id) {
    append_quic_varint(data, id);
    append_quic_varint(data, 0);
  };

  add(0x01, 30'000);     // max_idle_timeout
  add(0x03, 1472);       // max_udp_payload_size
  add(0x04, 1'048'576);  // initial_max_data
  add(0x05, 262'144);    // initial_max_stream_data_bidi_local
  add(0x06, 262'144);    // initial_max_stream_data_bidi_remote
  add(0x07, 262'144);    // initial_max_stream_data_uni
  add(0x08, 100);        // initial_max_streams_bidi
  add(0x09, 100);        // initial_max_streams_uni
  add(0x0A, 3);          // ack_delay_exponent
  add(0x0B, 25);         // max_ack_delay
  add_empty(0x0C);       // disable_active_migration
  add(0x0E, 4);          // active_connection_id_limit
  add_empty(0x0F);       // initial_source_connection_id (empty SCID)
  add_empty(0x2AB2);     // GREASE transport parameter
  return data;
}

}  // namespace

Result<std::vector<std::uint8_t>> build_client_hello(std::string_view sni,
                                                     const ClientHelloOptions& options) {
  if (sni.empty()) {
    return fail(Err::runtime, "quic: ClientHello needs an SNI");
  }

  std::vector<std::uint8_t> extensions;
  std::array<std::uint8_t, 1> grease{};
  rand::fill(grease);
  const std::vector<std::uint8_t> grease_data(grease.begin(), grease.end());
  append_extension(extensions, 0x0A0A, grease_data);
  append_extension(extensions, k_ext_server_name, server_name_extension(sni));
  append_extension(extensions, k_ext_supported_groups, supported_groups_extension());
  append_extension(extensions, k_ext_key_share, key_share_extension());
  append_extension(extensions, k_ext_signature_algorithms, signature_algorithms_extension());
  append_extension(extensions, k_ext_alpn, alpn_extension(options.alpn));
  append_extension(extensions, k_ext_supported_versions, supported_versions_extension());
  append_extension(extensions, k_ext_psk_key_exchange_modes, psk_key_exchange_modes_extension());
  append_extension(extensions, k_ext_application_settings, application_settings_extension());
  append_extension(extensions, k_ext_quic_transport_parameters, transport_parameters_extension());

  std::vector<std::uint8_t> body;
  body.push_back(0x03);  // legacy_version TLS 1.2
  body.push_back(0x03);
  std::array<std::uint8_t, 32> random{};
  rand::fill(random);
  body.insert(body.end(), random.begin(), random.end());

  std::array<std::uint8_t, 32> session_id{};
  rand::fill(session_id);
  body.push_back(static_cast<std::uint8_t>(session_id.size()));
  body.insert(body.end(), session_id.begin(), session_id.end());

  append_u16(body, 8);  // cipher suites
  append_u16(body, k_grease_cipher);
  append_u16(body, k_tls_aes_128_gcm_sha256);
  append_u16(body, k_tls_aes_256_gcm_sha384);
  append_u16(body, k_tls_chacha20_poly1305_sha256);

  body.push_back(1);  // compression methods
  body.push_back(0);  // null

  append_u16(body, static_cast<std::uint16_t>(extensions.size()));
  body.insert(body.end(), extensions.begin(), extensions.end());

  std::vector<std::uint8_t> handshake;
  handshake.push_back(0x01);  // client_hello
  append_u24(handshake, static_cast<std::uint32_t>(body.size()));
  handshake.insert(handshake.end(), body.begin(), body.end());
  return handshake;
}

}  // namespace kestrel::quic
