#pragma once

#include <client.h>
#include <crypto_context.h>
#include <peer.h>
#include <tb_utils.h>

#include <signatures.pb.h>
#include <universal_message.pb.h>

#include <algorithm>
#include <array>
#include <cstring>
#include <vector>

#include "test_constants.h"

inline std::vector<uint8_t> frame_universal_message(const UniversalMessage_RoutableMessage &message) {
  size_t encoded_length = UniversalMessage_RoutableMessage_size;
  std::vector<pb_byte_t> encoded(UniversalMessage_RoutableMessage_size);
  auto status =
      TeslaBLE::pb_encode_fields(encoded.data(), &encoded_length, UniversalMessage_RoutableMessage_fields, &message);
  if (status != TeslaBLE::TeslaBLE_Status_E_OK) {
    return {};
  }

  std::vector<uint8_t> framed(encoded_length + 2);
  framed[0] = static_cast<uint8_t>((encoded_length >> 8) & 0xFF);
  framed[1] = static_cast<uint8_t>(encoded_length & 0xFF);
  std::copy_n(encoded.begin(), encoded_length, framed.begin() + 2);
  return framed;
}

// A vehicle's reply to a session info request: mock_message's session info, signed for request_uuid.
inline std::vector<uint8_t> make_session_info_response(const pb_byte_t *request_uuid, size_t request_uuid_length,
                                                       const pb_byte_t *mock_message, size_t mock_message_length,
                                                       const uint32_t *counter = nullptr,
                                                       const Signatures_Session_Info_Status *status = nullptr) {
  if (!request_uuid || request_uuid_length == 0) {
    return {};
  }

  TeslaBLE::CryptoContext crypto_context;
  auto load_status = crypto_context.load_private_key(
      reinterpret_cast<const uint8_t *>(TeslaBLE::TestConstants::CLIENT_PRIVATE_KEY_PEM),
      strlen(TeslaBLE::TestConstants::CLIENT_PRIVATE_KEY_PEM) + 1);
  if (load_status != TeslaBLE::TeslaBLE_Status_E_OK) {
    return {};
  }

  TeslaBLE::Client parser;
  UniversalMessage_RoutableMessage message = UniversalMessage_RoutableMessage_init_default;
  auto result = parser.parse_universal_message(const_cast<pb_byte_t *>(mock_message), mock_message_length, &message);
  if (result != TeslaBLE::TeslaBLE_Status_E_OK) {
    return {};
  }

  Signatures_SessionInfo session_info = Signatures_SessionInfo_init_default;
  result = parser.parse_payload_session_info(&message.payload.session_info, &session_info);
  if (result != TeslaBLE::TeslaBLE_Status_E_OK) {
    return {};
  }

  if (counter != nullptr) {
    session_info.counter = *counter;
  }
  if (status != nullptr) {
    session_info.status = *status;
  }

  // Re-encode so the HMAC input and the transmitted payload are the same bytes.
  pb_byte_t session_info_buffer[256];
  size_t session_info_length = sizeof(session_info_buffer);
  result = TeslaBLE::pb_encode_fields(session_info_buffer, &session_info_length, Signatures_SessionInfo_fields,
                                      &session_info);
  if (result != TeslaBLE::TeslaBLE_Status_E_OK) {
    return {};
  }
  message.payload.session_info.size = session_info_length;
  std::copy(session_info_buffer, session_info_buffer + session_info_length, message.payload.session_info.bytes);

  message.request_uuid.size = request_uuid_length;
  message.has_to_destination = false;
  std::copy(request_uuid, request_uuid + request_uuid_length, message.request_uuid.bytes);

  size_t vin_length = strlen(TeslaBLE::TestConstants::TEST_VIN);
  std::array<pb_byte_t, 64> metadata{};
  size_t metadata_length = 0;
  metadata[metadata_length++] = Signatures_Tag_TAG_SIGNATURE_TYPE;
  metadata[metadata_length++] = 0x01;
  metadata[metadata_length++] = Signatures_SignatureType_SIGNATURE_TYPE_HMAC;
  metadata[metadata_length++] = Signatures_Tag_TAG_PERSONALIZATION;
  metadata[metadata_length++] = static_cast<pb_byte_t>(vin_length);
  std::copy_n(TeslaBLE::TestConstants::TEST_VIN, vin_length, metadata.begin() + metadata_length);
  metadata_length += vin_length;
  metadata[metadata_length++] = Signatures_Tag_TAG_CHALLENGE;
  metadata[metadata_length++] = static_cast<pb_byte_t>(request_uuid_length);
  std::copy_n(request_uuid, request_uuid_length, metadata.begin() + metadata_length);
  metadata_length += request_uuid_length;
  metadata[metadata_length++] = Signatures_Tag_TAG_END;

  std::vector<pb_byte_t> hmac_input;
  hmac_input.resize(metadata_length + session_info_length);
  std::copy_n(metadata.begin(), metadata_length, hmac_input.begin());
  std::copy_n(session_info_buffer, session_info_length, hmac_input.begin() + metadata_length);

  uint8_t session_key[TeslaBLE::Peer::SHARED_KEY_SIZE_BYTES] = {0};
  auto ecdh_status =
      crypto_context.perform_tesla_ecdh(session_info.publicKey.bytes, session_info.publicKey.size, session_key);
  if (ecdh_status != TeslaBLE::TeslaBLE_Status_E_OK) {
    return {};
  }

  uint8_t session_info_key[32] = {0};
  auto kdf_status = TeslaBLE::CryptoUtils::derive_session_info_key(session_key, sizeof(session_key), session_info_key,
                                                                   sizeof(session_info_key));
  TeslaBLE::CryptoUtils::clear_sensitive_memory(session_key, sizeof(session_key));
  if (kdf_status != TeslaBLE::TeslaBLE_Status_E_OK) {
    return {};
  }

  uint8_t expected_tag[32] = {0};
  auto hmac_status = TeslaBLE::CryptoUtils::hmac_sha256(session_info_key, sizeof(session_info_key), hmac_input.data(),
                                                        hmac_input.size(), expected_tag, sizeof(expected_tag));
  TeslaBLE::CryptoUtils::clear_sensitive_memory(session_info_key, sizeof(session_info_key));
  if (hmac_status != TeslaBLE::TeslaBLE_Status_E_OK) {
    return {};
  }

  message.sub_sigData.signature_data.sig_type.session_info_tag.tag.size = sizeof(expected_tag);
  std::copy(expected_tag, expected_tag + sizeof(expected_tag),
            message.sub_sigData.signature_data.sig_type.session_info_tag.tag.bytes);

  return frame_universal_message(message);
}
