#include <gtest/gtest.h>

#include <vehicle.h>
#include "mocks/mock_adapters.h"
#include "tb_utils.h"
#include "test_constants.h"
#include "test_command_helpers.h"
#include "test_stored_session.h"

#include <pb_decode.h>

#include <algorithm>
#include <array>
#include <cstring>
#include <vector>
#include <thread>

using TeslaBLE::Command;
using TeslaBLE::CommandError;
using TeslaBLE::CommandState;
using TeslaBLE::TeslaBLE_Status_E_OK;
using TeslaBLE::Vehicle;
using TeslaBLE::Client;
using TeslaBLE::MockBleAdapter;
using TeslaBLE::MockStorageAdapter;
using TeslaBLE::TestConstants::CLIENT_PRIVATE_KEY_PEM;
using TeslaBLE::TestConstants::MOCK_INFOTAINMENT_MESSAGE;
using TeslaBLE::TestConstants::MOCK_VCSEC_MESSAGE;
using TeslaBLE::TestConstants::TEST_VIN;

namespace {
std::vector<uint8_t> frame_universal_message(const UniversalMessage_RoutableMessage &message) {
  size_t encoded_length = UniversalMessage_RoutableMessage_size;
  std::vector<pb_byte_t> encoded(UniversalMessage_RoutableMessage_size);
  auto status =
      TeslaBLE::pb_encode_fields(encoded.data(), &encoded_length, UniversalMessage_RoutableMessage_fields, &message);
  if (status != TeslaBLE_Status_E_OK) {
    return {};
  }

  std::vector<uint8_t> framed(encoded_length + 2);
  framed[0] = static_cast<uint8_t>((encoded_length >> 8) & 0xFF);
  framed[1] = static_cast<uint8_t>(encoded_length & 0xFF);
  std::copy_n(encoded.begin(), encoded_length, framed.begin() + 2);
  return framed;
}

std::vector<uint8_t> frame_bytes(const pb_byte_t *payload, size_t payload_length) {
  std::vector<uint8_t> framed(payload_length + 2);
  framed[0] = static_cast<uint8_t>((payload_length >> 8) & 0xFF);
  framed[1] = static_cast<uint8_t>(payload_length & 0xFF);
  std::copy_n(payload, payload_length, framed.begin() + 2);
  return framed;
}

std::array<pb_byte_t, 16> extract_request_uuid(const std::vector<uint8_t> &frame, size_t *uuid_length = nullptr) {
  std::array<pb_byte_t, 16> uuid{};
  if (uuid_length) {
    *uuid_length = 0;
  }
  if (frame.size() <= 2) {
    return uuid;
  }
  TeslaBLE::Client parser;
  UniversalMessage_RoutableMessage request = UniversalMessage_RoutableMessage_init_default;
  auto status = parser.parse_universal_message(const_cast<pb_byte_t *>(frame.data() + 2), frame.size() - 2, &request);
  if (status != TeslaBLE_Status_E_OK || request.uuid.size != uuid.size()) {
    return uuid;
  }
  std::copy(request.uuid.bytes, request.uuid.bytes + request.uuid.size, uuid.begin());
  if (uuid_length) {
    *uuid_length = request.uuid.size;
  }
  return uuid;
}

std::vector<uint8_t> with_request_uuid(const std::vector<uint8_t> &frame, const std::array<pb_byte_t, 16> &uuid) {
  Client parser;
  UniversalMessage_RoutableMessage message = UniversalMessage_RoutableMessage_init_default;
  if (frame.size() <= 2 || parser.parse_universal_message(const_cast<pb_byte_t *>(frame.data() + 2), frame.size() - 2,
                                                          &message) != TeslaBLE_Status_E_OK) {
    return {};
  }
  message.request_uuid.size = uuid.size();
  std::copy(uuid.begin(), uuid.end(), message.request_uuid.bytes);
  return frame_universal_message(message);
}

std::vector<uint8_t> make_session_info_response(const pb_byte_t *request_uuid, size_t request_uuid_length,
                                                const pb_byte_t *mock_message, size_t mock_message_length,
                                                const uint32_t *counter = nullptr,
                                                const Signatures_Session_Info_Status *status = nullptr) {
  if (!request_uuid || request_uuid_length == 0) {
    return {};
  }

  TeslaBLE::CryptoContext crypto_context;
  auto load_status = crypto_context.load_private_key(reinterpret_cast<const uint8_t *>(CLIENT_PRIVATE_KEY_PEM),
                                                     strlen(CLIENT_PRIVATE_KEY_PEM) + 1);
  if (load_status != TeslaBLE_Status_E_OK) {
    return {};
  }

  TeslaBLE::Client parser;
  UniversalMessage_RoutableMessage message = UniversalMessage_RoutableMessage_init_default;
  auto result = parser.parse_universal_message(const_cast<pb_byte_t *>(mock_message), mock_message_length, &message);
  if (result != TeslaBLE_Status_E_OK) {
    return {};
  }

  Signatures_SessionInfo session_info = Signatures_SessionInfo_init_default;
  result = parser.parse_payload_session_info(&message.payload.session_info, &session_info);
  if (result != TeslaBLE_Status_E_OK) {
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
  if (result != TeslaBLE_Status_E_OK) {
    return {};
  }
  message.payload.session_info.size = session_info_length;
  std::copy(session_info_buffer, session_info_buffer + session_info_length, message.payload.session_info.bytes);

  message.request_uuid.size = request_uuid_length;
  message.has_to_destination = false;
  std::copy(request_uuid, request_uuid + request_uuid_length, message.request_uuid.bytes);

  size_t vin_length = strlen(TEST_VIN);
  std::array<pb_byte_t, 64> metadata{};
  size_t metadata_length = 0;
  metadata[metadata_length++] = Signatures_Tag_TAG_SIGNATURE_TYPE;
  metadata[metadata_length++] = 0x01;
  metadata[metadata_length++] = Signatures_SignatureType_SIGNATURE_TYPE_HMAC;
  metadata[metadata_length++] = Signatures_Tag_TAG_PERSONALIZATION;
  metadata[metadata_length++] = static_cast<pb_byte_t>(vin_length);
  std::copy_n(TEST_VIN, vin_length, metadata.begin() + metadata_length);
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
  if (ecdh_status != TeslaBLE_Status_E_OK) {
    return {};
  }

  uint8_t session_info_key[32] = {0};
  auto kdf_status = TeslaBLE::CryptoUtils::derive_session_info_key(session_key, sizeof(session_key), session_info_key,
                                                                   sizeof(session_info_key));
  TeslaBLE::CryptoUtils::clear_sensitive_memory(session_key, sizeof(session_key));
  if (kdf_status != TeslaBLE_Status_E_OK) {
    return {};
  }

  uint8_t expected_tag[32] = {0};
  auto hmac_status = TeslaBLE::CryptoUtils::hmac_sha256(session_info_key, sizeof(session_info_key), hmac_input.data(),
                                                        hmac_input.size(), expected_tag, sizeof(expected_tag));
  TeslaBLE::CryptoUtils::clear_sensitive_memory(session_info_key, sizeof(session_info_key));
  if (hmac_status != TeslaBLE_Status_E_OK) {
    return {};
  }

  message.sub_sigData.signature_data.sig_type.session_info_tag.tag.size = sizeof(expected_tag);
  std::copy(expected_tag, expected_tag + sizeof(expected_tag),
            message.sub_sigData.signature_data.sig_type.session_info_tag.tag.bytes);

  return frame_universal_message(message);
}

std::vector<uint8_t> make_session_info_with_valid_hmac(const pb_byte_t *request_uuid, size_t request_uuid_length,
                                                       const pb_byte_t *mock_message, size_t mock_message_length) {
  return make_session_info_response(request_uuid, request_uuid_length, mock_message, mock_message_length);
}

std::vector<uint8_t> make_vcsec_session_info_with_valid_hmac(const pb_byte_t *request_uuid,
                                                             size_t request_uuid_length) {
  return make_session_info_with_valid_hmac(request_uuid, request_uuid_length, MOCK_VCSEC_MESSAGE,
                                           sizeof(MOCK_VCSEC_MESSAGE));
}

std::vector<uint8_t> make_session_info_with_valid_hmac_and_counter(const pb_byte_t *request_uuid,
                                                                   size_t request_uuid_length,
                                                                   const pb_byte_t *mock_message,
                                                                   size_t mock_message_length, uint32_t counter) {
  return make_session_info_response(request_uuid, request_uuid_length, mock_message, mock_message_length, &counter);
}

std::vector<uint8_t> make_vcsec_session_info_with_counter(const pb_byte_t *request_uuid, size_t request_uuid_length,
                                                          uint32_t counter) {
  return make_session_info_with_valid_hmac_and_counter(request_uuid, request_uuid_length, MOCK_VCSEC_MESSAGE,
                                                       sizeof(MOCK_VCSEC_MESSAGE), counter);
}

std::vector<uint8_t> make_infotainment_session_info_with_valid_hmac(const pb_byte_t *request_uuid,
                                                                    size_t request_uuid_length) {
  return make_session_info_with_valid_hmac(request_uuid, request_uuid_length, MOCK_INFOTAINMENT_MESSAGE,
                                           sizeof(MOCK_INFOTAINMENT_MESSAGE));
}

std::vector<uint8_t> make_plain_infotainment_response(const pb_byte_t *request_uuid = nullptr,
                                                      size_t request_uuid_length = 0) {
  pb_byte_t response_data[] = {0x0A, 0x02, 0x08, 0x00};
  UniversalMessage_RoutableMessage message = UniversalMessage_RoutableMessage_init_default;
  message.has_from_destination = true;
  message.from_destination.which_sub_destination = UniversalMessage_Destination_domain_tag;
  message.from_destination.sub_destination.domain = UniversalMessage_Domain_DOMAIN_INFOTAINMENT;
  message.which_payload = UniversalMessage_RoutableMessage_protobuf_message_as_bytes_tag;
  message.payload.protobuf_message_as_bytes.size = sizeof(response_data);
  std::copy_n(response_data, sizeof(response_data), message.payload.protobuf_message_as_bytes.bytes);
  if (request_uuid && request_uuid_length <= sizeof(message.request_uuid.bytes)) {
    message.request_uuid.size = request_uuid_length;
    std::copy_n(request_uuid, request_uuid_length, message.request_uuid.bytes);
  }
  return frame_universal_message(message);
}

std::vector<uint8_t> make_plain_infotainment_action_error_response(const char *reason) {
  CarServer_Response response = CarServer_Response_init_default;
  response.has_actionStatus = true;
  response.actionStatus.result = CarServer_OperationStatus_E_OPERATIONSTATUS_ERROR;

  if (reason && reason[0] != '\0') {
    response.actionStatus.has_result_reason = true;
    response.actionStatus.result_reason.which_reason = CarServer_ResultReason_plain_text_tag;
    std::strncpy(response.actionStatus.result_reason.reason.plain_text, reason,
                 sizeof(response.actionStatus.result_reason.reason.plain_text) - 1);
    response.actionStatus.result_reason.reason
        .plain_text[sizeof(response.actionStatus.result_reason.reason.plain_text) - 1] = '\0';
  }

  pb_byte_t response_buffer[256];
  size_t response_length = sizeof(response_buffer);
  auto encode_status =
      TeslaBLE::pb_encode_fields(response_buffer, &response_length, CarServer_Response_fields, &response);
  if (encode_status != TeslaBLE_Status_E_OK) {
    return {};
  }

  UniversalMessage_RoutableMessage message = UniversalMessage_RoutableMessage_init_default;
  message.has_from_destination = true;
  message.from_destination.which_sub_destination = UniversalMessage_Destination_domain_tag;
  message.from_destination.sub_destination.domain = UniversalMessage_Domain_DOMAIN_INFOTAINMENT;
  message.which_payload = UniversalMessage_RoutableMessage_protobuf_message_as_bytes_tag;
  message.payload.protobuf_message_as_bytes.size = response_length;
  std::copy_n(response_buffer, response_length, message.payload.protobuf_message_as_bytes.bytes);
  return frame_universal_message(message);
}

std::vector<uint8_t> make_session_info_with_status(const pb_byte_t *request_uuid, size_t request_uuid_length,
                                                   const pb_byte_t *mock_message, size_t mock_message_length,
                                                   Signatures_Session_Info_Status status) {
  return make_session_info_response(request_uuid, request_uuid_length, mock_message, mock_message_length, nullptr,
                                    &status);
}

std::vector<uint8_t> make_vcsec_session_info_key_not_on_whitelist(const pb_byte_t *request_uuid,
                                                                  size_t request_uuid_length) {
  return make_session_info_with_status(request_uuid, request_uuid_length, MOCK_VCSEC_MESSAGE,
                                       sizeof(MOCK_VCSEC_MESSAGE),
                                       Signatures_Session_Info_Status_SESSION_INFO_STATUS_KEY_NOT_ON_WHITELIST);
}

bool parse_whitelist_message(const std::vector<uint8_t> &frame, VCSEC_PermissionChange *permissions,
                             VCSEC_KeyFormFactor *form_factor, VCSEC_SignatureType *signature_type) {
  if (frame.size() <= 2) {
    return false;
  }

  VCSEC_ToVCSECMessage vcsec_message = VCSEC_ToVCSECMessage_init_default;
  pb_istream_t vcsec_stream = pb_istream_from_buffer(frame.data() + 2, frame.size() - 2);
  if (!pb_decode(&vcsec_stream, VCSEC_ToVCSECMessage_fields, &vcsec_message) || !vcsec_message.has_signedMessage) {
    return false;
  }

  if (signature_type) {
    *signature_type = vcsec_message.signedMessage.signatureType;
  }

  VCSEC_UnsignedMessage unsigned_message = VCSEC_UnsignedMessage_init_default;
  pb_istream_t payload_stream = pb_istream_from_buffer(vcsec_message.signedMessage.protobufMessageAsBytes.bytes,
                                                       vcsec_message.signedMessage.protobufMessageAsBytes.size);
  if (!pb_decode(&payload_stream, VCSEC_UnsignedMessage_fields, &unsigned_message) ||
      unsigned_message.which_sub_message != VCSEC_UnsignedMessage_WhitelistOperation_tag) {
    return false;
  }

  const auto &whitelist = unsigned_message.sub_message.WhitelistOperation;
  if (whitelist.which_sub_message != VCSEC_WhitelistOperation_addKeyToWhitelistAndAddPermissions_tag) {
    return false;
  }

  if (permissions) {
    *permissions = whitelist.sub_message.addKeyToWhitelistAndAddPermissions;
  }
  if (form_factor) {
    *form_factor = whitelist.metadataForKey.keyFormFactor;
  }

  return true;
}

std::vector<uint8_t> derive_public_key_from_private_key(const std::vector<uint8_t> &private_key) {
  TeslaBLE::CryptoContext crypto_context;
  if (crypto_context.load_private_key(private_key.data(), private_key.size()) != TeslaBLE_Status_E_OK) {
    return {};
  }

  std::array<pb_byte_t, 128> public_key{};
  size_t public_key_length = public_key.size();
  if (crypto_context.generate_public_key(public_key.data(), &public_key_length) != TeslaBLE_Status_E_OK) {
    return {};
  }

  return {public_key.begin(), public_key.begin() + public_key_length};
}

std::vector<uint8_t> make_session_info_no_hmac_tag(
    UniversalMessage_Domain domain,
    Signatures_Session_Info_Status status = Signatures_Session_Info_Status_SESSION_INFO_STATUS_OK) {
  UniversalMessage_RoutableMessage response = UniversalMessage_RoutableMessage_init_default;

  response.has_from_destination = true;
  response.from_destination.which_sub_destination = UniversalMessage_Destination_domain_tag;
  response.from_destination.sub_destination.domain = domain;

  response.which_payload = UniversalMessage_RoutableMessage_session_info_tag;
  Signatures_SessionInfo info = Signatures_SessionInfo_init_default;
  TeslaBLE::Client parser;
  UniversalMessage_RoutableMessage mock_msg = UniversalMessage_RoutableMessage_init_default;
  if (parser.parse_universal_message(const_cast<pb_byte_t *>(MOCK_VCSEC_MESSAGE), sizeof(MOCK_VCSEC_MESSAGE),
                                     &mock_msg) != TeslaBLE_Status_E_OK ||
      parser.parse_payload_session_info(&mock_msg.payload.session_info, &info) != TeslaBLE_Status_E_OK) {
    return {};
  }
  info.status = status;
  size_t length = sizeof(response.payload.session_info.bytes);
  if (TeslaBLE::pb_encode_fields(response.payload.session_info.bytes, &length, Signatures_SessionInfo_fields, &info) !=
      TeslaBLE_Status_E_OK) {
    return {};
  }
  response.payload.session_info.size = length;

  return frame_universal_message(response);
}

std::vector<uint8_t> make_vcsec_vehicle_status_awake_message(
    VCSEC_VehicleSleepStatus_E sleep = VCSEC_VehicleSleepStatus_E_VEHICLE_SLEEP_STATUS_AWAKE) {
  VCSEC_FromVCSECMessage vcsec_message = VCSEC_FromVCSECMessage_init_default;
  vcsec_message.which_sub_message = VCSEC_FromVCSECMessage_vehicleStatus_tag;

  auto &status = vcsec_message.sub_message.vehicleStatus;
  status.has_closureStatuses = true;
  status.closureStatuses.chargePort = VCSEC_ClosureState_E_CLOSURESTATE_OPEN;
  status.vehicleLockState = VCSEC_VehicleLockState_E_VEHICLELOCKSTATE_LOCKED;
  status.vehicleSleepStatus = sleep;
  status.userPresence = VCSEC_UserPresence_E_VEHICLE_USER_PRESENCE_NOT_PRESENT;

  pb_byte_t vcsec_buffer[256];
  size_t vcsec_length = sizeof(vcsec_buffer);
  auto status_code =
      TeslaBLE::pb_encode_fields(vcsec_buffer, &vcsec_length, VCSEC_FromVCSECMessage_fields, &vcsec_message);
  if (status_code != TeslaBLE_Status_E_OK) {
    return {};
  }

  UniversalMessage_RoutableMessage message = UniversalMessage_RoutableMessage_init_default;
  message.has_from_destination = true;
  message.from_destination.which_sub_destination = UniversalMessage_Destination_domain_tag;
  message.from_destination.sub_destination.domain = UniversalMessage_Domain_DOMAIN_VEHICLE_SECURITY;

  message.which_payload = UniversalMessage_RoutableMessage_protobuf_message_as_bytes_tag;
  message.payload.protobuf_message_as_bytes.size = vcsec_length;
  std::copy_n(vcsec_buffer, vcsec_length, message.payload.protobuf_message_as_bytes.bytes);

  return frame_universal_message(message);
}
std::vector<uint8_t> make_vcsec_command_status(VCSEC_OperationStatus_E operation,
                                               const VCSEC_WhitelistOperation_status *whitelist = nullptr) {
  VCSEC_FromVCSECMessage response = VCSEC_FromVCSECMessage_init_default;
  response.which_sub_message = VCSEC_FromVCSECMessage_commandStatus_tag;
  response.sub_message.commandStatus.operationStatus = operation;
  if (whitelist) {
    response.sub_message.commandStatus.which_sub_message = VCSEC_CommandStatus_whitelistOperationStatus_tag;
    response.sub_message.commandStatus.sub_message.whitelistOperationStatus = *whitelist;
  }
  UniversalMessage_RoutableMessage message = UniversalMessage_RoutableMessage_init_default;
  message.has_from_destination = true;
  message.from_destination.which_sub_destination = UniversalMessage_Destination_domain_tag;
  message.from_destination.sub_destination.domain = UniversalMessage_Domain_DOMAIN_VEHICLE_SECURITY;
  message.which_payload = UniversalMessage_RoutableMessage_protobuf_message_as_bytes_tag;
  size_t length = sizeof(message.payload.protobuf_message_as_bytes.bytes);
  if (TeslaBLE::pb_encode_fields(message.payload.protobuf_message_as_bytes.bytes, &length,
                                 VCSEC_FromVCSECMessage_fields, &response) != TeslaBLE_Status_E_OK) {
    return {};
  }
  message.payload.protobuf_message_as_bytes.size = length;
  return frame_universal_message(message);
}
}  // namespace

class VehicleTest : public ::testing::Test {
 protected:
  void SetUp() override {
    mock_ble_ = std::make_shared<MockBleAdapter>();
    mock_storage_ = std::make_shared<MockStorageAdapter>();

    // Inject a valid PEM private key from test_constants.h
    size_t stored_key_length = 0;
    while (CLIENT_PRIVATE_KEY_PEM[stored_key_length] != '\0') {
      ++stored_key_length;
    }
    std::vector<uint8_t> key(reinterpret_cast<const uint8_t *>(CLIENT_PRIVATE_KEY_PEM),
                             reinterpret_cast<const uint8_t *>(CLIENT_PRIVATE_KEY_PEM) + stored_key_length + 1);
    mock_storage_->set_data("private_key", key);

    vehicle_ = std::make_shared<Vehicle>(mock_ble_, mock_storage_);
    vehicle_->set_vin(TEST_VIN);
  }

  std::shared_ptr<MockBleAdapter> mock_ble_;
  std::shared_ptr<MockStorageAdapter> mock_storage_;
  std::shared_ptr<Vehicle> vehicle_;
};

// ============================================================================
// Connection State Tests
// ============================================================================

TEST_F(VehicleTest, ConnectionStateTransitions) {
  ASSERT_FALSE(vehicle_->is_connected());

  vehicle_->set_connected(true);
  ASSERT_TRUE(vehicle_->is_connected());

  vehicle_->set_connected(false);
  ASSERT_FALSE(vehicle_->is_connected());
}

// ============================================================================
// Command Sending Tests
// ============================================================================

TEST_F(VehicleTest, WakeCommandSendsData) {
  // When wake() is called and loop() is processed,
  // the vehicle should send BLE data (session auth or command)
  vehicle_->set_connected(true);
  vehicle_->wake();
  vehicle_->loop();

  auto writes = mock_ble_->get_written_data();
  EXPECT_GE(writes.size(), 1) << "Wake command should result in BLE data being sent";
}

TEST_F(VehicleTest, VCSECPollSendsData) {
  vehicle_->set_connected(true);
  vehicle_->vcsec_poll();
  vehicle_->loop();

  auto writes = mock_ble_->get_written_data();
  EXPECT_GE(writes.size(), 1) << "VCSEC poll should result in BLE data being sent";
}

TEST_F(VehicleTest, InfotainmentPollWithForceWakeSendsData) {
  vehicle_->set_connected(true);
  vehicle_->infotainment_poll(true);  // force_wake = true
  vehicle_->loop();

  auto writes = mock_ble_->get_written_data();
  EXPECT_GE(writes.size(), 1) << "Infotainment poll with force_wake should send data";
}

TEST_F(VehicleTest, InfotainmentPollCompletesOnResponse) {
  vehicle_->set_connected(true);
  vehicle_->set_sleep_state(TeslaBLE::SleepState::AWAKE);

  bool callback_called = false;
  bool callback_success = false;

  TeslaBLE::TestHelpers::send_command_bool(
      *vehicle_, UniversalMessage_Domain_DOMAIN_INFOTAINMENT, "Infotainment Poll",
      [](Client *client, uint8_t *buff, size_t *len) {
        return client->build_car_server_get_vehicle_data_message(buff, len,
                                                                 CarServer_GetVehicleData_getChargeState_tag);
      },
      [&](bool success) {
        callback_called = true;
        callback_success = success;
      },
      true);

  vehicle_->loop();
  auto initial_writes = mock_ble_->get_written_data();
  ASSERT_GE(initial_writes.size(), 1);
  size_t request_uuid_length = 0;
  auto request_uuid = extract_request_uuid(initial_writes.front(), &request_uuid_length);
  ASSERT_EQ(request_uuid_length, request_uuid.size());

  auto vcsec_session = make_vcsec_session_info_with_valid_hmac(request_uuid.data(), request_uuid_length);
  ASSERT_FALSE(vcsec_session.empty());
  vehicle_->on_rx_data(vcsec_session);
  vehicle_->loop();

  auto info_writes = mock_ble_->get_written_data();
  ASSERT_GE(info_writes.size(), 2);
  size_t infotainment_request_uuid_length = 0;
  auto infotainment_request_uuid = extract_request_uuid(info_writes.back(), &infotainment_request_uuid_length);
  ASSERT_EQ(infotainment_request_uuid_length, infotainment_request_uuid.size());

  auto infotainment_session = make_infotainment_session_info_with_valid_hmac(infotainment_request_uuid.data(),
                                                                             infotainment_request_uuid_length);
  ASSERT_FALSE(infotainment_session.empty());
  vehicle_->on_rx_data(infotainment_session);
  vehicle_->loop();

  ASSERT_FALSE(callback_called) << "Infotainment command should not complete before response";

  auto response_frame =
      with_request_uuid(make_plain_infotainment_response(), extract_request_uuid(mock_ble_->get_written_data().back()));
  ASSERT_FALSE(response_frame.empty());
  vehicle_->on_rx_data(response_frame);
  vehicle_->loop();

  ASSERT_TRUE(callback_called) << "Infotainment command should complete after response";
  ASSERT_TRUE(callback_success) << "Infotainment command should report success";
}

TEST_F(VehicleTest, PollAndChargingCommandResponsesStaySerialized) {
  vehicle_->set_connected(true);
  vehicle_->set_awake(true);
  vehicle_->vcsec_poll();
  int charging_limit = 80;
  TeslaBLE::OperationOutcome charging_outcome = TeslaBLE::OperationOutcome::FAILED;
  vehicle_->send_command_result(
      UniversalMessage_Domain_DOMAIN_INFOTAINMENT, "Set Charging Limit",
      [charging_limit](Client *client, uint8_t *buff, size_t *len) {
        return client->build_car_server_vehicle_action_message(
            buff, len, CarServer_VehicleAction_chargingSetLimitAction_tag, &charging_limit);
      },
      [&](TeslaBLE::OperationResult result) { charging_outcome = result.outcome(); });

  vehicle_->loop();
  auto writes = mock_ble_->get_written_data();
  ASSERT_EQ(writes.size(), 1U);

  size_t uuid_length = 0;
  auto uuid = extract_request_uuid(writes.front(), &uuid_length);
  vehicle_->on_rx_data(make_vcsec_session_info_with_valid_hmac(uuid.data(), uuid_length));
  vehicle_->loop();
  ASSERT_EQ(mock_ble_->get_written_data().size(), 2U);

  vehicle_->on_rx_data(with_request_uuid(make_vcsec_vehicle_status_awake_message(),
                                         extract_request_uuid(mock_ble_->get_written_data().back())));
  vehicle_->loop();
  writes = mock_ble_->get_written_data();
  ASSERT_EQ(writes.size(), 3U);

  uuid = extract_request_uuid(writes.back(), &uuid_length);
  vehicle_->on_rx_data(make_infotainment_session_info_with_valid_hmac(uuid.data(), uuid_length));
  vehicle_->loop();
  ASSERT_EQ(mock_ble_->get_written_data().size(), 4U);

  std::array<pb_byte_t, 16> stale_uuid{};
  vehicle_->on_rx_data(make_plain_infotainment_response(stale_uuid.data(), stale_uuid.size()));
  vehicle_->loop();
  EXPECT_EQ(charging_outcome, TeslaBLE::OperationOutcome::FAILED);

  auto command_uuid = extract_request_uuid(mock_ble_->get_written_data().back(), &uuid_length);
  vehicle_->on_rx_data(make_plain_infotainment_response(command_uuid.data(), uuid_length));
  vehicle_->loop();

  EXPECT_EQ(mock_ble_->get_written_data().size(), 4U);
  EXPECT_EQ(charging_outcome, TeslaBLE::OperationOutcome::SUCCESS);
}

TEST_F(VehicleTest, CounterReplaySessionInfoIsAppliedInsteadOfRejected) {
  vehicle_->set_connected(true);

  // Establish the initial session.
  vehicle_->vcsec_poll();
  vehicle_->loop();
  auto writes = mock_ble_->get_written_data();
  ASSERT_GE(writes.size(), 1);
  size_t uuid1_len = 0;
  auto uuid1 = extract_request_uuid(writes.front(), &uuid1_len);
  ASSERT_EQ(uuid1_len, uuid1.size());

  auto session1 = make_vcsec_session_info_with_valid_hmac(uuid1.data(), uuid1_len);
  ASSERT_FALSE(session1.empty());
  vehicle_->on_rx_data(session1);
  vehicle_->loop();

  // The authenticated command goes out after the session is established.
  writes = mock_ble_->get_written_data();
  ASSERT_GE(writes.size(), 2);
  const std::vector<uint8_t> stored_before = mock_storage_->get_storage().at("session_vcsec");

  // The vehicle pushes an unsolicited, correctly signed session info that
  // reports a LOWER counter (it lost counter state). Upstream signer.go keeps
  // max(local, reported) and always applies such updates; rejecting them
  // strands the peer with a counter the vehicle no longer acknowledges.
  size_t uuid2_len = 0;
  auto uuid2 = extract_request_uuid(writes.back(), &uuid2_len);
  ASSERT_EQ(uuid2_len, uuid2.size());
  auto session2 = make_vcsec_session_info_with_counter(uuid2.data(), uuid2_len, /*counter=*/0);
  ASSERT_FALSE(session2.empty());
  vehicle_->on_rx_data(session2);
  vehicle_->loop();

  const auto &storage = mock_storage_->get_storage();
  EXPECT_NE(storage.count("session_vcsec"), 0u);
  EXPECT_NE(storage.at("session_vcsec"), stored_before)
      << "Verified lower-counter session info should be applied and persisted";
}

// Restarts a vehicle on the same storage after one VCSEC handshake and command.
class StoredSessionTest : public VehicleTest {
 protected:
  void SetUp() override {
    VehicleTest::SetUp();
    start(vehicle_);
    size_t uuid_length = 0;
    auto uuid = extract_request_uuid(send(*vehicle_), &uuid_length);
    mock_ble_->clear_written_data();
    vehicle_->on_rx_data(make_vcsec_session_info_with_valid_hmac(uuid.data(), uuid_length));
    vehicle_->loop();
    ASSERT_EQ(mock_ble_->get_written_data().size(), 1U);
    first_command_ = parse(mock_ble_->get_written_data().back());
    answer(*vehicle_);
  }

  static void start(const std::shared_ptr<Vehicle> &vehicle) {
    vehicle->set_vin(TEST_VIN);
    vehicle->set_connected(true);
    vehicle->set_awake(true);
  }

  std::shared_ptr<Vehicle> restart() {
    auto vehicle = std::make_shared<Vehicle>(mock_ble_, mock_storage_);
    start(vehicle);
    mock_ble_->clear_written_data();
    return vehicle;
  }

  // An RKE action: unlike a status poll, it is signed and uses a counter.
  std::vector<uint8_t> send(Vehicle &vehicle) {
    vehicle.send_command_result(
        UniversalMessage_Domain_DOMAIN_VEHICLE_SECURITY, "Lock",
        [](Client *client, uint8_t *buff, size_t *len) {
          return client->build_vcsec_action_message(VCSEC_RKEAction_E_RKE_ACTION_LOCK, buff, len);
        },
        nullptr);
    vehicle.loop();
    vehicle.loop();
    return mock_ble_->get_written_data().empty() ? std::vector<uint8_t>{} : mock_ble_->get_written_data().back();
  }

  void answer(Vehicle &vehicle) {
    vehicle.on_rx_data(with_request_uuid(make_vcsec_command_status(VCSEC_OperationStatus_E_OPERATIONSTATUS_OK),
                                         extract_request_uuid(mock_ble_->get_written_data().back())));
    vehicle.loop();
    ASSERT_EQ(vehicle.pending_command_count(), 0U);
  }

  static UniversalMessage_RoutableMessage parse(const std::vector<uint8_t> &frame) {
    Client parser;
    UniversalMessage_RoutableMessage message = UniversalMessage_RoutableMessage_init_default;
    EXPECT_GT(frame.size(), 2U);
    if (frame.size() > 2) {
      EXPECT_EQ(parser.parse_universal_message(const_cast<pb_byte_t *>(frame.data() + 2), frame.size() - 2, &message),
                TeslaBLE_Status_E_OK);
    }
    return message;
  }

  static bool is_session_request(const std::vector<uint8_t> &frame) {
    return parse(frame).which_payload == UniversalMessage_RoutableMessage_session_info_request_tag;
  }

  Signatures_SessionInfo stored_session() {
    const auto &blob = mock_storage_->get_storage().at("session_vcsec");
    Signatures_SessionInfo info = Signatures_SessionInfo_init_default;
    auto stream = pb_istream_from_buffer(blob.data() + 5, blob.size() - 5);
    EXPECT_TRUE(pb_decode(&stream, Signatures_SessionInfo_fields, &info));
    return info;
  }

  void set_saved_at(uint32_t saved_at) {
    const auto &blob = mock_storage_->get_storage().at("session_vcsec");
    mock_storage_->set_data("session_vcsec", make_stored_session(blob.data() + 5, blob.size() - 5, saved_at));
  }

  UniversalMessage_RoutableMessage first_command_ = UniversalMessage_RoutableMessage_init_default;
};

TEST_F(StoredSessionTest, ResumesWithTheVehicleClockBroughtUpToDate) {
  const auto &first = first_command_.sub_sigData.signature_data.sig_type.AES_GCM_Personalized_data;
  set_saved_at(host_unix_time() - 600);

  auto vehicle = restart();
  const auto command = parse(send(*vehicle));

  ASSERT_EQ(command.which_sub_sigData, UniversalMessage_RoutableMessage_signature_data_tag);
  const auto &resumed = command.sub_sigData.signature_data.sig_type.AES_GCM_Personalized_data;
  EXPECT_GT(resumed.counter, first.counter);
  EXPECT_NEAR(resumed.expires_at, first.expires_at + 600, 5);
}

TEST_F(StoredSessionTest, StoredCounterStaysAheadWithoutASaveForEveryCommand) {
  auto last_blob = mock_storage_->get_storage().at("session_vcsec");
  int saves = 0;
  for (int i = 0; i < 250; i++) {
    const auto command = parse(send(*vehicle_));
    ASSERT_GE(stored_session().counter, command.sub_sigData.signature_data.sig_type.AES_GCM_Personalized_data.counter);
    const auto &blob = mock_storage_->get_storage().at("session_vcsec");
    saves += blob != last_blob ? 1 : 0;
    last_blob = blob;
    ASSERT_NO_FATAL_FAILURE(answer(*vehicle_));
  }
  EXPECT_LE(saves, 3);
}

TEST_F(StoredSessionTest, FailedSaveIsTriedAgainOnTheNextCommand) {
  mock_storage_->fail_saves = true;
  for (int i = 0; i < 105; i++) {
    send(*vehicle_);
    ASSERT_NO_FATAL_FAILURE(answer(*vehicle_));
  }

  mock_storage_->fail_saves = false;
  const auto command = parse(send(*vehicle_));
  EXPECT_GE(stored_session().counter, command.sub_sigData.signature_data.sig_type.AES_GCM_Personalized_data.counter);
}

TEST_F(StoredSessionTest, UndatableOrOldSessionsAreNotResumed) {
  const auto blob = mock_storage_->get_storage().at("session_vcsec");
  const std::vector<uint8_t> session_info(blob.begin() + 5, blob.end());
  const uint32_t now = host_unix_time();
  auto saved = [&](uint32_t at) { return make_stored_session(session_info.data(), session_info.size(), at); };

  // The last one is the form older releases wrote.
  for (const auto &stored : {saved(0), saved(now - 3700), saved(now + 600), session_info}) {
    mock_storage_->set_data("session_vcsec", stored);
    auto vehicle = restart();
    EXPECT_TRUE(is_session_request(send(*vehicle)));
  }
}

TEST_F(StoredSessionTest, NotOnWhitelistStatusDropsAResumedSession) {
  auto vehicle = restart();
  const auto request = send(*vehicle);
  ASSERT_FALSE(is_session_request(request));

  VCSEC_FromVCSECMessage content = VCSEC_FromVCSECMessage_init_default;
  content.which_sub_message = VCSEC_FromVCSECMessage_commandStatus_tag;
  auto &status = content.sub_message.commandStatus;
  status.operationStatus = VCSEC_OperationStatus_E_OPERATIONSTATUS_ERROR;
  status.which_sub_message = VCSEC_CommandStatus_signedMessageStatus_tag;
  status.sub_message.signedMessageStatus.signedMessageInformation =
      VCSEC_SignedMessage_information_E_SIGNEDMESSAGE_INFORMATION_FAULT_NOT_ON_WHITELIST;
  UniversalMessage_RoutableMessage reply = UniversalMessage_RoutableMessage_init_default;
  reply.has_from_destination = true;
  reply.from_destination.which_sub_destination = UniversalMessage_Destination_domain_tag;
  reply.from_destination.sub_destination.domain = UniversalMessage_Domain_DOMAIN_VEHICLE_SECURITY;
  reply.which_payload = UniversalMessage_RoutableMessage_protobuf_message_as_bytes_tag;
  size_t length = sizeof(reply.payload.protobuf_message_as_bytes.bytes);
  ASSERT_EQ(TeslaBLE::pb_encode_fields(reply.payload.protobuf_message_as_bytes.bytes, &length,
                                       VCSEC_FromVCSECMessage_fields, &content),
            TeslaBLE_Status_E_OK);
  reply.payload.protobuf_message_as_bytes.size = length;
  vehicle->on_rx_data(with_request_uuid(frame_universal_message(reply), extract_request_uuid(request)));
  vehicle->loop();

  EXPECT_EQ(mock_storage_->get_storage().count("session_vcsec"), 0U);
  EXPECT_TRUE(is_session_request(send(*vehicle)));
}

TEST_F(StoredSessionTest, VehicleFaultReplacesAResumedSession) {
  for (auto fault : {UniversalMessage_MessageFault_E_MESSAGEFAULT_ERROR_INCORRECT_EPOCH,
                     UniversalMessage_MessageFault_E_MESSAGEFAULT_ERROR_UNKNOWN_KEY_ID}) {
    SCOPED_TRACE(fault);
    set_saved_at(host_unix_time());
    const auto blob = mock_storage_->get_storage().at("session_vcsec");
    auto vehicle = restart();
    const auto request = send(*vehicle);
    ASSERT_FALSE(is_session_request(request));

    UniversalMessage_RoutableMessage error = UniversalMessage_RoutableMessage_init_default;
    error.has_from_destination = true;
    error.from_destination.which_sub_destination = UniversalMessage_Destination_domain_tag;
    error.from_destination.sub_destination.domain = UniversalMessage_Domain_DOMAIN_VEHICLE_SECURITY;
    error.has_signedMessageStatus = true;
    error.signedMessageStatus.operation_status = UniversalMessage_OperationStatus_E_OPERATIONSTATUS_ERROR;
    error.signedMessageStatus.signed_message_fault = fault;
    mock_ble_->clear_written_data();
    vehicle->on_rx_data(with_request_uuid(frame_universal_message(error), extract_request_uuid(request)));

    vehicle->loop();

    // An unknown key fails the command, so the next one has to start over.
    const bool key_removed = fault == UniversalMessage_MessageFault_E_MESSAGEFAULT_ERROR_UNKNOWN_KEY_ID;
    EXPECT_EQ(mock_storage_->get_storage().count("session_vcsec"), key_removed ? 0U : 1U);
    EXPECT_TRUE(is_session_request(send(*vehicle)));
    mock_storage_->set_data("session_vcsec", blob);
  }
}

TEST_F(VehicleTest, InfotainmentActionFailureSurfacesPlainTextReason) {
  vehicle_->set_connected(true);
  vehicle_->set_sleep_state(TeslaBLE::SleepState::AWAKE);

  bool callback_called = false;
  std::unique_ptr<CommandError> captured_error;

  TeslaBLE::TestHelpers::send_command_error_callback(
      *vehicle_, UniversalMessage_Domain_DOMAIN_INFOTAINMENT, "Climate On",
      [](Client *client, uint8_t *buff, size_t *len) {
        bool enabled = true;
        return client->build_car_server_vehicle_action_message(buff, len, CarServer_VehicleAction_hvacAutoAction_tag,
                                                               &enabled);
      },
      [&](std::unique_ptr<CommandError> error) {
        callback_called = true;
        captured_error = std::move(error);
      },
      true);

  vehicle_->loop();
  auto initial_writes = mock_ble_->get_written_data();
  ASSERT_GE(initial_writes.size(), 1);
  size_t request_uuid_length = 0;
  auto request_uuid = extract_request_uuid(initial_writes.front(), &request_uuid_length);
  ASSERT_EQ(request_uuid_length, request_uuid.size());

  auto vcsec_session = make_vcsec_session_info_with_valid_hmac(request_uuid.data(), request_uuid_length);
  ASSERT_FALSE(vcsec_session.empty());
  vehicle_->on_rx_data(vcsec_session);
  vehicle_->loop();

  auto info_writes = mock_ble_->get_written_data();
  ASSERT_GE(info_writes.size(), 2);
  size_t infotainment_request_uuid_length = 0;
  auto infotainment_request_uuid = extract_request_uuid(info_writes.back(), &infotainment_request_uuid_length);
  ASSERT_EQ(infotainment_request_uuid_length, infotainment_request_uuid.size());

  auto infotainment_session = make_infotainment_session_info_with_valid_hmac(infotainment_request_uuid.data(),
                                                                             infotainment_request_uuid_length);
  ASSERT_FALSE(infotainment_session.empty());
  vehicle_->on_rx_data(infotainment_session);
  vehicle_->loop();

  auto action_error_frame =
      with_request_uuid(make_plain_infotainment_action_error_response("climate keeper unavailable"),
                        extract_request_uuid(mock_ble_->get_written_data().back()));
  ASSERT_FALSE(action_error_frame.empty());
  vehicle_->on_rx_data(action_error_frame);
  vehicle_->loop();

  ASSERT_TRUE(callback_called) << "Infotainment action should complete with failure";
  ASSERT_NE(captured_error, nullptr) << "Infotainment action should surface an error";
  EXPECT_FALSE(captured_error->is_temporary()) << "CarServer action failures should be permanent";
  EXPECT_FALSE(captured_error->may_have_succeeded()) << "CarServer action failures should be definite failures";
  EXPECT_TRUE(captured_error->message().find("climate keeper unavailable") != std::string::npos)
      << "Error should include the vehicle-provided action failure reason: " << captured_error->message();
}

TEST_F(VehicleTest, AlreadySetActionIsAnIdempotentSuccess) {
  vehicle_->set_connected(true);
  vehicle_->set_sleep_state(TeslaBLE::SleepState::AWAKE);

  TeslaBLE::OperationOutcome outcome = TeslaBLE::OperationOutcome::FAILED;
  vehicle_->send_command_result(
      UniversalMessage_Domain_DOMAIN_INFOTAINMENT, "Climate On",
      [](Client *client, uint8_t *buff, size_t *len) {
        bool enabled = true;
        return client->build_car_server_vehicle_action_message(buff, len, CarServer_VehicleAction_hvacAutoAction_tag,
                                                               &enabled);
      },
      [&](TeslaBLE::OperationResult result) { outcome = result.outcome(); });

  vehicle_->loop();
  auto initial_writes = mock_ble_->get_written_data();
  ASSERT_GE(initial_writes.size(), 1);
  size_t request_uuid_length = 0;
  auto request_uuid = extract_request_uuid(initial_writes.front(), &request_uuid_length);
  ASSERT_EQ(request_uuid_length, request_uuid.size());

  vehicle_->on_rx_data(make_vcsec_session_info_with_valid_hmac(request_uuid.data(), request_uuid_length));
  vehicle_->loop();

  auto info_writes = mock_ble_->get_written_data();
  ASSERT_GE(info_writes.size(), 2);
  auto infotainment_request_uuid = extract_request_uuid(info_writes.back(), &request_uuid_length);
  vehicle_->on_rx_data(
      make_infotainment_session_info_with_valid_hmac(infotainment_request_uuid.data(), request_uuid_length));
  vehicle_->loop();

  vehicle_->on_rx_data(with_request_uuid(make_plain_infotainment_action_error_response("already_set"),
                                         extract_request_uuid(mock_ble_->get_written_data().back())));
  vehicle_->loop();

  EXPECT_EQ(outcome, TeslaBLE::OperationOutcome::SUCCESS);
}

// ============================================================================
// Vehicle Sleep State Tests - Regression test for charging vehicle polling bug
// Issue: Infotainment polls were skipped when vehicle was charging because
// VCSEC reports UNKNOWN status (not AWAKE) for charging vehicles.
// Fix: Inverted logic to treat vehicle as awake unless explicitly ASLEEP.
// ============================================================================

TEST_F(VehicleTest, SetChargingAmpsSendsData) {
  vehicle_->set_connected(true);
  vehicle_->set_charging_amps(16);
  vehicle_->loop();

  auto writes = mock_ble_->get_written_data();
  EXPECT_GE(writes.size(), 1) << "Set charging amps should initiate communication";
}

TEST_F(VehicleTest, SetChargingLimitSendsData) {
  vehicle_->set_connected(true);
  vehicle_->set_charging_limit(80);
  vehicle_->loop();

  auto writes = mock_ble_->get_written_data();
  EXPECT_GE(writes.size(), 1) << "Set charging limit should initiate communication";
}

TEST_F(VehicleTest, ScheduleSoftwareUpdateRejectsNegativeOffset) {
  bool callback_called = false;
  bool callback_success = true;

  vehicle_->set_connected(true);
  vehicle_->schedule_software_update(-1, [&](auto result) {
    callback_called = true;
    callback_success = result.is_success();
  });
  vehicle_->loop();

  EXPECT_TRUE(callback_called) << "Rejected offset should invoke the callback";
  EXPECT_FALSE(callback_success) << "Negative offset must fail";
  EXPECT_TRUE(mock_ble_->get_written_data().empty()) << "No command should be sent";
}

// ============================================================================
// Command Callback Tests
// ============================================================================

TEST_F(VehicleTest, CommandCallbackIsInvokedOnSuccess) {
  bool callback_called = false;
  bool callback_result = false;

  vehicle_->set_connected(true);
  TeslaBLE::TestHelpers::send_command_bool(
      *vehicle_, UniversalMessage_Domain_DOMAIN_VEHICLE_SECURITY, "Test Command",
      [](Client *client, uint8_t *buff, size_t *len) {
        return client->build_vcsec_action_message(VCSEC_RKEAction_E_RKE_ACTION_WAKE_VEHICLE, buff, len);
      },
      [&](bool success) {
        callback_called = true;
        callback_result = success;
      });

  // Process initial auth request
  vehicle_->loop();
  auto initial_writes = mock_ble_->get_written_data();
  ASSERT_GE(initial_writes.size(), 1);
  size_t request_uuid_length = 0;
  auto request_uuid = extract_request_uuid(initial_writes.front(), &request_uuid_length);
  ASSERT_EQ(request_uuid_length, request_uuid.size());
  mock_ble_->clear_written_data();

  // Inject valid session info response to complete auth
  auto rx_data = make_vcsec_session_info_with_valid_hmac(request_uuid.data(), request_uuid_length);
  ASSERT_FALSE(rx_data.empty()) << "Failed to build session info response";
  vehicle_->on_rx_data(rx_data);

  // Process response and send command
  vehicle_->loop();
  vehicle_->loop();

  // Command should have been sent
  EXPECT_GE(mock_ble_->get_written_data().size(), 1) << "Command should be sent after auth";
}

TEST_F(VehicleTest, CommandCallbackReceivesFailureOnDisconnect) {
  bool callback_called = false;
  bool callback_success = true;  // Will be set to false if properly failed

  TeslaBLE::TestHelpers::send_command_bool(
      *vehicle_, UniversalMessage_Domain_DOMAIN_VEHICLE_SECURITY, "Test",
      [](Client *, uint8_t *, size_t *len) {
        *len = 10;
        return TeslaBLE_Status_E_OK;
      },
      [&](bool success) {
        callback_called = true;
        callback_success = success;
      });

  // Disconnect before command completes
  vehicle_->set_connected(false);

  ASSERT_TRUE(callback_called) << "Callback should be invoked on disconnect";
  ASSERT_FALSE(callback_success) << "Disconnected command should report failure";
}

TEST_F(VehicleTest, NullCallbackIsHandledSafely) {
  // Enqueue command without callback - should not crash
  TeslaBLE::TestHelpers::send_command_bool(
      *vehicle_, UniversalMessage_Domain_DOMAIN_VEHICLE_SECURITY, "No Callback Command",
      [](Client *, uint8_t *, size_t *len) {
        *len = 10;
        return TeslaBLE_Status_E_OK;
      },
      nullptr);

  EXPECT_NO_THROW(vehicle_->loop());
  EXPECT_NO_THROW(vehicle_->set_connected(false));
}

// ============================================================================
// Message Receiving Tests
// ============================================================================

TEST_F(VehicleTest, ReceivingDataDoesNotCrash) {
  // Receiving arbitrary data should not crash (graceful error handling)
  std::vector<uint8_t> garbage_data = {0x00, 0x05, 0x01, 0x02, 0x03, 0x04, 0x05};
  EXPECT_NO_THROW(vehicle_->on_rx_data(garbage_data));
}

TEST_F(VehicleTest, ReceivingPartialDataDoesNotCrash) {
  // Partial message (header says 32 bytes, only 2 provided)
  std::vector<uint8_t> partial_data = {0x00, 0x20, 0x01, 0x02};
  EXPECT_NO_THROW(vehicle_->on_rx_data(partial_data));
}

TEST_F(VehicleTest, ReceivingEmptyDataDoesNotCrash) {
  std::vector<uint8_t> empty_data;
  EXPECT_NO_THROW(vehicle_->on_rx_data(empty_data));
}

TEST_F(VehicleTest, ReceivingValidSessionInfoCompletesAuth) {
  vehicle_->set_connected(true);

  bool callback_called = false;
  TeslaBLE::TestHelpers::send_command_bool(
      *vehicle_, UniversalMessage_Domain_DOMAIN_VEHICLE_SECURITY, "Test",
      [](Client *, uint8_t *buffer, size_t *len) {
        *len = 4;
        std::fill_n(buffer, 4, 0x42);
        return TeslaBLE_Status_E_OK;
      },
      [&](bool) { callback_called = true; });

  vehicle_->loop();

  // Extract the request UUID from the session info request
  auto writes = mock_ble_->get_written_data();
  ASSERT_GE(writes.size(), 1);
  size_t request_uuid_length = 0;
  auto request_uuid = extract_request_uuid(writes[0], &request_uuid_length);
  ASSERT_EQ(request_uuid_length, 16);

  // Build a valid session info response with matching HMAC
  auto session_resp = make_vcsec_session_info_with_valid_hmac(request_uuid.data(), request_uuid_length);
  ASSERT_GT(session_resp.size(), 0);

  vehicle_->on_rx_data(session_resp);
  vehicle_->loop();

  // Auth should complete and command should be sent
  auto writes_after = mock_ble_->get_written_data();
  EXPECT_GT(writes_after.size(), writes.size()) << "Command should be sent after successful auth";

  // Verify no crash on disconnect after successful auth
  EXPECT_NO_THROW(vehicle_->set_connected(false));
  EXPECT_TRUE(callback_called) << "Disconnect should invoke callback";
}

TEST_F(VehicleTest, RecoverySkipsCorruptPrefix) {
  vehicle_->set_connected(true);

  size_t message_count = 0;
  vehicle_->set_message_callback([&](const UniversalMessage_RoutableMessage &) { message_count++; });

  std::vector<uint8_t> prefix = {0xFF, 0xEE, 0xDD, 0xCC};
  std::vector<uint8_t> framed;
  framed.insert(framed.end(), prefix.begin(), prefix.end());
  framed.push_back(0x00);
  framed.push_back(sizeof(MOCK_VCSEC_MESSAGE));
  framed.insert(framed.end(), MOCK_VCSEC_MESSAGE, MOCK_VCSEC_MESSAGE + sizeof(MOCK_VCSEC_MESSAGE));

  vehicle_->on_rx_data(framed);
  vehicle_->loop();

  EXPECT_EQ(message_count, 1U) << "Valid message should be recovered after corrupt prefix";
}

TEST_F(VehicleTest, SplitFrameAcrossNotificationsIsReassembled) {
  size_t message_count = 0;
  vehicle_->set_message_callback([&](const UniversalMessage_RoutableMessage &) { message_count++; });
  auto frame = frame_bytes(MOCK_VCSEC_MESSAGE, sizeof(MOCK_VCSEC_MESSAGE));

  vehicle_->on_rx_data(std::vector<uint8_t>(frame.begin(), frame.begin() + 17));
  vehicle_->on_rx_data(std::vector<uint8_t>(frame.begin() + 17, frame.end()));
  vehicle_->loop();

  EXPECT_EQ(message_count, 1U);
}

TEST_F(VehicleTest, MultipleFramesInOneNotificationAreProcessed) {
  size_t message_count = 0;
  vehicle_->set_message_callback([&](const UniversalMessage_RoutableMessage &) { message_count++; });
  auto frame = frame_bytes(MOCK_VCSEC_MESSAGE, sizeof(MOCK_VCSEC_MESSAGE));
  std::vector<uint8_t> combined = frame;
  combined.insert(combined.end(), frame.begin(), frame.end());

  vehicle_->on_rx_data(combined);
  vehicle_->loop();

  EXPECT_EQ(message_count, 2U);
}

TEST_F(VehicleTest, CorruptLengthBeforeSplitFrameDoesNotDiscardValidFrame) {
  size_t message_count = 0;
  vehicle_->set_message_callback([&](const UniversalMessage_RoutableMessage &) { message_count++; });
  auto frame = frame_bytes(MOCK_VCSEC_MESSAGE, sizeof(MOCK_VCSEC_MESSAGE));
  std::vector<uint8_t> first = {0xF0, 0x01};
  first.insert(first.end(), frame.begin(), frame.begin() + 17);

  vehicle_->on_rx_data(first);
  vehicle_->on_rx_data(std::vector<uint8_t>(frame.begin() + 17, frame.end()));
  vehicle_->loop();

  EXPECT_EQ(message_count, 1U);
}

TEST_F(VehicleTest, MalformedProtobufBeforeValidFrameIsSkipped) {
  size_t message_count = 0;
  vehicle_->set_message_callback([&](const UniversalMessage_RoutableMessage &) { message_count++; });
  auto valid_frame = frame_bytes(MOCK_VCSEC_MESSAGE, sizeof(MOCK_VCSEC_MESSAGE));
  std::vector<uint8_t> malformed = {0x00, 0x06, 0xFF, 0x00, 0x02, 0x18, 0x01, 0xFF};
  malformed.insert(malformed.end(), valid_frame.begin(), valid_frame.end());

  vehicle_->on_rx_data(malformed);
  vehicle_->loop();

  EXPECT_EQ(message_count, 1U);
}

TEST_F(VehicleTest, UndecodableNotificationsKeepRetainedBufferWithinOneFrame) {
  // No valid frame is longer than one maximum message, so retained bytes beyond that can never complete.
  constexpr size_t kMaxRetainedBytes = 2048 + 2;
  size_t message_count = 0;
  vehicle_->set_message_callback([&](const UniversalMessage_RoutableMessage &) { message_count++; });

  // A 224-byte notification whose length prefix claims 222 bytes, and whose body never decodes.
  std::vector<uint8_t> first = {0x00, 0xDE};
  first.resize(224, 0xFF);
  vehicle_->on_rx_data(first);
  vehicle_->loop();

  // Later 35-byte notifications fail the same way and must not grow the retained buffer.
  for (int i = 0; i < 200; ++i) {
    vehicle_->on_rx_data(std::vector<uint8_t>(35, 0xFF));
    ASSERT_LE(vehicle_->rx_buffer_for_testing().size(), kMaxRetainedBytes) << "after notification " << i;
  }
  EXPECT_EQ(message_count, 0U);

  auto frame = frame_bytes(MOCK_VCSEC_MESSAGE, sizeof(MOCK_VCSEC_MESSAGE));
  vehicle_->on_rx_data(frame);
  vehicle_->loop();
  EXPECT_EQ(message_count, 1U) << "A valid frame after the undecodable data should still decode";
}

TEST_F(VehicleTest, IdenticalNotificationsAcrossReconnectArePreserved) {
  size_t message_count = 0;
  vehicle_->set_message_callback([&](const UniversalMessage_RoutableMessage &) { message_count++; });
  auto frame = frame_bytes(MOCK_VCSEC_MESSAGE, sizeof(MOCK_VCSEC_MESSAGE));

  vehicle_->set_connected(true);
  vehicle_->on_rx_data(frame);
  vehicle_->loop();
  vehicle_->set_connected(false);
  vehicle_->set_connected(true);
  vehicle_->on_rx_data(frame);
  vehicle_->loop();
  EXPECT_EQ(message_count, 2U);
}

TEST_F(VehicleTest, DisconnectDiscardsDecodedRepliesBeforeReconnect) {
  int observations = 0;
  vehicle_->set_vehicle_status_callback([&](const VCSEC_VehicleStatus &) { ++observations; });
  vehicle_->set_connected(true);
  vehicle_->on_rx_data(make_vcsec_vehicle_status_awake_message());
  vehicle_->set_connected(false);
  vehicle_->set_connected(true);
  vehicle_->loop();
  EXPECT_EQ(observations, 0);
  EXPECT_EQ(vehicle_->sleep_state(), TeslaBLE::SleepState::UNKNOWN);
  vehicle_->on_rx_data(make_vcsec_vehicle_status_awake_message());
  vehicle_->loop();
  EXPECT_EQ(observations, 1);
  EXPECT_EQ(vehicle_->sleep_state(), TeslaBLE::SleepState::AWAKE);
}

TEST_F(VehicleTest, UnknownSleepObservationDoesNotMeanAwake) {
  vehicle_->set_connected(true);
  vehicle_->on_rx_data(make_vcsec_vehicle_status_awake_message());
  vehicle_->loop();
  ASSERT_EQ(vehicle_->sleep_state(), TeslaBLE::SleepState::AWAKE);
  vehicle_->on_rx_data(
      make_vcsec_vehicle_status_awake_message(VCSEC_VehicleSleepStatus_E_VEHICLE_SLEEP_STATUS_UNKNOWN));
  vehicle_->loop();
  EXPECT_EQ(vehicle_->sleep_state(), TeslaBLE::SleepState::UNKNOWN);
}

TEST_F(VehicleTest, DisconnectDuringObservationDefersNewConnectionMessages) {
  int observations = 0;
  const auto frame = make_vcsec_vehicle_status_awake_message();
  vehicle_->set_vehicle_status_callback([&](const VCSEC_VehicleStatus &) {
    if (++observations == 1) {
      vehicle_->set_connected(false);
      vehicle_->set_connected(true);
      vehicle_->on_rx_data(frame);
    }
  });
  vehicle_->set_connected(true);
  vehicle_->on_rx_data(frame);
  vehicle_->on_rx_data(frame);
  vehicle_->loop();
  EXPECT_EQ(observations, 1);
  vehicle_->loop();
  EXPECT_EQ(observations, 2);
}

TEST_F(VehicleTest, DisconnectDuringMessageCallbackDiscardsCurrentObservation) {
  int messages = 0;
  int observations = 0;
  const auto frame = make_vcsec_vehicle_status_awake_message();
  vehicle_->set_message_callback([&](const UniversalMessage_RoutableMessage &) {
    if (++messages == 1) {
      vehicle_->set_connected(false);
      vehicle_->set_connected(true);
      vehicle_->on_rx_data(frame);
    }
  });
  vehicle_->set_vehicle_status_callback([&](const VCSEC_VehicleStatus &) { ++observations; });
  vehicle_->set_connected(true);
  vehicle_->on_rx_data(frame);
  vehicle_->loop();
  EXPECT_EQ(observations, 0);
  EXPECT_EQ(vehicle_->sleep_state(), TeslaBLE::SleepState::UNKNOWN);
  vehicle_->loop();
  EXPECT_EQ(observations, 1);
  EXPECT_EQ(vehicle_->sleep_state(), TeslaBLE::SleepState::AWAKE);
}

// ============================================================================
// Polling Behavior Tests (requires_wake)
// ============================================================================

// ============================================================================
// Disconnect Handling Tests
// ============================================================================

TEST_F(VehicleTest, DisconnectClearsAuthenticationState) {
  vehicle_->set_connected(true);
  ASSERT_TRUE(vehicle_->is_connected());

  vehicle_->set_connected(false);
  ASSERT_FALSE(vehicle_->is_connected());

  // After reconnection, commands should go through full auth flow
  vehicle_->set_connected(true);
  vehicle_->vcsec_poll();
  vehicle_->loop();

  auto writes = mock_ble_->get_written_data();
  EXPECT_GE(writes.size(), 1) << "Should initiate auth after reconnection";
}

TEST_F(VehicleTest, DisconnectClearsAllPendingCommands) {
  bool callback1_called = false;
  bool callback1_success = true;
  bool callback2_called = false;
  bool callback2_success = true;

  // Enqueue multiple commands
  TeslaBLE::TestHelpers::send_command_bool(
      *vehicle_, UniversalMessage_Domain_DOMAIN_VEHICLE_SECURITY, "Command 1",
      [](Client *, uint8_t *, size_t *len) {
        *len = 10;
        return TeslaBLE_Status_E_OK;
      },
      [&](bool success) {
        callback1_called = true;
        callback1_success = success;
      });

  TeslaBLE::TestHelpers::send_command_bool(
      *vehicle_, UniversalMessage_Domain_DOMAIN_VEHICLE_SECURITY, "Command 2",
      [](Client *, uint8_t *, size_t *len) {
        *len = 10;
        return TeslaBLE_Status_E_OK;
      },
      [&](bool success) {
        callback2_called = true;
        callback2_success = success;
      });

  // Disconnect should clear queue and fail all commands
  vehicle_->set_connected(false);

  ASSERT_TRUE(callback1_called) << "First command should receive callback";
  ASSERT_FALSE(callback1_success) << "First command should fail on disconnect";
  ASSERT_TRUE(callback2_called) << "Second command should receive callback";
  ASSERT_FALSE(callback2_success) << "Second command should fail on disconnect";
}

TEST_F(VehicleTest, SignedSessionInfoKeyNotOnWhitelistReportsPairingError) {
  int rejections = 0;
  vehicle_->set_key_not_paired_callback([&]() { ++rejections; });
  bool callback_called = false;
  bool callback_success = true;

  vehicle_->set_connected(true);

  // Send a command that requires authentication
  TeslaBLE::TestHelpers::send_command_bool(
      *vehicle_, UniversalMessage_Domain_DOMAIN_VEHICLE_SECURITY, "Test Command",
      [](Client *, uint8_t *buffer, size_t *len) {
        *len = 10;
        std::fill_n(buffer, 10, 0x42);
        return TeslaBLE_Status_E_OK;
      },
      [&](bool success) {
        callback_called = true;
        callback_success = success;
      });

  vehicle_->loop();

  // Vehicle should send SESSION_INFO request
  auto writes = mock_ble_->get_written_data();
  ASSERT_GE(writes.size(), 1) << "Vehicle should send session info request";

  // Extract the request UUID from the session info request
  size_t request_uuid_length = 0;
  auto request_uuid = extract_request_uuid(writes[0], &request_uuid_length);
  ASSERT_EQ(request_uuid_length, 16) << "Request UUID should be 16 bytes";

  // Create a session info response with KEY_NOT_ON_WHITELIST status and valid HMAC
  auto session_info_response = make_vcsec_session_info_key_not_on_whitelist(request_uuid.data(), request_uuid_length);
  ASSERT_GT(session_info_response.size(), 0) << "Should create valid session info with KEY_NOT_ON_WHITELIST";

  // Inject the session info response
  vehicle_->on_rx_data(session_info_response);
  vehicle_->loop();

  // Command should have been called back with failure
  ASSERT_TRUE(callback_called) << "Command callback should be invoked";
  ASSERT_FALSE(callback_success) << "Command should fail due to key not on whitelist";
  EXPECT_EQ(rejections, 1);

  // Verify no further writes (command should not be sent)
  auto writes_after = mock_ble_->get_written_data();
  EXPECT_EQ(writes_after.size(), writes.size()) << "No additional writes should occur after key not on whitelist error";
}

TEST_F(VehicleTest, SessionInfoKeyNotOnWhitelistDoesNotUpdatePeerSession) {
  // Verify that KEY_NOT_ON_WHITELIST status does not update the peer session
  // This ensures the session remains invalid, forcing re-auth on next command

  vehicle_->set_connected(true);

  // Send a command
  bool callback_called = false;
  TeslaBLE::TestHelpers::send_command_bool(
      *vehicle_, UniversalMessage_Domain_DOMAIN_VEHICLE_SECURITY, "Test Command",
      [](Client *, uint8_t *buffer, size_t *len) {
        *len = 10;
        return TeslaBLE_Status_E_OK;
      },
      [&](bool success) { callback_called = true; });

  vehicle_->loop();

  auto writes = mock_ble_->get_written_data();
  ASSERT_GE(writes.size(), 1);

  size_t request_uuid_length = 0;
  auto request_uuid = extract_request_uuid(writes[0], &request_uuid_length);

  // Inject KEY_NOT_ON_WHITELIST response
  auto session_info_response = make_vcsec_session_info_key_not_on_whitelist(request_uuid.data(), request_uuid_length);
  vehicle_->on_rx_data(session_info_response);
  vehicle_->loop();

  ASSERT_TRUE(callback_called);

  // Send another command - should require auth again since session wasn't updated
  bool callback2_called = false;
  TeslaBLE::TestHelpers::send_command_bool(
      *vehicle_, UniversalMessage_Domain_DOMAIN_VEHICLE_SECURITY, "Test Command 2",
      [](Client *, uint8_t *buffer, size_t *len) {
        *len = 10;
        return TeslaBLE_Status_E_OK;
      },
      [&](bool success) { callback2_called = true; });

  vehicle_->loop();

  // Should send another SESSION_INFO request since previous one didn't update session
  auto writes2 = mock_ble_->get_written_data();
  EXPECT_GT(writes2.size(), writes.size()) << "Should send new session info request for second command";
}

TEST_F(VehicleTest, DisconnectClearsPartiallyReceivedData) {
  // Inject partial data (incomplete message)
  std::vector<uint8_t> partial_data = {0x00, 0x20, 0x01, 0x02};
  vehicle_->on_rx_data(partial_data);

  // Disconnect should clear buffers
  vehicle_->set_connected(false);
  vehicle_->set_connected(true);

  // New data after reconnection should be processed independently
  std::vector<uint8_t> fresh_data = {0x00, 0x05, 0x01, 0x02, 0x03, 0x04, 0x05};
  EXPECT_NO_THROW(vehicle_->on_rx_data(fresh_data));
}

TEST_F(VehicleTest, DisconnectWithEmptyQueueDoesNotCrash) { EXPECT_NO_THROW(vehicle_->set_connected(false)); }

TEST_F(VehicleTest, ReconnectionAllowsFreshCommands) {
  vehicle_->set_connected(true);
  vehicle_->vcsec_poll();
  vehicle_->loop();
  mock_ble_->clear_written_data();

  // Disconnect and reconnect
  vehicle_->set_connected(false);
  vehicle_->set_connected(true);

  // New command should work
  vehicle_->vcsec_poll();
  vehicle_->loop();

  EXPECT_GE(mock_ble_->get_written_data().size(), 1) << "Should be able to send commands after reconnection";
}

TEST_F(VehicleTest, MultipleDisconnectsOnlyCallbackOnce) {
  vehicle_->set_connected(true);

  int callback_count = 0;
  TeslaBLE::TestHelpers::send_command_bool(
      *vehicle_, UniversalMessage_Domain_DOMAIN_VEHICLE_SECURITY, "Test",
      [](Client *, uint8_t *, size_t *len) {
        *len = 10;
        return TeslaBLE_Status_E_OK;
      },
      [&](bool) { callback_count++; });

  // Multiple disconnects should be idempotent
  vehicle_->set_connected(false);
  vehicle_->set_connected(false);
  vehicle_->set_connected(false);

  EXPECT_EQ(callback_count, 1) << "Callback should only be invoked once";
}

TEST(VehiclePairingTest, PairPersistsGeneratedKeyAndSendsDirectWhitelistRequest) {
  auto ble = std::make_shared<MockBleAdapter>();
  auto storage = std::make_shared<MockStorageAdapter>();
  auto vehicle = std::make_shared<Vehicle>(ble, storage);

  vehicle->set_vin(TEST_VIN);
  vehicle->set_connected(true);
  vehicle->pair(Keys_Role_ROLE_DRIVER);
  vehicle->get_command_queue_for_testing().front()->name = "Pair vehicle";

  std::vector<uint8_t> stored_key;
  ASSERT_TRUE(storage->load("private_key", stored_key)) << "Pairing should persist the generated private key";
  ASSERT_FALSE(stored_key.empty()) << "Persisted private key should not be empty";

  auto expected_public_key = derive_public_key_from_private_key(stored_key);
  ASSERT_FALSE(expected_public_key.empty()) << "Persisted private key should produce a public key";

  vehicle->loop();
  vehicle->loop();

  const auto &writes = ble->get_written_data();
  ASSERT_EQ(writes.size(), 1U) << "Pairing should send one direct whitelist request without a session auth handshake";

  VCSEC_PermissionChange permissions = VCSEC_PermissionChange_init_default;
  VCSEC_KeyFormFactor form_factor = VCSEC_KeyFormFactor_KEY_FORM_FACTOR_UNKNOWN;
  VCSEC_SignatureType signature_type = VCSEC_SignatureType_SIGNATURE_TYPE_NONE;
  ASSERT_TRUE(parse_whitelist_message(writes.front(), &permissions, &form_factor, &signature_type))
      << "First pairing write should be a VCSEC whitelist command";

  EXPECT_EQ(signature_type, VCSEC_SignatureType_SIGNATURE_TYPE_PRESENT_KEY);
  EXPECT_EQ(form_factor, VCSEC_KeyFormFactor_KEY_FORM_FACTOR_NFC_CARD);
  EXPECT_EQ(permissions.keyRole, Keys_Role_ROLE_DRIVER);
  ASSERT_EQ(permissions.key.PublicKeyRaw.size, expected_public_key.size());
  EXPECT_TRUE(std::equal(expected_public_key.begin(), expected_public_key.end(), permissions.key.PublicKeyRaw.bytes));
}

TEST_F(VehicleTest, PairingWhitelistRequestUsesCommandTimeout) {
  vehicle_->set_connected(true);
  vehicle_->pair();
  vehicle_->loop();

  auto &command_queue = vehicle_->get_command_queue_for_testing();
  ASSERT_FALSE(command_queue.empty()) << "Pairing command should remain pending while waiting for a response";

  auto command = command_queue.front();
  ASSERT_NE(command, nullptr);
  command->name = "Pair vehicle";

  command->state = CommandState::WAITING_FOR_RESPONSE;
  command->retry_count = 0;
  command->started_at = std::chrono::steady_clock::now() - Vehicle::CLOCK_SYNC_MAX_LATENCY - std::chrono::seconds(1);
  command->last_tx_at = command->started_at;

  mock_ble_->clear_written_data();
  vehicle_->loop();

  EXPECT_EQ(command->retry_count, 0) << "Whitelist pairing should not retry at the normal clock sync timeout";
  EXPECT_EQ(command->state, CommandState::WAITING_FOR_RESPONSE);
  EXPECT_TRUE(mock_ble_->get_written_data().empty()) << "No retry write should occur before command timeout";
}

TEST_F(VehicleTest, InfotainmentWakeTransitionResetsCommandTimeoutBudget) {
  vehicle_->set_connected(true);

  TeslaBLE::TestHelpers::send_command_bool(
      *vehicle_, UniversalMessage_Domain_DOMAIN_INFOTAINMENT, "Infotainment Poll",
      [](Client *client, uint8_t *buff, size_t *len) {
        return client->build_car_server_get_vehicle_data_message(buff, len,
                                                                 CarServer_GetVehicleData_getChargeState_tag);
      },
      nullptr, true);

  vehicle_->loop();

  auto writes = mock_ble_->get_written_data();
  ASSERT_GE(writes.size(), 1) << "Should send initial VCSEC session info request";
  size_t vcsec_request_uuid_length = 0;
  auto vcsec_request_uuid = extract_request_uuid(writes.front(), &vcsec_request_uuid_length);
  ASSERT_EQ(vcsec_request_uuid_length, vcsec_request_uuid.size());

  auto vcsec_session = make_vcsec_session_info_with_valid_hmac(vcsec_request_uuid.data(), vcsec_request_uuid_length);
  ASSERT_FALSE(vcsec_session.empty()) << "Should build VCSEC session response";
  vehicle_->on_rx_data(vcsec_session);
  vehicle_->loop();

  auto &command_queue = vehicle_->get_command_queue_for_testing();
  ASSERT_FALSE(command_queue.empty()) << "Infotainment command should be pending";

  auto command = command_queue.front();
  ASSERT_NE(command, nullptr);
  ASSERT_EQ(command->domain, UniversalMessage_Domain_DOMAIN_INFOTAINMENT);
  ASSERT_EQ(command->state, CommandState::AUTH_RESPONSE_WAITING);

  // Simulate most of the total command budget being spent before an awake status arrives.
  command->started_at = std::chrono::steady_clock::now() - Vehicle::COMMAND_TIMEOUT + std::chrono::seconds(1);

  mock_ble_->clear_written_data();

  auto awake_status = make_vcsec_vehicle_status_awake_message();
  ASSERT_FALSE(awake_status.empty()) << "Should build VCSEC vehicle status wake message";
  vehicle_->on_rx_data(awake_status);
  vehicle_->loop();

  ASSERT_FALSE(command_queue.empty()) << "Command should not time out immediately after wake confirmation";
  EXPECT_EQ(command->state, CommandState::AUTH_RESPONSE_WAITING)
      << "Wake confirmation should advance directly into infotainment session auth";

  writes = mock_ble_->get_written_data();
  ASSERT_GE(writes.size(), 1) << "Vehicle should send infotainment session info request after wake transition";

  size_t request_uuid_length = 0;
  auto request_uuid = extract_request_uuid(writes.back(), &request_uuid_length);
  ASSERT_EQ(request_uuid_length, request_uuid.size());

  auto infotainment_session = make_infotainment_session_info_with_valid_hmac(request_uuid.data(), request_uuid_length);
  ASSERT_FALSE(infotainment_session.empty()) << "Should build infotainment session response";
  vehicle_->on_rx_data(infotainment_session);
  vehicle_->loop();

  ASSERT_FALSE(command_queue.empty()) << "Command should still be pending until the poll response arrives";
  EXPECT_EQ(command->state, CommandState::WAITING_FOR_RESPONSE)
      << "Successful session info response should allow the poll to be sent instead of timing out";
}

TEST_F(VehicleTest, WakeStatusBurstSendsOneInfotainmentSessionRequest) {
  vehicle_->set_connected(true);
  TeslaBLE::TestHelpers::send_command_bool(
      *vehicle_, UniversalMessage_Domain_DOMAIN_INFOTAINMENT, "Infotainment Poll",
      [](Client *client, uint8_t *buff, size_t *len) {
        return client->build_car_server_get_vehicle_data_message(buff, len,
                                                                 CarServer_GetVehicleData_getChargeState_tag);
      },
      nullptr, true);
  vehicle_->loop();

  auto writes = mock_ble_->get_written_data();
  ASSERT_GE(writes.size(), 1);
  size_t vcsec_uuid_length = 0;
  auto vcsec_uuid = extract_request_uuid(writes.front(), &vcsec_uuid_length);
  vehicle_->on_rx_data(make_vcsec_session_info_with_valid_hmac(vcsec_uuid.data(), vcsec_uuid_length));
  vehicle_->loop();

  auto &command_queue = vehicle_->get_command_queue_for_testing();
  ASSERT_FALSE(command_queue.empty());
  auto command = command_queue.front();

  // The car wakes: the first status moves the command on to the infotainment
  // session request...
  auto awake_status = make_vcsec_vehicle_status_awake_message();
  ASSERT_FALSE(awake_status.empty());
  vehicle_->on_rx_data(awake_status);
  vehicle_->loop();
  ASSERT_EQ(command->state, CommandState::AUTH_RESPONSE_WAITING);
  ASSERT_EQ(command->current_auth_domain, UniversalMessage_Domain_DOMAIN_INFOTAINMENT);
  const size_t writes_after_first = mock_ble_->get_written_data().size();

  // ...and the rest of a waking car's status burst must not send it again
  for (int i = 0; i < 4; ++i) {
    vehicle_->on_rx_data(awake_status);
    vehicle_->loop();
  }
  EXPECT_EQ(mock_ble_->get_written_data().size(), writes_after_first)
      << "Further awake statuses must not send more infotainment session requests";
  EXPECT_EQ(command->state, CommandState::AUTH_RESPONSE_WAITING);
  EXPECT_EQ(command->current_auth_domain, UniversalMessage_Domain_DOMAIN_INFOTAINMENT);
}

TEST_F(VehicleTest, WakeWaitPollsStatusWithoutBlockingOnQueuedCommands) {
  for (bool explicit_wake : {false, true}) {
    SCOPED_TRACE(explicit_wake);
    vehicle_->set_connected(false);
    vehicle_->set_connected(true);
    vehicle_->set_sleep_state(TeslaBLE::SleepState::ASLEEP);
    mock_ble_->clear_written_data();
    int completions = 0;
    auto completed = [&](TeslaBLE::OperationResult result) {
      ++completions;
      EXPECT_TRUE(result.is_success());
    };
    if (explicit_wake) {
      vehicle_->wake(completed);
    } else {
      vehicle_->set_climate(true, completed);
    }
    vehicle_->vcsec_poll();
    vehicle_->loop();
    size_t length = 0;
    auto uuid = extract_request_uuid(mock_ble_->get_written_data().back(), &length);
    ASSERT_EQ(length, uuid.size());
    vehicle_->on_rx_data(make_vcsec_session_info_with_valid_hmac(uuid.data(), length));
    vehicle_->loop();
    const auto writes_after_wake = mock_ble_->get_written_data().size();
    ASSERT_EQ(completions, 0);

    std::this_thread::sleep_for(std::chrono::milliseconds(1100));
    vehicle_->loop();
    auto writes = mock_ble_->get_written_data();
    ASSERT_EQ(writes.size(), writes_after_wake + 1);
    Client parser;
    UniversalMessage_RoutableMessage probe = UniversalMessage_RoutableMessage_init_default;
    ASSERT_EQ(parser.parse_universal_message(writes.back().data() + 2, writes.back().size() - 2, &probe),
              TeslaBLE_Status_E_OK);
    ASSERT_EQ(probe.to_destination.sub_destination.domain, UniversalMessage_Domain_DOMAIN_VEHICLE_SECURITY);
    ASSERT_EQ(probe.which_sub_sigData, 0);
    VCSEC_UnsignedMessage payload = VCSEC_UnsignedMessage_init_default;
    auto stream = pb_istream_from_buffer(probe.payload.protobuf_message_as_bytes.bytes,
                                         probe.payload.protobuf_message_as_bytes.size);
    ASSERT_TRUE(pb_decode(&stream, VCSEC_UnsignedMessage_fields, &payload));
    ASSERT_EQ(payload.which_sub_message, VCSEC_UnsignedMessage_InformationRequest_tag);
    EXPECT_EQ(payload.sub_message.InformationRequest.informationRequestType,
              VCSEC_InformationRequestType_INFORMATION_REQUEST_TYPE_GET_STATUS);
    uuid = extract_request_uuid(writes.back(), &length);
    ASSERT_EQ(length, uuid.size());
    vehicle_->on_rx_data(with_request_uuid(
        make_vcsec_vehicle_status_awake_message(VCSEC_VehicleSleepStatus_E_VEHICLE_SLEEP_STATUS_ASLEEP), uuid));
    vehicle_->loop();
    EXPECT_EQ(completions, 0);
    EXPECT_EQ(mock_ble_->get_written_data().size(), writes.size());

    std::this_thread::sleep_for(std::chrono::milliseconds(1100));
    vehicle_->loop();
    uuid = extract_request_uuid(mock_ble_->get_written_data().back(), &length);
    ASSERT_EQ(length, uuid.size());
    vehicle_->on_rx_data(with_request_uuid(make_vcsec_vehicle_status_awake_message(), uuid));
    vehicle_->loop();
    if (!explicit_wake) {
      uuid = extract_request_uuid(mock_ble_->get_written_data().back(), &length);
      vehicle_->on_rx_data(make_infotainment_session_info_with_valid_hmac(uuid.data(), length));
      vehicle_->loop();
      uuid = extract_request_uuid(mock_ble_->get_written_data().back(), &length);
      vehicle_->on_rx_data(make_plain_infotainment_response(uuid.data(), length));
      vehicle_->loop();
    }
    EXPECT_EQ(completions, 1);
    vehicle_->set_connected(false);
    EXPECT_EQ(completions, 1);
  }
}

TEST_F(VehicleTest, WakeSessionRecoveryRebuildsRequestsAndRemainsBounded) {
  for (bool explicit_wake : {false, true}) {
    for (auto fault : {UniversalMessage_MessageFault_E_MESSAGEFAULT_ERROR_INVALID_TOKEN_OR_COUNTER,
                       UniversalMessage_MessageFault_E_MESSAGEFAULT_ERROR_INSUFFICIENT_PRIVILEGES}) {
      SCOPED_TRACE(explicit_wake);
      SCOPED_TRACE(fault);
      vehicle_->set_connected(false);
      vehicle_->set_connected(true);
      mock_ble_->clear_written_data();
      int failures = 0;
      auto failed = [&](TeslaBLE::OperationResult result) {
        ++failures;
        EXPECT_TRUE(result.is_failure());
      };
      if (explicit_wake) {
        vehicle_->wake(failed);
      } else {
        vehicle_->set_climate(true, failed);
      }
      vehicle_->loop();
      size_t length = 0;
      auto uuid = extract_request_uuid(mock_ble_->get_written_data().back(), &length);
      vehicle_->on_rx_data(make_vcsec_session_info_with_valid_hmac(uuid.data(), length));
      vehicle_->loop();
      Client parser;
      const int attempts = fault == UniversalMessage_MessageFault_E_MESSAGEFAULT_ERROR_INVALID_TOKEN_OR_COUNTER
                               ? Vehicle::MAX_RETRIES
                               : 0;
      for (int attempt = 0; attempt <= attempts; ++attempt) {
        uuid = extract_request_uuid(mock_ble_->get_written_data().back(), &length);
        ASSERT_EQ(length, uuid.size());
        const uint32_t counter = 50 + attempt;
        auto response = make_vcsec_session_info_with_counter(uuid.data(), length, counter);
        UniversalMessage_RoutableMessage message = UniversalMessage_RoutableMessage_init_default;
        ASSERT_EQ(parser.parse_universal_message(response.data() + 2, response.size() - 2, &message),
                  TeslaBLE_Status_E_OK);
        message.has_signedMessageStatus = true;
        message.signedMessageStatus.operation_status = UniversalMessage_OperationStatus_E_OPERATIONSTATUS_ERROR;
        message.signedMessageStatus.signed_message_fault = fault;
        vehicle_->on_rx_data(frame_universal_message(message));
        vehicle_->loop();
        vehicle_->loop();
        if (attempt < attempts) {
          ASSERT_EQ(failures, 0);
          auto request = mock_ble_->get_written_data().back();
          ASSERT_EQ(parser.parse_universal_message(request.data() + 2, request.size() - 2, &message),
                    TeslaBLE_Status_E_OK);
          EXPECT_EQ(message.sub_sigData.signature_data.sig_type.AES_GCM_Personalized_data.counter, counter + 1);
        }
      }
      EXPECT_EQ(failures, 1);
      EXPECT_TRUE(vehicle_->get_command_queue_for_testing().empty());
      vehicle_->set_connected(false);
      EXPECT_EQ(failures, 1);
    }
  }
}

TEST_F(VehicleTest, UnansweredSessionRequestIsResentUnchangedEverySecond) {
  vehicle_->set_connected(true);
  TeslaBLE::TestHelpers::send_command_bool(
      *vehicle_, UniversalMessage_Domain_DOMAIN_INFOTAINMENT, "Infotainment Poll",
      [](Client *client, uint8_t *buff, size_t *len) {
        return client->build_car_server_get_vehicle_data_message(buff, len,
                                                                 CarServer_GetVehicleData_getChargeState_tag);
      },
      nullptr, true);
  vehicle_->loop();

  auto writes = mock_ble_->get_written_data();
  ASSERT_GE(writes.size(), 1);
  size_t vcsec_uuid_length = 0;
  auto vcsec_uuid = extract_request_uuid(writes.front(), &vcsec_uuid_length);
  vehicle_->on_rx_data(make_vcsec_session_info_with_valid_hmac(vcsec_uuid.data(), vcsec_uuid_length));
  vehicle_->loop();
  vehicle_->on_rx_data(make_vcsec_vehicle_status_awake_message());
  vehicle_->loop();

  auto &command_queue = vehicle_->get_command_queue_for_testing();
  ASSERT_FALSE(command_queue.empty());
  auto command = command_queue.front();
  ASSERT_EQ(command->state, CommandState::AUTH_RESPONSE_WAITING);
  ASSERT_EQ(command->current_auth_domain, UniversalMessage_Domain_DOMAIN_INFOTAINMENT);
  const auto session_request = mock_ble_->get_written_data().back();
  const size_t writes_before = mock_ble_->get_written_data().size();

  // Within the second: nothing more is sent
  vehicle_->loop();
  EXPECT_EQ(mock_ble_->get_written_data().size(), writes_before);

  // A second later the car has not answered (it was still waking): same bytes again
  command->auth_resend_at = std::chrono::steady_clock::now() - std::chrono::milliseconds(1100);
  vehicle_->loop();
  ASSERT_EQ(mock_ble_->get_written_data().size(), writes_before + 1);
  EXPECT_EQ(mock_ble_->get_written_data().back(), session_request)
      << "The session request must be resent unchanged (same request id)";
  EXPECT_EQ(command->state, CommandState::AUTH_RESPONSE_WAITING);

  // The answer to that copy is accepted and the command moves on
  size_t info_uuid_length = 0;
  auto info_uuid = extract_request_uuid(session_request, &info_uuid_length);
  vehicle_->on_rx_data(make_infotainment_session_info_with_valid_hmac(info_uuid.data(), info_uuid_length));
  vehicle_->loop();
  EXPECT_NE(command->state, CommandState::AUTH_RESPONSE_WAITING);
}

TEST_F(VehicleTest, ResponseTimeoutResendsTheSameMessage) {
  vehicle_->set_connected(true);
  vehicle_->set_sleep_state(TeslaBLE::SleepState::AWAKE);
  std::unique_ptr<CommandError> error;
  int completions = 0;
  vehicle_->send_command_result(
      UniversalMessage_Domain_DOMAIN_INFOTAINMENT, "Infotainment Poll",
      [](Client *client, uint8_t *buff, size_t *len) {
        return client->build_car_server_get_vehicle_data_message(buff, len,
                                                                 CarServer_GetVehicleData_getChargeState_tag);
      },
      [&](TeslaBLE::OperationResult result) {
        ++completions;
        error = result.release_error();
      });
  vehicle_->loop();

  auto writes = mock_ble_->get_written_data();
  ASSERT_GE(writes.size(), 1);
  size_t vcsec_uuid_length = 0;
  auto vcsec_uuid = extract_request_uuid(writes.front(), &vcsec_uuid_length);
  vehicle_->on_rx_data(make_vcsec_session_info_with_valid_hmac(vcsec_uuid.data(), vcsec_uuid_length));
  vehicle_->loop();

  writes = mock_ble_->get_written_data();
  size_t info_uuid_length = 0;
  auto info_uuid = extract_request_uuid(writes.back(), &info_uuid_length);
  vehicle_->on_rx_data(make_infotainment_session_info_with_valid_hmac(info_uuid.data(), info_uuid_length));
  vehicle_->loop();  // session in: READY
  vehicle_->loop();  // request sent

  auto &command_queue = vehicle_->get_command_queue_for_testing();
  ASSERT_FALSE(command_queue.empty());
  auto command = command_queue.front();
  ASSERT_EQ(command->state, CommandState::WAITING_FOR_RESPONSE);
  const auto first_send = mock_ble_->get_written_data().back();

  // No reply within the transport retry interval
  command->last_tx_at = std::chrono::steady_clock::now() - std::chrono::seconds(2);
  vehicle_->loop();  // timeout: retry
  // The retry backoff delays the resend; once it elapses the same bytes go out.
  command->next_retry_time = std::chrono::steady_clock::now() - std::chrono::milliseconds(1);
  vehicle_->loop();  // resend
  ASSERT_EQ(command->state, CommandState::WAITING_FOR_RESPONSE);
  ASSERT_EQ(command->retry_count, 1);

  const auto resend = mock_ble_->get_written_data().back();
  EXPECT_EQ(resend, first_send) << "A resend must be the identical message (same counter), not a rebuilt one";
  const auto writes_after_resend = mock_ble_->get_written_data().size();
  // A second silence ends the command. vehicle-command does not keep retransmitting.
  command->last_tx_at = std::chrono::steady_clock::now() - std::chrono::seconds(2);
  vehicle_->loop();
  EXPECT_TRUE(command_queue.empty());
  EXPECT_EQ(completions, 1);
  ASSERT_NE(error, nullptr);
  EXPECT_TRUE(error->may_have_succeeded()) << "A lost reply is not proof that the vehicle did not execute";
  EXPECT_EQ(mock_ble_->get_written_data().size(), writes_after_resend);
}

// ============================================================================
// Session Recovery: ERROR_TIME_EXPIRED triggers peer reset and re-auth
// ============================================================================

// Helper: build a signed message error response with ERROR_TIME_EXPIRED fault
// and embedded session_info bytes from a pre-parsed mock message.
static std::vector<uint8_t> make_error_time_expired_message(UniversalMessage_Domain domain) {
  // Parse the mock VCSEC message to extract the raw session_info protobuf bytes
  TeslaBLE::Client parser;
  UniversalMessage_RoutableMessage mock_msg = UniversalMessage_RoutableMessage_init_default;
  auto status = parser.parse_universal_message(const_cast<pb_byte_t *>(MOCK_VCSEC_MESSAGE), sizeof(MOCK_VCSEC_MESSAGE),
                                               &mock_msg);
  if (status != TeslaBLE_Status_E_OK) {
    return {};
  }

  UniversalMessage_RoutableMessage error_msg = UniversalMessage_RoutableMessage_init_default;

  // Set origin domain (vehicle is responding)
  error_msg.has_from_destination = true;
  error_msg.from_destination.which_sub_destination = UniversalMessage_Destination_domain_tag;
  error_msg.from_destination.sub_destination.domain = domain;

  // Signal an ERROR_TIME_EXPIRED fault
  error_msg.has_signedMessageStatus = true;
  error_msg.signedMessageStatus.operation_status = UniversalMessage_OperationStatus_E_OPERATIONSTATUS_ERROR;
  error_msg.signedMessageStatus.signed_message_fault = UniversalMessage_MessageFault_E_MESSAGEFAULT_ERROR_TIME_EXPIRED;

  // Embed the raw session_info bytes (re-use from mock message)
  error_msg.which_payload = UniversalMessage_RoutableMessage_session_info_tag;
  std::copy_n(mock_msg.payload.session_info.bytes, mock_msg.payload.session_info.size,
              error_msg.payload.session_info.bytes);
  error_msg.payload.session_info.size = mock_msg.payload.session_info.size;

  return frame_universal_message(error_msg);
}

TEST_F(VehicleTest, ErrorTimeExpiredTriggersSessionResetAndReAuth) {
  // Desired behaviour: when the vehicle indicates the session has expired,
  // the client recovers by re-establishing the session — without a restart.
  //
  // This verifies that ERROR_TIME_EXPIRED resets the peer (so subsequent
  // retries go through fresh authentication) rather than leaving the stale
  // session in place where retries would keep failing.

  for (int scenario = 0; scenario < 4; ++scenario) {
    SCOPED_TRACE(scenario);
    mock_ble_->clear_written_data();
    vehicle_->set_connected(true);

    // Send a VCSEC poll command
    vehicle_->vcsec_poll(TeslaBLE::WakePolicy::NO_WAKE_SKIP);

    vehicle_->loop();

    // Step 1 — initial auth: vehicle sends session info request
    auto writes = mock_ble_->get_written_data();
    ASSERT_GE(writes.size(), 1) << "Should send session info request";
    size_t req_uuid_len = 0;
    auto req_uuid = extract_request_uuid(writes[0], &req_uuid_len);
    ASSERT_EQ(req_uuid_len, 16);

    // Step 2 — establish session with valid HMAC response
    auto session_resp = make_vcsec_session_info_with_valid_hmac(req_uuid.data(), req_uuid_len);
    ASSERT_GT(session_resp.size(), 0);
    vehicle_->on_rx_data(session_resp);
    vehicle_->loop();

    // Step 3 — command should be sent (encrypted, now that session is valid)
    auto writes_before = mock_ble_->get_written_data();
    ASSERT_GT(writes_before.size(), writes.size()) << "Should send command after auth";

    auto command = vehicle_->get_command_queue_for_testing().front();
    if (scenario % 2 != 0) {
      command->last_tx_at = std::chrono::steady_clock::now() - std::chrono::seconds(2);
      vehicle_->loop();
      ASSERT_TRUE(command->awaiting_response());
      ASSERT_EQ(command->state, CommandState::READY);
      command->next_retry_time = std::chrono::steady_clock::now() - std::chrono::milliseconds(1);
    }

    // The car attaches session info to ERROR_TIME_EXPIRED so the client can
    // resync. That payload used to hide the fault, and the expired ciphertext
    // was resent until max retries.
    auto error_frame =
        with_request_uuid(make_error_time_expired_message(UniversalMessage_Domain_DOMAIN_VEHICLE_SECURITY),
                          extract_request_uuid(writes_before.back()));
    ASSERT_GT(error_frame.size(), 0) << "Should build error message";

    mock_ble_->clear_written_data();
    vehicle_->on_rx_data(error_frame);
    vehicle_->loop();

    // Step 5 — recovery: must send a NEW session info request
    // (proving the peer was reset on ERROR_TIME_EXPIRED)
    auto recovery_writes = mock_ble_->get_written_data();
    ASSERT_GE(recovery_writes.size(), 1) << "Should send new session info request after ERROR_TIME_EXPIRED";
    Client parser;
    UniversalMessage_RoutableMessage recovery_request = UniversalMessage_RoutableMessage_init_default;
    ASSERT_EQ(parser.parse_universal_message(recovery_writes.front().data() + 2, recovery_writes.front().size() - 2,
                                             &recovery_request),
              TeslaBLE_Status_E_OK);
    ASSERT_EQ(recovery_request.which_payload, UniversalMessage_RoutableMessage_session_info_request_tag);

    size_t recovery_uuid_len = 0;
    auto recovery_uuid = extract_request_uuid(recovery_writes[0], &recovery_uuid_len);
    ASSERT_EQ(recovery_uuid_len, 16) << "Recovery should start with fresh session info request";

    // Step 6 — complete recovery with valid HMAC response for the new request
    auto recovery_session_resp = make_vcsec_session_info_with_valid_hmac(recovery_uuid.data(), recovery_uuid_len);
    ASSERT_GT(recovery_session_resp.size(), 0);
    vehicle_->on_rx_data(recovery_session_resp);
    vehicle_->loop();

    // Step 7 — command retried and sent after recovery
    auto final_writes = mock_ble_->get_written_data();
    ASSERT_GT(final_writes.size(), recovery_writes.size()) << "Command should be re-sent after session recovery";
    vehicle_->set_connected(false);
  }
}

TEST_F(VehicleTest, SignedMessageRejectionCompletesDuringRetryBackoff) {
  vehicle_->set_connected(true);
  int completions = 0;
  vehicle_->vcsec_poll(TeslaBLE::WakePolicy::NO_WAKE_SKIP, [&](TeslaBLE::OperationResult result) {
    ++completions;
    EXPECT_TRUE(result.is_failure());
    ASSERT_NE(result.error(), nullptr);
    EXPECT_EQ(result.error()->outcome(), CommandError::Outcome::DEFINITELY_FAILED);
  });
  vehicle_->loop();
  size_t uuid_length = 0;
  auto uuid = extract_request_uuid(mock_ble_->get_written_data().front(), &uuid_length);
  vehicle_->on_rx_data(make_vcsec_session_info_with_valid_hmac(uuid.data(), uuid_length));
  vehicle_->loop();
  auto command = vehicle_->get_command_queue_for_testing().front();
  ASSERT_EQ(command->state, CommandState::WAITING_FOR_RESPONSE);
  command->last_tx_at = std::chrono::steady_clock::now() - std::chrono::seconds(2);
  vehicle_->loop();
  ASSERT_EQ(command->state, CommandState::READY);
  command->next_retry_time = std::chrono::steady_clock::now() - std::chrono::milliseconds(1);
  const auto writes_before = mock_ble_->get_written_data().size();

  UniversalMessage_RoutableMessage rejection = UniversalMessage_RoutableMessage_init_default;
  rejection.has_from_destination = true;
  auto command_uuid = extract_request_uuid(mock_ble_->get_written_data().back());
  rejection.request_uuid.size = command_uuid.size();
  std::copy(command_uuid.begin(), command_uuid.end(), rejection.request_uuid.bytes);
  rejection.from_destination.which_sub_destination = UniversalMessage_Destination_domain_tag;
  rejection.from_destination.sub_destination.domain = UniversalMessage_Domain_DOMAIN_VEHICLE_SECURITY;
  rejection.has_signedMessageStatus = true;
  rejection.signedMessageStatus.operation_status = UniversalMessage_OperationStatus_E_OPERATIONSTATUS_ERROR;
  rejection.signedMessageStatus.signed_message_fault =
      UniversalMessage_MessageFault_E_MESSAGEFAULT_ERROR_INSUFFICIENT_PRIVILEGES;
  vehicle_->on_rx_data(frame_universal_message(rejection));
  vehicle_->loop();
  EXPECT_EQ(completions, 1);
  EXPECT_EQ(vehicle_->pending_command_count(), 0U);
  EXPECT_EQ(mock_ble_->get_written_data().size(), writes_before);
  vehicle_->set_connected(false);
  EXPECT_EQ(completions, 1);
}

TEST_F(VehicleTest, SignedMessageCorrelationProtectsPendingControl) {
  int key_rejections = 0;
  vehicle_->set_key_not_paired_callback([&]() { ++key_rejections; });
  // ERROR_TIME_EXPIRED is not in this set. A fault for the in-flight domain
  // refreshes the session and signs once (see UnmatchedTimeExpiredResignsOnceThenFails),
  // including when the UUID does not match. A fault from another domain must
  // still leave the command alone.
  for (auto fault : {UniversalMessage_MessageFault_E_MESSAGEFAULT_ERROR_INVALID_COMMAND,
                     UniversalMessage_MessageFault_E_MESSAGEFAULT_ERROR_UNKNOWN_KEY_ID}) {
    for (int scenario = 0; scenario < 3; ++scenario) {
      SCOPED_TRACE(static_cast<int>(fault));
      SCOPED_TRACE(scenario);
      mock_ble_->clear_written_data();
      vehicle_->set_connected(true);
      int completions = 0;
      vehicle_->lock([&](TeslaBLE::OperationResult result) {
        ++completions;
        EXPECT_TRUE(result.is_success());
      });
      vehicle_->loop();
      size_t length = 0;
      const auto auth_uuid = extract_request_uuid(mock_ble_->get_written_data().front(), &length);
      ASSERT_EQ(length, auth_uuid.size());
      vehicle_->on_rx_data(make_vcsec_session_info_with_valid_hmac(auth_uuid.data(), length));
      vehicle_->loop();
      const auto request_uuid = extract_request_uuid(mock_ble_->get_written_data().back(), &length);
      ASSERT_EQ(length, request_uuid.size());
      const auto writes_before = mock_ble_->get_written_data().size();

      UniversalMessage_RoutableMessage error = UniversalMessage_RoutableMessage_init_default;
      error.has_from_destination = true;
      error.from_destination.which_sub_destination = UniversalMessage_Destination_domain_tag;
      error.from_destination.sub_destination.domain =
          scenario == 0 ? UniversalMessage_Domain_DOMAIN_VEHICLE_SECURITY : UniversalMessage_Domain_DOMAIN_INFOTAINMENT;
      error.has_signedMessageStatus = true;
      error.signedMessageStatus.operation_status = UniversalMessage_OperationStatus_E_OPERATIONSTATUS_ERROR;
      error.signedMessageStatus.signed_message_fault = fault;
      if (scenario != 1) {
        const auto &uuid = scenario == 0 ? auth_uuid : request_uuid;
        error.request_uuid.size = uuid.size();
        std::copy(uuid.begin(), uuid.end(), error.request_uuid.bytes);
      }
      vehicle_->on_rx_data(frame_universal_message(error));
      vehicle_->loop();
      EXPECT_EQ(completions, 0);
      ASSERT_FALSE(vehicle_->get_command_queue_for_testing().empty());
      EXPECT_EQ(vehicle_->get_command_queue_for_testing().front()->state, CommandState::WAITING_FOR_RESPONSE);
      EXPECT_EQ(mock_ble_->get_written_data().size(), writes_before);
      EXPECT_EQ(key_rejections, 0);

      const auto response =
          with_request_uuid(make_vcsec_command_status(VCSEC_OperationStatus_E_OPERATIONSTATUS_OK), request_uuid);
      ASSERT_FALSE(response.empty());
      vehicle_->on_rx_data(response);
      vehicle_->on_rx_data(response);
      vehicle_->loop();
      EXPECT_EQ(completions, 1);
      vehicle_->set_connected(false);
      EXPECT_EQ(completions, 1);
    }
  }
}

TEST_F(VehicleTest, UnknownKeyDuringPollReportsPairingRequired) {
  int key_rejections = 0;
  vehicle_->set_key_not_paired_callback([&]() { ++key_rejections; });
  vehicle_->set_connected(true);
  vehicle_->vcsec_poll(TeslaBLE::WakePolicy::NO_WAKE_SKIP);
  vehicle_->loop();
  size_t length = 0;
  const auto uuid = extract_request_uuid(mock_ble_->get_written_data().front(), &length);
  UniversalMessage_RoutableMessage error = UniversalMessage_RoutableMessage_init_default;
  error.has_from_destination = true;
  error.from_destination.which_sub_destination = UniversalMessage_Destination_domain_tag;
  error.from_destination.sub_destination.domain = UniversalMessage_Domain_DOMAIN_VEHICLE_SECURITY;
  error.has_signedMessageStatus = true;
  error.signedMessageStatus.operation_status = UniversalMessage_OperationStatus_E_OPERATIONSTATUS_ERROR;
  error.signedMessageStatus.signed_message_fault = UniversalMessage_MessageFault_E_MESSAGEFAULT_ERROR_UNKNOWN_KEY_ID;
  error.request_uuid.size = length;
  std::copy_n(uuid.begin(), length, error.request_uuid.bytes);
  vehicle_->on_rx_data(frame_universal_message(error));
  vehicle_->loop();
  EXPECT_EQ(key_rejections, 1);
  EXPECT_EQ(vehicle_->pending_command_count(), 0U);
}

TEST_F(VehicleTest, StaleVcsecResponsesObserveButDoNotCompleteNewControl) {
  for (int scenario = 0; scenario < 3; ++scenario) {
    SCOPED_TRACE(scenario);
    mock_ble_->clear_written_data();
    vehicle_->set_connected(true);
    vehicle_->vcsec_poll();
    vehicle_->loop();
    size_t length = 0;
    auto uuid = extract_request_uuid(mock_ble_->get_written_data().front(), &length);
    ASSERT_EQ(length, uuid.size());
    vehicle_->on_rx_data(make_vcsec_session_info_with_valid_hmac(uuid.data(), length));
    vehicle_->loop();
    const auto poll_uuid = extract_request_uuid(mock_ble_->get_written_data().back(), &length);
    ASSERT_EQ(length, poll_uuid.size());
    vehicle_->on_rx_data(with_request_uuid(make_vcsec_vehicle_status_awake_message(), poll_uuid));
    vehicle_->loop();
    ASSERT_EQ(vehicle_->pending_command_count(), 0U);

    int observations = 0;
    int completions = 0;
    vehicle_->set_vehicle_status_callback([&](const VCSEC_VehicleStatus &) { ++observations; });
    vehicle_->lock([&](TeslaBLE::OperationResult result) {
      ++completions;
      EXPECT_EQ(result.is_success(), scenario != 2);
    });
    vehicle_->loop();
    vehicle_->loop();
    uuid = extract_request_uuid(mock_ble_->get_written_data().back(), &length);
    ASSERT_EQ(length, uuid.size());
    ASSERT_NE(uuid, poll_uuid);
    const auto payload = scenario == 0
                             ? make_vcsec_vehicle_status_awake_message()
                             : make_vcsec_command_status(scenario == 1 ? VCSEC_OperationStatus_E_OPERATIONSTATUS_OK
                                                                       : VCSEC_OperationStatus_E_OPERATIONSTATUS_ERROR);
    vehicle_->on_rx_data(with_request_uuid(payload, poll_uuid));
    vehicle_->loop();
    EXPECT_EQ(observations, scenario == 0 ? 1 : 0);
    EXPECT_EQ(completions, 0);
    ASSERT_FALSE(vehicle_->get_command_queue_for_testing().empty());
    EXPECT_EQ(vehicle_->get_command_queue_for_testing().front()->state, CommandState::WAITING_FOR_RESPONSE);

    const auto response = with_request_uuid(payload, uuid);
    ASSERT_FALSE(response.empty());
    vehicle_->on_rx_data(response);
    vehicle_->on_rx_data(response);
    vehicle_->loop();
    EXPECT_EQ(completions, 1);
    vehicle_->set_connected(false);
    EXPECT_EQ(completions, 1);
    vehicle_->set_vehicle_status_callback(nullptr);
  }
}

TEST_F(VehicleTest, SessionCorrelationUsesAuthAndWakePrerequisiteDomains) {
  vehicle_->set_connected(true);
  int completions = 0;
  vehicle_->set_climate(true, [&](TeslaBLE::OperationResult result) {
    ++completions;
    EXPECT_TRUE(result.is_success());
  });
  vehicle_->loop();
  size_t length = 0;
  const auto auth_uuid = extract_request_uuid(mock_ble_->get_written_data().back(), &length);
  ASSERT_EQ(length, auth_uuid.size());
  auto session = make_vcsec_session_info_with_valid_hmac(auth_uuid.data(), length);
  ASSERT_FALSE(session.empty());
  auto wrong_uuid = auth_uuid;
  wrong_uuid[0] ^= 1;
  vehicle_->on_rx_data(with_request_uuid(session, wrong_uuid));
  vehicle_->loop();
  EXPECT_EQ(mock_ble_->get_written_data().size(), 1U);
  ASSERT_FALSE(vehicle_->get_command_queue_for_testing().empty());
  ASSERT_EQ(vehicle_->get_command_queue_for_testing().front()->current_auth_domain,
            UniversalMessage_Domain_DOMAIN_VEHICLE_SECURITY);
  Client parser;
  UniversalMessage_RoutableMessage message = UniversalMessage_RoutableMessage_init_default;
  ASSERT_EQ(parser.parse_universal_message(session.data() + 2, session.size() - 2, &message), TeslaBLE_Status_E_OK);
  message.has_from_destination = false;
  session = frame_universal_message(message);
  vehicle_->on_rx_data(session);
  vehicle_->loop();
  ASSERT_EQ(completions, 0);
  ASSERT_FALSE(vehicle_->get_command_queue_for_testing().empty());
  EXPECT_EQ(vehicle_->get_command_queue_for_testing().front()->current_auth_domain,
            UniversalMessage_Domain_DOMAIN_BROADCAST);
  const auto wake_uuid = extract_request_uuid(mock_ble_->get_written_data().back(), &length);
  ASSERT_EQ(length, wake_uuid.size());
  ASSERT_NE(wake_uuid, auth_uuid);
  vehicle_->on_rx_data(with_request_uuid(make_vcsec_vehicle_status_awake_message(), wake_uuid));
  vehicle_->loop();
  ASSERT_FALSE(vehicle_->get_command_queue_for_testing().empty());
  ASSERT_EQ(vehicle_->get_command_queue_for_testing().front()->current_auth_domain,
            UniversalMessage_Domain_DOMAIN_INFOTAINMENT);
  const auto info_uuid = extract_request_uuid(mock_ble_->get_written_data().back(), &length);
  ASSERT_EQ(length, info_uuid.size());
  const auto writes_before = mock_ble_->get_written_data().size();

  vehicle_->on_rx_data(make_vcsec_session_info_with_valid_hmac(wake_uuid.data(), wake_uuid.size()));
  vehicle_->loop();
  EXPECT_EQ(mock_ble_->get_written_data().size(), writes_before);
  session = make_infotainment_session_info_with_valid_hmac(info_uuid.data(), info_uuid.size());
  vehicle_->on_rx_data(with_request_uuid(session, auth_uuid));
  vehicle_->loop();
  EXPECT_EQ(mock_ble_->get_written_data().size(), writes_before);
  EXPECT_EQ(completions, 0);
  ASSERT_FALSE(vehicle_->get_command_queue_for_testing().empty());
  EXPECT_EQ(vehicle_->get_command_queue_for_testing().front()->state, CommandState::AUTH_RESPONSE_WAITING);

  vehicle_->on_rx_data(session);
  vehicle_->loop();
  const auto action_uuid = extract_request_uuid(mock_ble_->get_written_data().back(), &length);
  ASSERT_EQ(length, action_uuid.size());
  ASSERT_NE(action_uuid, info_uuid);
  const auto response = make_plain_infotainment_response(action_uuid.data(), action_uuid.size());
  vehicle_->on_rx_data(response);
  vehicle_->on_rx_data(response);
  vehicle_->loop();
  EXPECT_EQ(completions, 1);
  vehicle_->set_connected(false);
  EXPECT_EQ(completions, 1);
}

// ============================================================================
// Session Info HMAC Tag Handling Tests (Issue #164)
// ============================================================================

TEST_F(VehicleTest, UnsignedKeyRejectionSignalsRepairWithoutEstablishingSession) {
  int rejections = 0;
  vehicle_->set_key_not_paired_callback([&]() { ++rejections; });
  vehicle_->set_connected(true);
  vehicle_->vcsec_poll(TeslaBLE::WakePolicy::NO_WAKE_SKIP);
  vehicle_->loop();
  const auto uuid = extract_request_uuid(mock_ble_->get_written_data().back());
  const auto rejection =
      make_session_info_no_hmac_tag(UniversalMessage_Domain_DOMAIN_VEHICLE_SECURITY,
                                    Signatures_Session_Info_Status_SESSION_INFO_STATUS_KEY_NOT_ON_WHITELIST);
  auto wrong_uuid = uuid;
  wrong_uuid[0] ^= 1;
  for (const auto &unrelated :
       {rejection, with_request_uuid(rejection, wrong_uuid),
        with_request_uuid(
            make_session_info_no_hmac_tag(UniversalMessage_Domain_DOMAIN_INFOTAINMENT,
                                          Signatures_Session_Info_Status_SESSION_INFO_STATUS_KEY_NOT_ON_WHITELIST),
            uuid)}) {
    vehicle_->on_rx_data(unrelated);
    vehicle_->loop();
    EXPECT_EQ(rejections, 0);
    EXPECT_GT(vehicle_->pending_command_count(), 0U);
  }
  vehicle_->on_rx_data(with_request_uuid(rejection, uuid));
  vehicle_->loop();
  EXPECT_EQ(rejections, 1);
  EXPECT_EQ(vehicle_->pending_command_count(), 0U);
  EXPECT_EQ(mock_storage_->get_storage().count("session_vcsec"), 0U);
  EXPECT_EQ(mock_ble_->get_written_data().size(), 1U);
}

TEST_F(VehicleTest, MissingSessionInfoHmacTagFailsAuthGracefully) {
  int rejections = 0;
  vehicle_->set_key_not_paired_callback([&]() { ++rejections; });
  bool callback_called = false;
  std::unique_ptr<CommandError> captured_error;

  vehicle_->set_connected(true);

  TeslaBLE::TestHelpers::send_command_error_callback(
      *vehicle_, UniversalMessage_Domain_DOMAIN_VEHICLE_SECURITY, "Test Command",
      [](Client *, uint8_t *buffer, size_t *len) {
        *len = 4;
        std::fill_n(buffer, 4, 0x42);
        return TeslaBLE_Status_E_OK;
      },
      [&](std::unique_ptr<CommandError> error) {
        callback_called = true;
        if (error) {
          captured_error = std::move(error);
        }
      });

  vehicle_->loop();
  auto writes = mock_ble_->get_written_data();
  ASSERT_GE(writes.size(), 1) << "Should send session info request";
  mock_ble_->clear_written_data();

  auto no_hmac_resp = with_request_uuid(make_session_info_no_hmac_tag(UniversalMessage_Domain_DOMAIN_VEHICLE_SECURITY),
                                        extract_request_uuid(writes.back()));
  ASSERT_FALSE(no_hmac_resp.empty()) << "Should build no-HMAC session info response";

  vehicle_->on_rx_data(no_hmac_resp);
  vehicle_->loop();

  ASSERT_TRUE(callback_called) << "Command callback should be invoked";
  ASSERT_NE(captured_error, nullptr) << "Command should fail with error";
  EXPECT_TRUE(captured_error->message().find("authentication failed") != std::string::npos)
      << "Error should indicate auth failure: " << captured_error->message();

  EXPECT_TRUE(mock_ble_->get_written_data().empty()) << "No additional writes should occur after auth failure";
  EXPECT_EQ(rejections, 0);
}

TEST_F(VehicleTest, SessionInfoOutsideLatencyWindowCannotRestoreSession) {
  vehicle_->set_connected(true);
  int completions = 0;
  vehicle_->vcsec_poll(TeslaBLE::WakePolicy::NO_WAKE_SKIP, [&](TeslaBLE::OperationResult result) {
    ++completions;
    EXPECT_TRUE(result.is_failure());
  });
  vehicle_->loop();
  const auto request = mock_ble_->get_written_data().back();
  const auto uuid = extract_request_uuid(request);
  const auto response = make_vcsec_session_info_with_valid_hmac(uuid.data(), uuid.size());
  std::this_thread::sleep_for(Vehicle::CLOCK_SYNC_MAX_LATENCY + std::chrono::milliseconds(100));
  vehicle_->on_rx_data(response);
  vehicle_->loop();
  EXPECT_EQ(completions, 0);
  EXPECT_EQ(mock_storage_->get_storage().count("session_vcsec"), 0U);
  EXPECT_NE(mock_ble_->get_written_data().back(), request);
  const auto refreshed_uuid = extract_request_uuid(mock_ble_->get_written_data().back());
  EXPECT_NE(refreshed_uuid, uuid);
  vehicle_->on_rx_data(make_vcsec_session_info_with_valid_hmac(refreshed_uuid.data(), refreshed_uuid.size()));
  vehicle_->loop();
  EXPECT_EQ(completions, 0);
  EXPECT_EQ(mock_storage_->get_storage().count("session_vcsec"), 1U);
  vehicle_->set_connected(false);
  EXPECT_EQ(completions, 1);
  vehicle_->set_connected(true);
  vehicle_->vcsec_poll();
  vehicle_->loop();
  const auto fresh_request = mock_ble_->get_written_data().back();
  vehicle_->on_rx_data(response);
  vehicle_->loop();
  EXPECT_EQ(mock_ble_->get_written_data().back(), fresh_request);
  EXPECT_EQ(completions, 1);
}

TEST_F(VehicleTest, MissingSessionInfoHmacTagDoesNotBlockSubsequentCommands) {
  bool first_callback_called = false;

  vehicle_->set_connected(true);

  TeslaBLE::TestHelpers::send_command_bool(
      *vehicle_, UniversalMessage_Domain_DOMAIN_VEHICLE_SECURITY, "First Command",
      [](Client *, uint8_t *buffer, size_t *len) {
        *len = 4;
        std::fill_n(buffer, 4, 0x42);
        return TeslaBLE_Status_E_OK;
      },
      [&](bool) { first_callback_called = true; });

  vehicle_->loop();
  auto writes = mock_ble_->get_written_data();
  ASSERT_GE(writes.size(), 1);
  mock_ble_->clear_written_data();

  auto no_hmac_resp = with_request_uuid(make_session_info_no_hmac_tag(UniversalMessage_Domain_DOMAIN_VEHICLE_SECURITY),
                                        extract_request_uuid(writes.back()));
  ASSERT_FALSE(no_hmac_resp.empty());
  vehicle_->on_rx_data(no_hmac_resp);
  vehicle_->loop();
  ASSERT_TRUE(first_callback_called) << "First command should fail";

  TeslaBLE::TestHelpers::send_command_bool(
      *vehicle_, UniversalMessage_Domain_DOMAIN_VEHICLE_SECURITY, "Second Command",
      [](Client *, uint8_t *buffer, size_t *len) {
        *len = 4;
        std::fill_n(buffer, 4, 0x42);
        return TeslaBLE_Status_E_OK;
      },
      nullptr);

  vehicle_->loop();
  writes = mock_ble_->get_written_data();
  ASSERT_GE(writes.size(), 1) << "Second command should send a new session info request";
  size_t second_uuid_len = 0;
  auto second_uuid = extract_request_uuid(writes.back(), &second_uuid_len);
  ASSERT_EQ(second_uuid_len, 16);

  auto valid_session = make_vcsec_session_info_with_valid_hmac(second_uuid.data(), second_uuid_len);
  ASSERT_FALSE(valid_session.empty());
  mock_ble_->clear_written_data();
  vehicle_->on_rx_data(valid_session);
  vehicle_->loop();

  auto writes_after = mock_ble_->get_written_data();
  ASSERT_GE(writes_after.size(), 1) << "Second command should be sent after valid auth";
}

TEST_F(VehicleTest, PairingBypassesAuthEvenWhenVcsecAuthIsFailing) {
  vehicle_->set_connected(true);

  bool poll_failed = false;
  TeslaBLE::TestHelpers::send_command_bool(
      *vehicle_, UniversalMessage_Domain_DOMAIN_VEHICLE_SECURITY, "VCSEC Poll",
      [](Client *client, uint8_t *buff, size_t *len) {
        return client->build_vcsec_information_request_message(
            VCSEC_InformationRequestType_INFORMATION_REQUEST_TYPE_GET_STATUS, buff, len);
      },
      [&](bool success) { poll_failed = !success; });

  vehicle_->loop();
  const auto auth_uuid = extract_request_uuid(mock_ble_->get_written_data().back());
  mock_ble_->clear_written_data();

  auto no_hmac_resp =
      with_request_uuid(make_session_info_no_hmac_tag(UniversalMessage_Domain_DOMAIN_VEHICLE_SECURITY), auth_uuid);
  ASSERT_FALSE(no_hmac_resp.empty());
  vehicle_->on_rx_data(no_hmac_resp);
  vehicle_->loop();
  ASSERT_TRUE(poll_failed) << "VCSEC poll should fail due to missing HMAC tag";

  vehicle_->pair();

  vehicle_->loop();
  vehicle_->loop();

  const auto &writes = mock_ble_->get_written_data();
  ASSERT_EQ(writes.size(), 1U) << "Pairing should send one direct whitelist request without any session auth handshake";
  VCSEC_SignatureType signature_type = VCSEC_SignatureType_SIGNATURE_TYPE_NONE;
  ASSERT_TRUE(parse_whitelist_message(writes.front(), nullptr, nullptr, &signature_type));
  EXPECT_EQ(signature_type, VCSEC_SignatureType_SIGNATURE_TYPE_PRESENT_KEY);
}

// ============================================================================
// Wake Policy Regression Tests (4.1)
// ============================================================================

TEST_F(VehicleTest, NoWakeSkipSkipsWhenVehicleAsleep) {
  vehicle_->set_connected(true);
  vehicle_->set_sleep_state(TeslaBLE::SleepState::ASLEEP);

  bool callback_called = false;
  bool callback_success = false;

  TeslaBLE::TestHelpers::send_command_bool(
      *vehicle_, UniversalMessage_Domain_DOMAIN_INFOTAINMENT, "NoWakeSkip Poll",
      [](Client *client, uint8_t *buff, size_t *len) {
        return client->build_car_server_get_vehicle_data_message(buff, len,
                                                                 CarServer_GetVehicleData_getChargeState_tag);
      },
      [&](bool success) {
        callback_called = true;
        callback_success = success;
      },
      TeslaBLE::WakePolicy::NO_WAKE_SKIP);

  vehicle_->loop();

  ASSERT_TRUE(callback_called) << "NoWakeSkip should invoke callback immediately";
  ASSERT_TRUE(callback_success) << "NoWakeSkip should report compatible_success for skipped";
  auto writes = mock_ble_->get_written_data();
  EXPECT_EQ(writes.size(), 0) << "NoWakeSkip should not send BLE data when asleep";
}

TEST_F(VehicleTest, NoWakeFailWhenVehicleAsleep) {
  vehicle_->set_connected(true);
  vehicle_->set_sleep_state(TeslaBLE::SleepState::ASLEEP);

  bool callback_called = false;
  bool callback_success = true;

  TeslaBLE::TestHelpers::send_command_bool(
      *vehicle_, UniversalMessage_Domain_DOMAIN_INFOTAINMENT, "NoWakeFail Poll",
      [](Client *client, uint8_t *buff, size_t *len) {
        return client->build_car_server_get_vehicle_data_message(buff, len,
                                                                 CarServer_GetVehicleData_getChargeState_tag);
      },
      [&](bool success) {
        callback_called = true;
        callback_success = success;
      },
      TeslaBLE::WakePolicy::NO_WAKE_FAIL);

  vehicle_->loop();

  ASSERT_TRUE(callback_called) << "NoWakeFail should invoke callback immediately";
  ASSERT_FALSE(callback_success) << "NoWakeFail should report failure for asleep vehicle";
  auto writes = mock_ble_->get_written_data();
  EXPECT_EQ(writes.size(), 0) << "NoWakeFail should not send BLE data when asleep";
}

TEST_F(VehicleTest, WakeIfNeededProceedsWhenAwake) {
  vehicle_->set_connected(true);
  vehicle_->set_sleep_state(TeslaBLE::SleepState::AWAKE);

  TeslaBLE::TestHelpers::send_command_bool(
      *vehicle_, UniversalMessage_Domain_DOMAIN_INFOTAINMENT, "WakeIfNeeded Poll",
      [](Client *client, uint8_t *buff, size_t *len) {
        return client->build_car_server_get_vehicle_data_message(buff, len,
                                                                 CarServer_GetVehicleData_getChargeState_tag);
      },
      nullptr, TeslaBLE::WakePolicy::WAKE_IF_NEEDED);

  vehicle_->loop();

  auto writes = mock_ble_->get_written_data();
  ASSERT_GE(writes.size(), 1) << "WakeIfNeeded with awake vehicle should start auth";
}

TEST_F(VehicleTest, WakeIfNeededTriggersWakeWhenAsleep) {
  vehicle_->set_connected(true);
  vehicle_->set_sleep_state(TeslaBLE::SleepState::ASLEEP);

  TeslaBLE::TestHelpers::send_command_bool(
      *vehicle_, UniversalMessage_Domain_DOMAIN_INFOTAINMENT, "WakeIfNeeded Asleep",
      [](Client *client, uint8_t *buff, size_t *len) {
        return client->build_car_server_get_vehicle_data_message(buff, len,
                                                                 CarServer_GetVehicleData_getChargeState_tag);
      },
      nullptr, TeslaBLE::WakePolicy::WAKE_IF_NEEDED);

  vehicle_->loop();

  auto writes = mock_ble_->get_written_data();
  ASSERT_GE(writes.size(), 1) << "WakeIfNeeded with asleep vehicle should send VCSEC auth before wake";
}

TEST_F(VehicleTest, WakePolicyRichOutcomeCallbackDistinguishesSkipped) {
  vehicle_->set_connected(true);
  vehicle_->set_sleep_state(TeslaBLE::SleepState::ASLEEP);

  bool callback_called = false;
  TeslaBLE::OperationOutcome captured_outcome = TeslaBLE::OperationOutcome::FAILED;
  TeslaBLE::OperationTerminalReason captured_reason = TeslaBLE::OperationTerminalReason::NONE;

  vehicle_->send_command_result(
      UniversalMessage_Domain_DOMAIN_INFOTAINMENT, "Result Poll",
      [](Client *client, uint8_t *buff, size_t *len) {
        return client->build_car_server_get_vehicle_data_message(buff, len,
                                                                 CarServer_GetVehicleData_getChargeState_tag);
      },
      [&](TeslaBLE::OperationResult result) {
        callback_called = true;
        captured_outcome = result.outcome();
        captured_reason = result.reason();
      },
      TeslaBLE::WakePolicy::NO_WAKE_SKIP);

  vehicle_->loop();

  ASSERT_TRUE(callback_called) << "Rich callback should be invoked";
  EXPECT_EQ(captured_outcome, TeslaBLE::OperationOutcome::SKIPPED);
  EXPECT_EQ(captured_reason, TeslaBLE::OperationTerminalReason::VEHICLE_ASLEEP);
}

TEST_F(VehicleTest, WakePolicyRichOutcomeCallbackDistinguishesFailed) {
  vehicle_->set_connected(true);
  vehicle_->set_sleep_state(TeslaBLE::SleepState::ASLEEP);

  bool callback_called = false;
  TeslaBLE::OperationOutcome captured_outcome = TeslaBLE::OperationOutcome::SUCCESS;

  vehicle_->send_command_result(
      UniversalMessage_Domain_DOMAIN_INFOTAINMENT, "Fail Poll",
      [](Client *client, uint8_t *buff, size_t *len) {
        return client->build_car_server_get_vehicle_data_message(buff, len,
                                                                 CarServer_GetVehicleData_getChargeState_tag);
      },
      [&](TeslaBLE::OperationResult result) {
        callback_called = true;
        captured_outcome = result.outcome();
      },
      TeslaBLE::WakePolicy::NO_WAKE_FAIL);

  vehicle_->loop();

  ASSERT_TRUE(callback_called) << "Rich callback should be invoked";
  EXPECT_EQ(captured_outcome, TeslaBLE::OperationOutcome::FAILED);
}

// ============================================================================
// Step-Specific Timeout Regression Tests (4.2)
// ============================================================================

TEST_F(VehicleTest, WakePhaseTimeoutDoesNotConsumeFinalResponseBudget) {
  vehicle_->set_connected(true);

  TeslaBLE::TestHelpers::send_command_bool(
      *vehicle_, UniversalMessage_Domain_DOMAIN_INFOTAINMENT, "Post-Wake Poll",
      [](Client *client, uint8_t *buff, size_t *len) {
        return client->build_car_server_get_vehicle_data_message(buff, len,
                                                                 CarServer_GetVehicleData_getChargeState_tag);
      },
      nullptr, true);

  vehicle_->loop();

  // Establish VCSEC session
  auto writes = mock_ble_->get_written_data();
  ASSERT_GE(writes.size(), 1);
  size_t vcsec_uuid_len = 0;
  auto vcsec_uuid = extract_request_uuid(writes.front(), &vcsec_uuid_len);
  ASSERT_EQ(vcsec_uuid_len, vcsec_uuid.size());
  auto vcsec_session = make_vcsec_session_info_with_valid_hmac(vcsec_uuid.data(), vcsec_uuid_len);
  ASSERT_FALSE(vcsec_session.empty());
  vehicle_->on_rx_data(vcsec_session);
  vehicle_->loop();

  // At this point, sleep state is Unknown and WakeIfNeeded initiates wake.
  // Simulate the wake phase timing out without a response.
  auto &command_queue = vehicle_->get_command_queue_for_testing();
  ASSERT_FALSE(command_queue.empty());
  auto command = command_queue.front();
  ASSERT_NE(command, nullptr);

  // Command should be in AUTH_RESPONSE_WAITING for the wake phase
  EXPECT_EQ(command->state, TeslaBLE::CommandState::AUTH_RESPONSE_WAITING);
  EXPECT_EQ(command->phase, TeslaBLE::OperationPhase::ENSURING_AWAKE);

  // Advance time to exhaust wake-phase timeout but leave total command budget untouched.
  // Wake timeout is measured from last_tx_at (when wake command was actually sent).
  command->last_tx_at =
      std::chrono::steady_clock::now() - TeslaBLE::Vehicle::AUTH_RESPONSE_TIMEOUT - std::chrono::seconds(1);
  mock_ble_->clear_written_data();
  vehicle_->loop();

  // Wake timeout should trigger retry (state back to IDLE), not command failure
  EXPECT_EQ(command->state, TeslaBLE::CommandState::IDLE) << "Wake timeout should trigger retry, not command failure";
  ASSERT_FALSE(command_queue.empty()) << "Command should remain in queue after retry (not finalized)";
}

TEST_F(VehicleTest, AuthPhaseTimeoutIndependentFromFinalResponseTimeout) {
  vehicle_->set_connected(true);
  vehicle_->set_sleep_state(TeslaBLE::SleepState::AWAKE);

  TeslaBLE::TestHelpers::send_command_bool(
      *vehicle_, UniversalMessage_Domain_DOMAIN_INFOTAINMENT, "Auth Timeout Poll",
      [](Client *client, uint8_t *buff, size_t *len) {
        return client->build_car_server_get_vehicle_data_message(buff, len,
                                                                 CarServer_GetVehicleData_getChargeState_tag);
      },
      nullptr, true);

  vehicle_->loop();

  // Auth request should be sent
  auto writes = mock_ble_->get_written_data();
  ASSERT_GE(writes.size(), 1);
  mock_ble_->clear_written_data();

  auto &command_queue = vehicle_->get_command_queue_for_testing();
  ASSERT_FALSE(command_queue.empty());
  auto command = command_queue.front();

  EXPECT_EQ(command->phase, TeslaBLE::OperationPhase::ENSURING_VCSEC_SESSION);

  // Advance time past auth timeout
  command->phase_started_at =
      std::chrono::steady_clock::now() - TeslaBLE::Vehicle::AUTH_RESPONSE_TIMEOUT - std::chrono::seconds(1);
  vehicle_->loop();

  // Auth timeout should trigger retry, not final command failure
  ASSERT_FALSE(command_queue.empty()) << "Command should remain in queue after auth retry";
  EXPECT_NE(command->state, TeslaBLE::CommandState::FAILED) << "Auth phase timeout should retry, not fail the command";
}

// ============================================================================
// Wrapper Outcome Distinction Tests (4.3)
// ============================================================================

TEST_F(VehicleTest, WrapperCanObserveSkippedOutcomeWithoutInspectingInternals) {
  vehicle_->set_connected(true);
  vehicle_->set_sleep_state(TeslaBLE::SleepState::ASLEEP);

  TeslaBLE::OperationOutcome outcome = TeslaBLE::OperationOutcome::FAILED;
  TeslaBLE::OperationTerminalReason reason = TeslaBLE::OperationTerminalReason::NONE;
  const TeslaBLE::CommandError *err = nullptr;

  vehicle_->send_command_result(
      UniversalMessage_Domain_DOMAIN_INFOTAINMENT, "Wrapper Poll",
      [](Client *client, uint8_t *buff, size_t *len) {
        return client->build_car_server_get_vehicle_data_message(buff, len,
                                                                 CarServer_GetVehicleData_getChargeState_tag);
      },
      [&](TeslaBLE::OperationResult result) {
        outcome = result.outcome();
        reason = result.reason();
        err = result.error();
      },
      TeslaBLE::WakePolicy::NO_WAKE_SKIP);

  vehicle_->loop();

  EXPECT_EQ(outcome, TeslaBLE::OperationOutcome::SKIPPED);
  EXPECT_EQ(reason, TeslaBLE::OperationTerminalReason::VEHICLE_ASLEEP);
  EXPECT_EQ(err, nullptr) << "Skipped operations should not carry an error";
}

TEST_F(VehicleTest, WrapperCanObservePhaseTransitions) {
  vehicle_->set_connected(true);
  vehicle_->set_sleep_state(TeslaBLE::SleepState::AWAKE);

  std::vector<TeslaBLE::OperationPhase> phases;
  TeslaBLE::OperationOutcome outcome = TeslaBLE::OperationOutcome::FAILED;

  vehicle_->send_command_result(
      UniversalMessage_Domain_DOMAIN_INFOTAINMENT, "Phase Observed Poll",
      [](Client *client, uint8_t *buff, size_t *len) {
        return client->build_car_server_get_vehicle_data_message(buff, len,
                                                                 CarServer_GetVehicleData_getChargeState_tag);
      },
      [&](TeslaBLE::OperationResult result) { outcome = result.outcome(); }, TeslaBLE::WakePolicy::WAKE_IF_NEEDED,
      [&](TeslaBLE::OperationPhase phase) { phases.push_back(phase); });

  vehicle_->loop();

  ASSERT_GE(phases.size(), 1) << "Phase callback should fire at least once";
  EXPECT_EQ(phases.front(), TeslaBLE::OperationPhase::QUEUED) << "First phase should be Queued";

  auto writes = mock_ble_->get_written_data();
  ASSERT_GE(writes.size(), 1);
  size_t vcsec_uuid_len = 0;
  auto vcsec_uuid = extract_request_uuid(writes.front(), &vcsec_uuid_len);
  ASSERT_EQ(vcsec_uuid_len, vcsec_uuid.size());
  auto vcsec_session = make_vcsec_session_info_with_valid_hmac(vcsec_uuid.data(), vcsec_uuid_len);
  ASSERT_FALSE(vcsec_session.empty());
  vehicle_->on_rx_data(vcsec_session);
  vehicle_->loop();

  ASSERT_GE(phases.size(), 2) << "Should see Queued → EnsuringVcsecSession → EnsuringInfotainmentSession phases";
  EXPECT_EQ(phases[1], TeslaBLE::OperationPhase::ENSURING_VCSEC_SESSION);
}

// ============================================================================
// Internal Helper Tests (for regression testing specific fixes)
// These tests verify internal invariants that prevent data corruption.
// ============================================================================

class VehicleInternalTest : public ::testing::Test {
 protected:
  void SetUp() override {
    mock_ble_ = std::make_shared<MockBleAdapter>();
    mock_storage_ = std::make_shared<MockStorageAdapter>();

    size_t key_length = 0;
    while (CLIENT_PRIVATE_KEY_PEM[key_length] != '\0')
      ++key_length;
    std::vector<uint8_t> key(reinterpret_cast<const uint8_t *>(CLIENT_PRIVATE_KEY_PEM),
                             reinterpret_cast<const uint8_t *>(CLIENT_PRIVATE_KEY_PEM) + key_length + 1);
    mock_storage_->set_data("private_key", key);

    vehicle_ = std::make_shared<Vehicle>(mock_ble_, mock_storage_);
    vehicle_->set_vin(TEST_VIN);
    vehicle_->set_connected(true);
    vehicle_->set_awake(true);
  }

  std::shared_ptr<MockBleAdapter> mock_ble_;
  std::shared_ptr<MockStorageAdapter> mock_storage_;
  std::shared_ptr<Vehicle> vehicle_;
};

TEST_F(VehicleInternalTest, ExpectedLengthIncludesHeader) {
  std::vector<uint8_t> data = {0x00, 0x0A};
  vehicle_->rx_buffer_for_testing() = data;

  EXPECT_EQ(vehicle_->get_expected_message_length(), 12);
}

TEST_F(VehicleInternalTest, CommandCompletesAfterTimeoutWithPartialData) {
  bool completed = false;
  bool success = false;
  TeslaBLE::TestHelpers::send_command_bool(
      *vehicle_, UniversalMessage_Domain_DOMAIN_INFOTAINMENT, "Test Command",
      [](Client *client, uint8_t *buff, size_t *len) {
        return client->build_car_server_get_vehicle_data_message(buff, len,
                                                                 CarServer_GetVehicleData_getChargeState_tag);
      },
      [&](bool ok) {
        completed = true;
        success = ok;
      },
      true);

  vehicle_->loop();
  auto writes = mock_ble_->get_written_data();
  ASSERT_GE(writes.size(), 1);
  size_t uuid_len = 0;
  auto uuid = extract_request_uuid(writes.front(), &uuid_len);
  ASSERT_EQ(uuid_len, uuid.size());

  vehicle_->on_rx_data(make_vcsec_session_info_with_valid_hmac(uuid.data(), uuid_len));
  vehicle_->loop();

  writes = mock_ble_->get_written_data();
  ASSERT_GE(writes.size(), 2);
  uuid = extract_request_uuid(writes.back(), &uuid_len);
  ASSERT_EQ(uuid_len, uuid.size());
  vehicle_->on_rx_data(make_infotainment_session_info_with_valid_hmac(uuid.data(), uuid_len));
  vehicle_->loop();

  auto &cmd_queue = vehicle_->get_command_queue_for_testing();
  ASSERT_FALSE(cmd_queue.empty());
  auto cmd = cmd_queue.front();
  ASSERT_EQ(cmd->state, CommandState::WAITING_FOR_RESPONSE);

  vehicle_->on_rx_data({0xFF});
  ASSERT_FALSE(vehicle_->rx_buffer_for_testing().empty());

  cmd->retry_count = 0;
  cmd->last_tx_at = std::chrono::steady_clock::now() - std::chrono::seconds(5);
  mock_ble_->clear_written_data();
  vehicle_->loop();

  EXPECT_TRUE(vehicle_->rx_buffer_for_testing().empty());
  EXPECT_EQ(cmd->state, CommandState::READY);

  // The retry is delayed by the backoff; once the delay elapses the command is re-sent.
  cmd->next_retry_time = std::chrono::steady_clock::now() - std::chrono::milliseconds(1);

  vehicle_->loop();
  vehicle_->on_rx_data(with_request_uuid(make_plain_infotainment_response(),
                                         extract_request_uuid(mock_ble_->get_written_data().back())));
  vehicle_->loop();

  ASSERT_TRUE(completed);
  ASSERT_TRUE(success);
}

// ============================================================================
// Auth Stall Recovery Regression Tests
// ============================================================================

TEST_F(VehicleTest, QueuedCommandDoesNotExpireBeforeReachingQueueHead) {
  vehicle_->set_connected(true);
  int completion_count = 0;
  auto builder = [](Client *, uint8_t *buffer, size_t *len) {
    *len = 4;
    std::fill_n(buffer, 4, 0x42);
    return TeslaBLE_Status_E_OK;
  };
  TeslaBLE::TestHelpers::send_command_bool(*vehicle_, UniversalMessage_Domain_DOMAIN_VEHICLE_SECURITY, "First command",
                                           builder, nullptr);
  TeslaBLE::TestHelpers::send_command_bool(*vehicle_, UniversalMessage_Domain_DOMAIN_VEHICLE_SECURITY,
                                           "Waiting command", builder, [&](bool) { ++completion_count; });

  auto &queue = vehicle_->get_command_queue_for_testing();
  ASSERT_EQ(queue.size(), 2u);
  auto waiting = queue.back();
  waiting->started_at = std::chrono::steady_clock::now() - Vehicle::AUTH_RESPONSE_TIMEOUT - std::chrono::seconds(1);
  waiting->phase_started_at = waiting->started_at;
  queue.pop();

  vehicle_->loop();

  ASSERT_FALSE(queue.empty());
  EXPECT_EQ(queue.front(), waiting);
  EXPECT_EQ(completion_count, 0);
  EXPECT_EQ(waiting->state, CommandState::AUTH_RESPONSE_WAITING);
  EXPECT_EQ(mock_ble_->get_written_data().size(), 1u);
}

class VehicleAuthRetryTest : public VehicleTest, public ::testing::WithParamInterface<UniversalMessage_Domain> {};

TEST_P(VehicleAuthRetryTest, AuthRetryReceivesFreshStepTimeout) {
  const auto domain = GetParam();
  vehicle_->set_connected(true);
  int completion_count = 0;
  std::unique_ptr<CommandError> captured_error;
  TeslaBLE::TestHelpers::send_command_error_callback(
      *vehicle_, domain, "Auth retry",
      [](Client *, uint8_t *buffer, size_t *len) {
        *len = 4;
        std::fill_n(buffer, 4, 0x42);
        return TeslaBLE_Status_E_OK;
      },
      [&](std::unique_ptr<CommandError> error) {
        ++completion_count;
        captured_error = std::move(error);
      },
      false);
  vehicle_->loop();
  if (domain == UniversalMessage_Domain_DOMAIN_INFOTAINMENT) {
    ASSERT_FALSE(mock_ble_->get_written_data().empty());
    size_t length = 0;
    const auto uuid = extract_request_uuid(mock_ble_->get_written_data().back(), &length);
    ASSERT_EQ(length, uuid.size());
    const auto session = make_vcsec_session_info_with_valid_hmac(uuid.data(), length);
    ASSERT_FALSE(session.empty());
    vehicle_->on_rx_data(session);
    vehicle_->loop();
  }
  auto &queue = vehicle_->get_command_queue_for_testing();
  ASSERT_FALSE(queue.empty());
  auto command = queue.front();
  ASSERT_EQ(command->state, CommandState::AUTH_RESPONSE_WAITING);
  ASSERT_EQ(command->current_auth_domain, domain);
  command->started_at = std::chrono::steady_clock::now() - Vehicle::AUTH_RESPONSE_TIMEOUT - std::chrono::seconds(1);
  command->phase_started_at = command->started_at;
  command->last_tx_at = command->started_at;

  vehicle_->loop();
  ASSERT_FALSE(queue.empty());
  ASSERT_EQ(command->state, CommandState::AUTHENTICATING);
  ASSERT_EQ(command->retry_count, 1);
  mock_ble_->clear_written_data();
  vehicle_->loop();
  ASSERT_FALSE(queue.empty());
  EXPECT_EQ(completion_count, 0);
  EXPECT_TRUE(vehicle_->is_connected());
  EXPECT_EQ(command->state, CommandState::AUTH_RESPONSE_WAITING);
  EXPECT_EQ(command->current_auth_domain, domain);
  EXPECT_EQ(mock_ble_->get_written_data().size(), 1u);

  command->started_at = std::chrono::steady_clock::now() - std::chrono::seconds(400);
  command->last_tx_at = std::chrono::steady_clock::now() - Vehicle::AUTH_RESPONSE_TIMEOUT - std::chrono::seconds(1);
  vehicle_->loop();
  EXPECT_TRUE(queue.empty());
  EXPECT_EQ(completion_count, 1);
  EXPECT_FALSE(vehicle_->is_connected());
  ASSERT_NE(captured_error, nullptr);
  EXPECT_NE(captured_error->message().find("session stale"), std::string::npos);
}

INSTANTIATE_TEST_SUITE_P(AuthDomains, VehicleAuthRetryTest,
                         ::testing::Values(UniversalMessage_Domain_DOMAIN_VEHICLE_SECURITY,
                                           UniversalMessage_Domain_DOMAIN_INFOTAINMENT));

TEST_F(VehicleTest, AuthStallReportsFailureOnceAndDisconnects) {
  vehicle_->set_connected(true);

  int callback_count = 0;
  std::unique_ptr<CommandError> captured_error;

  TeslaBLE::TestHelpers::send_command_error_callback(
      *vehicle_, UniversalMessage_Domain_DOMAIN_VEHICLE_SECURITY, "Stuck Command",
      [](Client *, uint8_t *buffer, size_t *len) {
        *len = 4;
        std::fill_n(buffer, 4, 0x42);
        return TeslaBLE_Status_E_OK;
      },
      [&](std::unique_ptr<CommandError> error) {
        callback_count++;
        captured_error = std::move(error);
      });

  vehicle_->loop();
  auto writes = mock_ble_->get_written_data();
  ASSERT_GE(writes.size(), 1) << "Should send session info request";

  auto &command_queue = vehicle_->get_command_queue_for_testing();
  ASSERT_FALSE(command_queue.empty());
  auto command = command_queue.front();

  // Simulate an auth stall well past every retry threshold.
  command->started_at = std::chrono::steady_clock::now() - std::chrono::seconds(400);
  command->last_tx_at = std::chrono::steady_clock::now() - Vehicle::AUTH_RESPONSE_TIMEOUT - std::chrono::seconds(1);

  vehicle_->loop();

  EXPECT_EQ(callback_count, 1) << "A stalled command must complete exactly once";
  ASSERT_NE(captured_error, nullptr);
  EXPECT_TRUE(captured_error->message().find("session stale") != std::string::npos)
      << "Failure should describe the stale session: " << captured_error->message();
  EXPECT_FALSE(vehicle_->is_connected()) << "Connection should be reset after the auth stall";
  EXPECT_TRUE(command_queue.empty());
}

TEST_F(VehicleTest, AuthTimeoutRaisesRetryLevelBeforeFailing) {
  vehicle_->set_connected(true);

  TeslaBLE::TestHelpers::send_command_bool(
      *vehicle_, UniversalMessage_Domain_DOMAIN_VEHICLE_SECURITY, "Slow Auth Command",
      [](Client *, uint8_t *buffer, size_t *len) {
        *len = 4;
        std::fill_n(buffer, 4, 0x42);
        return TeslaBLE_Status_E_OK;
      },
      nullptr);

  vehicle_->loop();
  ASSERT_GE(mock_ble_->get_written_data().size(), 1);

  auto &command_queue = vehicle_->get_command_queue_for_testing();
  ASSERT_FALSE(command_queue.empty());
  auto command = command_queue.front();
  ASSERT_EQ(command->state, CommandState::AUTH_RESPONSE_WAITING);

  // One prior auth retry and 40s elapsed stays inside the escalated 60s budget.
  command->retry_count = 1;
  command->started_at = std::chrono::steady_clock::now() - std::chrono::seconds(40);
  command->last_tx_at = std::chrono::steady_clock::now() - Vehicle::AUTH_RESPONSE_TIMEOUT - std::chrono::seconds(1);

  vehicle_->loop();

  EXPECT_EQ(command->state, CommandState::AUTHENTICATING) << "Second auth timeout should still retry, not fail";
  EXPECT_TRUE(vehicle_->is_connected());
  EXPECT_FALSE(command_queue.empty());
  EXPECT_EQ(command->retry_count, 2);
}

TEST_F(VehicleTest, RegenerateKeyResetsSessionsAndStoredCredentials) {
  vehicle_->set_connected(true);

  // Establish and persist a VCSEC session.
  vehicle_->vcsec_poll();
  vehicle_->loop();
  auto writes = mock_ble_->get_written_data();
  ASSERT_GE(writes.size(), 1);
  size_t uuid_length = 0;
  auto uuid = extract_request_uuid(writes.front(), &uuid_length);
  ASSERT_EQ(uuid_length, uuid.size());
  vehicle_->on_rx_data(make_vcsec_session_info_with_valid_hmac(uuid.data(), uuid_length));
  vehicle_->loop();
  ASSERT_NE(mock_storage_->get_storage().count("session_vcsec"), 0U)
      << "Session should be persisted while authenticated";
  // Finish the poll so the queue drains before regenerating.
  vehicle_->on_rx_data(with_request_uuid(make_vcsec_vehicle_status_awake_message(),
                                         extract_request_uuid(mock_ble_->get_written_data().back())));
  vehicle_->loop();

  vehicle_->regenerate_key();

  EXPECT_EQ(mock_storage_->get_storage().count("session_vcsec"), 0U)
      << "Regenerating the key must drop stored sessions";
  EXPECT_EQ(mock_storage_->get_storage().count("session_infotainment"), 0U);

  mock_ble_->clear_written_data();
  vehicle_->vcsec_poll();
  vehicle_->loop();
  vehicle_->loop();

  const auto &writes_after = mock_ble_->get_written_data();
  ASSERT_FALSE(writes_after.empty()) << "Next command should start a fresh authentication";
  TeslaBLE::Client parser;
  UniversalMessage_RoutableMessage first_write = UniversalMessage_RoutableMessage_init_default;
  ASSERT_EQ(parser.parse_universal_message(const_cast<pb_byte_t *>(writes_after.front().data() + 2),
                                           writes_after.front().size() - 2, &first_write),
            TeslaBLE_Status_E_OK);
  EXPECT_EQ(first_write.which_payload, UniversalMessage_RoutableMessage_session_info_request_tag)
      << "Sessions derived from the old key must be discarded";
}

// ============================================================================
// High-level action result callback tests
// ============================================================================

TEST_F(VehicleTest, LockActionCallbackReceivesFailureWhenDisconnected) {
  bool called = false;
  TeslaBLE::OperationResult captured = TeslaBLE::OperationResult::success();
  vehicle_->lock([&](TeslaBLE::OperationResult result) {
    called = true;
    captured = std::move(result);
  });

  ASSERT_TRUE(called) << "Callback must fire immediately when disconnected";
  EXPECT_TRUE(captured.is_failure());
  ASSERT_NE(captured.error(), nullptr);
  EXPECT_NE(captured.error()->message().find("Connection lost"), std::string::npos);
}

TEST_F(VehicleTest, WakeActionCallbackReceivesSkippedWhenAwake) {
  vehicle_->set_awake(true);
  bool called = false;
  bool skipped = false;
  vehicle_->wake([&](TeslaBLE::OperationResult result) {
    called = true;
    skipped = result.is_skipped();
  });

  ASSERT_TRUE(called) << "Wake callback must fire even when the wake is skipped";
  EXPECT_TRUE(skipped);
}

TEST_F(VehicleTest, SetChargingAmpsCallbackReceivesBuildFailureForInvalidValue) {
  bool called = false;
  bool failed = false;
  vehicle_->set_charging_amps(-1, [&](TeslaBLE::OperationResult result) {
    called = true;
    failed = result.is_failure();
  });

  ASSERT_TRUE(called);
  EXPECT_TRUE(failed);
}

TEST_F(VehicleTest, SetClimateActionCallbackReceivesSuccessOnAlreadySet) {
  vehicle_->set_connected(true);
  vehicle_->set_sleep_state(TeslaBLE::SleepState::AWAKE);

  TeslaBLE::OperationOutcome outcome = TeslaBLE::OperationOutcome::FAILED;
  vehicle_->set_climate(true, [&](TeslaBLE::OperationResult result) { outcome = result.outcome(); });

  vehicle_->loop();
  auto initial_writes = mock_ble_->get_written_data();
  ASSERT_GE(initial_writes.size(), 1);
  size_t request_uuid_length = 0;
  auto request_uuid = extract_request_uuid(initial_writes.front(), &request_uuid_length);
  ASSERT_EQ(request_uuid_length, request_uuid.size());

  vehicle_->on_rx_data(make_vcsec_session_info_with_valid_hmac(request_uuid.data(), request_uuid_length));
  vehicle_->loop();

  auto info_writes = mock_ble_->get_written_data();
  ASSERT_GE(info_writes.size(), 2);
  auto infotainment_request_uuid = extract_request_uuid(info_writes.back(), &request_uuid_length);
  vehicle_->on_rx_data(
      make_infotainment_session_info_with_valid_hmac(infotainment_request_uuid.data(), request_uuid_length));
  vehicle_->loop();

  vehicle_->on_rx_data(with_request_uuid(make_plain_infotainment_action_error_response("already_set"),
                                         extract_request_uuid(mock_ble_->get_written_data().back())));
  vehicle_->loop();

  EXPECT_EQ(outcome, TeslaBLE::OperationOutcome::SUCCESS);
}

TEST_F(VehicleTest, RegenerateKeyCallbackReceivesSuccess) {
  bool called = false;
  bool success = false;
  vehicle_->regenerate_key([&](TeslaBLE::OperationResult result) {
    called = true;
    success = result.is_success();
  });

  ASSERT_TRUE(called);
  EXPECT_TRUE(success);
  EXPECT_NE(mock_storage_->get_storage().count("private_key"), 0U);
}

// ============================================================================
// Shared host primitives: pending count, pairing state, follow-up polls
// ============================================================================

TEST_F(VehicleTest, PendingCommandCountTracksQueue) {
  EXPECT_EQ(vehicle_->pending_command_count(), 0U);
  vehicle_->set_connected(true);
  vehicle_->lock();
  EXPECT_EQ(vehicle_->pending_command_count(), 1U);
  vehicle_->set_connected(false);  // fails the queued command
  EXPECT_EQ(vehicle_->pending_command_count(), 0U);
}

TEST_F(VehicleTest, HasPrivateKeyReflectsStorage) {
  // The fixture seeds a private key.
  EXPECT_TRUE(vehicle_->has_private_key());

  auto empty_storage = std::make_shared<MockStorageAdapter>();
  auto vehicle_without_key = std::make_shared<Vehicle>(mock_ble_, empty_storage);
  EXPECT_FALSE(vehicle_without_key->has_private_key());
}

TEST_F(VehicleTest, SuccessfulActionSchedulesFollowUpPoll) {
  vehicle_->set_connected(true);
  vehicle_->set_sleep_state(TeslaBLE::SleepState::AWAKE);
  vehicle_->lock();

  vehicle_->loop();
  auto initial_writes = mock_ble_->get_written_data();
  ASSERT_GE(initial_writes.size(), 1);
  size_t request_uuid_length = 0;
  auto request_uuid = extract_request_uuid(initial_writes.front(), &request_uuid_length);
  ASSERT_EQ(request_uuid_length, request_uuid.size());

  vehicle_->on_rx_data(make_vcsec_session_info_with_valid_hmac(request_uuid.data(), request_uuid_length));
  vehicle_->loop();

  // The lock command completes on the next vehicle status; a VCSEC poll must
  // then be queued so hosts get fresh lock state without extra bookkeeping.
  vehicle_->on_rx_data(with_request_uuid(make_vcsec_vehicle_status_awake_message(),
                                         extract_request_uuid(mock_ble_->get_written_data().back())));
  vehicle_->loop();

  const auto &queue = vehicle_->get_command_queue_for_testing();
  EXPECT_TRUE(queue.empty());
  EXPECT_EQ(vehicle_->pending_command_count(), 1U);
  std::this_thread::sleep_for(std::chrono::milliseconds(1600));
  vehicle_->loop();
  ASSERT_FALSE(queue.empty()) << "A follow-up poll should be queued after a successful action";
  EXPECT_EQ(queue.front()->name, "VCSEC Poll");
  EXPECT_EQ(queue.front()->wake_policy, TeslaBLE::WakePolicy::NO_WAKE_SKIP);
}

TEST_F(VehicleTest, ClimateActionSchedulesChargeIndependentFollowUp) {
  vehicle_->set_connected(true);
  vehicle_->set_sleep_state(TeslaBLE::SleepState::AWAKE);
  vehicle_->set_climate(true);
  vehicle_->get_command_queue_for_testing().front()->name = "Start HVAC";

  vehicle_->loop();
  auto initial_writes = mock_ble_->get_written_data();
  ASSERT_GE(initial_writes.size(), 1);
  size_t request_uuid_length = 0;
  auto request_uuid = extract_request_uuid(initial_writes.front(), &request_uuid_length);

  vehicle_->on_rx_data(make_vcsec_session_info_with_valid_hmac(request_uuid.data(), request_uuid_length));
  vehicle_->loop();

  auto info_writes = mock_ble_->get_written_data();
  ASSERT_GE(info_writes.size(), 2);
  auto infotainment_request_uuid = extract_request_uuid(info_writes.back(), &request_uuid_length);
  vehicle_->on_rx_data(
      make_infotainment_session_info_with_valid_hmac(infotainment_request_uuid.data(), request_uuid_length));
  vehicle_->loop();

  vehicle_->on_rx_data(with_request_uuid(make_plain_infotainment_action_error_response("already_set"),
                                         extract_request_uuid(mock_ble_->get_written_data().back())));
  vehicle_->loop();

  const auto &queue = vehicle_->get_command_queue_for_testing();
  EXPECT_TRUE(queue.empty());
  EXPECT_EQ(vehicle_->pending_command_count(), 1U);
  std::this_thread::sleep_for(std::chrono::milliseconds(1600));
  vehicle_->loop();
  ASSERT_FALSE(queue.empty());
  EXPECT_EQ(queue.front()->name, "Climate State Poll");
  EXPECT_EQ(queue.front()->wake_policy, TeslaBLE::WakePolicy::NO_WAKE_SKIP);
}

TEST_F(VehicleTest, PairingWaitsForWhitelistConfirmation) {
  vehicle_->set_connected(true);
  std::vector<TeslaBLE::OperationOutcome> outcomes;
  vehicle_->pair(Keys_Role_ROLE_OWNER, [&](TeslaBLE::OperationResult result) { outcomes.push_back(result.outcome()); });
  vehicle_->get_command_queue_for_testing().front()->name = "Pair vehicle";
  vehicle_->loop();
  vehicle_->loop();
  vehicle_->on_rx_data(make_vcsec_command_status(VCSEC_OperationStatus_E_OPERATIONSTATUS_WAIT));
  vehicle_->on_rx_data(make_vcsec_vehicle_status_awake_message());
  vehicle_->on_rx_data(make_vcsec_command_status(VCSEC_OperationStatus_E_OPERATIONSTATUS_OK));
  vehicle_->loop();
  EXPECT_TRUE(outcomes.empty());
  EXPECT_EQ(vehicle_->pending_command_count(), 1U);
  VCSEC_WhitelistOperation_status whitelist = VCSEC_WhitelistOperation_status_init_default;
  whitelist.operationStatus = VCSEC_OperationStatus_E_OPERATIONSTATUS_WAIT;
  vehicle_->on_rx_data(make_vcsec_command_status(VCSEC_OperationStatus_E_OPERATIONSTATUS_OK, &whitelist));
  vehicle_->loop();
  EXPECT_TRUE(outcomes.empty());
  whitelist.operationStatus = VCSEC_OperationStatus_E_OPERATIONSTATUS_OK;
  vehicle_->on_rx_data(make_vcsec_command_status(VCSEC_OperationStatus_E_OPERATIONSTATUS_OK, &whitelist));
  vehicle_->loop();
  ASSERT_EQ(outcomes.size(), 1U);
  EXPECT_EQ(outcomes.front(), TeslaBLE::OperationOutcome::SUCCESS);
}

TEST_F(VehicleTest, PairingRejectsOuterAndNestedErrors) {
  for (int rejection = 0; rejection < 3; ++rejection) {
    SCOPED_TRACE(rejection);
    vehicle_->set_connected(true);
    int callbacks = 0;
    vehicle_->pair(Keys_Role_ROLE_OWNER, [&](TeslaBLE::OperationResult result) {
      ++callbacks;
      EXPECT_TRUE(result.is_failure());
      ASSERT_NE(result.error(), nullptr);
      EXPECT_EQ(result.error()->outcome(), CommandError::Outcome::DEFINITELY_FAILED);
    });
    vehicle_->loop();
    vehicle_->loop();
    VCSEC_WhitelistOperation_status whitelist = VCSEC_WhitelistOperation_status_init_default;
    if (rejection == 1)
      whitelist.operationStatus = VCSEC_OperationStatus_E_OPERATIONSTATUS_ERROR;
    if (rejection == 2) {
      whitelist.whitelistOperationInformation =
          VCSEC_WhitelistOperation_information_E_WHITELISTOPERATION_INFORMATION_LOCAL_ENTITY_AUTH_FAILED_UI_DENIED;
    }
    vehicle_->on_rx_data(make_vcsec_command_status(
        rejection == 0 ? VCSEC_OperationStatus_E_OPERATIONSTATUS_ERROR : VCSEC_OperationStatus_E_OPERATIONSTATUS_OK,
        &whitelist));
    vehicle_->loop();
    EXPECT_EQ(callbacks, 1);
    EXPECT_EQ(vehicle_->pending_command_count(), 0U);
    vehicle_->set_connected(false);
    EXPECT_EQ(callbacks, 1);
  }
}

TEST_F(VehicleTest, CompletionCanDisconnectWithoutReportingAgain) {
  vehicle_->set_connected(true);
  int callbacks = 0;
  vehicle_->lock([&](TeslaBLE::OperationResult result) {
    ++callbacks;
    EXPECT_TRUE(result.is_success());
    if (result.is_success())
      vehicle_->set_connected(false);
    vehicle_->loop();
  });
  vehicle_->loop();
  const auto writes = mock_ble_->get_written_data();
  vehicle_->on_rx_data(make_vcsec_vehicle_status_awake_message());
  vehicle_->on_rx_data(make_vcsec_command_status(VCSEC_OperationStatus_E_OPERATIONSTATUS_OK));
  vehicle_->loop();
  EXPECT_EQ(callbacks, 0);
  EXPECT_EQ(mock_ble_->get_written_data().size(), writes.size());
  size_t length = 0;
  auto uuid = extract_request_uuid(writes.front(), &length);
  vehicle_->on_rx_data(make_vcsec_session_info_with_valid_hmac(uuid.data(), length));
  vehicle_->loop();
  vehicle_->on_rx_data(with_request_uuid(make_vcsec_vehicle_status_awake_message(),
                                         extract_request_uuid(mock_ble_->get_written_data().back())));
  vehicle_->loop();
  EXPECT_EQ(callbacks, 1);
  EXPECT_EQ(vehicle_->pending_command_count(), 0U);
  EXPECT_FALSE(vehicle_->is_connected());
}

TEST_F(VehicleTest, DisconnectCallbacksCanDisconnectAndReconnect) {
  vehicle_->set_connected(true);
  int first = 0;
  int second = 0;
  vehicle_->lock([&](TeslaBLE::OperationResult result) {
    ++first;
    EXPECT_TRUE(result.is_failure());
    if (first == 1) {
      vehicle_->set_connected(false);
      vehicle_->set_connected(true);
      vehicle_->vcsec_poll();
    }
  });
  vehicle_->unlock([&](TeslaBLE::OperationResult result) {
    ++second;
    EXPECT_TRUE(result.is_failure());
  });
  vehicle_->set_connected(false);
  EXPECT_EQ(first, 1);
  EXPECT_EQ(second, 1);
  EXPECT_TRUE(vehicle_->is_connected());
  EXPECT_EQ(vehicle_->pending_command_count(), 1U);
}

TEST_F(VehicleTest, PhaseCallbacksCanCancelWithoutSendingOrCompletingTwice) {
  for (auto cancel_phase : {TeslaBLE::OperationPhase::QUEUED, TeslaBLE::OperationPhase::ENSURING_VCSEC_SESSION,
                            TeslaBLE::OperationPhase::SENDING_REQUEST, TeslaBLE::OperationPhase::TERMINAL}) {
    SCOPED_TRACE(static_cast<int>(cancel_phase));
    vehicle_->set_connected(true);
    mock_ble_->clear_written_data();
    int callbacks = 0;
    bool cancelled = false;
    vehicle_->send_command_result(
        cancel_phase == TeslaBLE::OperationPhase::ENSURING_VCSEC_SESSION
            ? UniversalMessage_Domain_DOMAIN_VEHICLE_SECURITY
            : UniversalMessage_Domain_DOMAIN_BROADCAST,
        "Reentrant", [](Client *, uint8_t *, size_t *) { return -1; },
        [&](TeslaBLE::OperationResult result) {
          ++callbacks;
          EXPECT_TRUE(result.is_failure());
        },
        TeslaBLE::WakePolicy::NO_WAKE_SKIP,
        [&](TeslaBLE::OperationPhase phase) {
          if (phase == cancel_phase) {
            cancelled = true;
            vehicle_->set_connected(false);
          }
          vehicle_->loop();
        });
    vehicle_->loop();
    vehicle_->loop();
    EXPECT_EQ(callbacks, 1);
    EXPECT_TRUE(cancelled);
    EXPECT_EQ(vehicle_->pending_command_count(), 0U);
    EXPECT_TRUE(mock_ble_->get_written_data().empty());
  }
}

TEST_F(VehicleTest, FollowUpPollsCoalesceAndClearOnDisconnect) {
  vehicle_->set_connected(true);
  VCSEC_WhitelistOperation_status whitelist = VCSEC_WhitelistOperation_status_init_default;
  for (int i = 0; i < 2; ++i) {
    // Identical status bytes are legitimate for separate requests; real
    // requests are spaced well beyond the duplicate-notification window.
    std::this_thread::sleep_for(std::chrono::milliseconds(60));
    vehicle_->pair();
    vehicle_->loop();
    vehicle_->loop();
    vehicle_->on_rx_data(make_vcsec_command_status(VCSEC_OperationStatus_E_OPERATIONSTATUS_OK, &whitelist));
    vehicle_->loop();
    EXPECT_TRUE(vehicle_->get_command_queue_for_testing().empty());
    EXPECT_EQ(vehicle_->pending_command_count(), 1U);
  }
  vehicle_->set_connected(false);
  vehicle_->set_connected(true);
  std::this_thread::sleep_for(std::chrono::milliseconds(1600));
  mock_ble_->clear_written_data();
  vehicle_->loop();
  EXPECT_EQ(vehicle_->pending_command_count(), 0U);
  EXPECT_TRUE(mock_ble_->get_written_data().empty());
}

TEST_F(VehicleTest, FullQueueRetainsDeferredFollowUpUntilSpaceIsAvailable) {
  vehicle_->set_connected(true);
  vehicle_->pair(Keys_Role_ROLE_OWNER, [&](TeslaBLE::OperationResult result) {
    EXPECT_TRUE(result.is_success());
    for (size_t i = 0; i < Vehicle::MAX_COMMAND_QUEUE_SIZE; ++i)
      vehicle_->vcsec_poll();
  });
  vehicle_->loop();
  vehicle_->loop();
  VCSEC_WhitelistOperation_status whitelist = VCSEC_WhitelistOperation_status_init_default;
  vehicle_->on_rx_data(make_vcsec_command_status(VCSEC_OperationStatus_E_OPERATIONSTATUS_OK, &whitelist));
  vehicle_->loop();
  std::this_thread::sleep_for(std::chrono::milliseconds(1600));
  vehicle_->loop();
  EXPECT_EQ(vehicle_->pending_command_count(), Vehicle::MAX_COMMAND_QUEUE_SIZE + 1);
  auto writes = mock_ble_->get_written_data();
  size_t length = 0;
  auto uuid = extract_request_uuid(writes.back(), &length);
  ASSERT_EQ(length, uuid.size());
  vehicle_->on_rx_data(make_vcsec_session_info_with_valid_hmac(uuid.data(), length));
  vehicle_->loop();
  vehicle_->on_rx_data(with_request_uuid(make_vcsec_vehicle_status_awake_message(),
                                         extract_request_uuid(mock_ble_->get_written_data().back())));
  vehicle_->loop();
  EXPECT_EQ(vehicle_->pending_command_count(), Vehicle::MAX_COMMAND_QUEUE_SIZE);
  EXPECT_EQ(vehicle_->get_command_queue_for_testing().size(), Vehicle::MAX_COMMAND_QUEUE_SIZE);
  EXPECT_EQ(vehicle_->get_command_queue_for_testing().back()->wake_policy, TeslaBLE::WakePolicy::NO_WAKE_SKIP);
}

TEST_F(VehicleTest, VcsecPollCallbackReportsCompletion) {
  vehicle_->set_connected(true);
  int callbacks = 0;
  vehicle_->vcsec_poll(TeslaBLE::WakePolicy::NO_WAKE_SKIP, [&](TeslaBLE::OperationResult result) {
    ++callbacks;
    EXPECT_TRUE(result.is_success());
  });
  vehicle_->loop();
  const auto writes = mock_ble_->get_written_data();
  size_t length = 0;
  auto uuid = extract_request_uuid(writes.front(), &length);
  vehicle_->on_rx_data(make_vcsec_session_info_with_valid_hmac(uuid.data(), length));
  vehicle_->loop();
  vehicle_->on_rx_data(with_request_uuid(make_vcsec_vehicle_status_awake_message(),
                                         extract_request_uuid(mock_ble_->get_written_data().back())));
  vehicle_->loop();
  EXPECT_EQ(callbacks, 1);
  EXPECT_EQ(vehicle_->pending_command_count(), 0U);
}

namespace {

void complete_infotainment_handshake(Vehicle &vehicle, MockBleAdapter &ble) {
  auto writes = ble.get_written_data();
  size_t vcsec_uuid_length = 0;
  auto vcsec_uuid = extract_request_uuid(writes.front(), &vcsec_uuid_length);
  vehicle.on_rx_data(make_vcsec_session_info_with_valid_hmac(vcsec_uuid.data(), vcsec_uuid_length));
  vehicle.loop();
  writes = ble.get_written_data();
  size_t info_uuid_length = 0;
  auto info_uuid = extract_request_uuid(writes.back(), &info_uuid_length);
  vehicle.on_rx_data(make_infotainment_session_info_with_valid_hmac(info_uuid.data(), info_uuid_length));
  vehicle.loop();  // session in: READY
  vehicle.loop();  // request sent
}

std::vector<uint8_t> make_signed_status_fault(UniversalMessage_MessageFault_E fault) {
  UniversalMessage_RoutableMessage message = UniversalMessage_RoutableMessage_init_default;
  message.has_signedMessageStatus = true;
  message.signedMessageStatus.operation_status = UniversalMessage_OperationStatus_E_OPERATIONSTATUS_ERROR;
  message.signedMessageStatus.signed_message_fault = fault;
  return frame_universal_message(message);
}

}  // namespace

TEST_F(VehicleTest, ResponseTooLargeFaultFailsCommandWithoutIdenticalResend) {
  vehicle_->set_connected(true);
  vehicle_->set_sleep_state(TeslaBLE::SleepState::AWAKE);
  std::unique_ptr<CommandError> error;
  int completions = 0;
  vehicle_->send_command_result(
      UniversalMessage_Domain_DOMAIN_INFOTAINMENT, "Drive State Poll",
      [](Client *client, uint8_t *buff, size_t *len) {
        return client->build_car_server_get_vehicle_data_message(buff, len, CarServer_GetVehicleData_getDriveState_tag);
      },
      [&](TeslaBLE::OperationResult result) {
        ++completions;
        error = result.release_error();
      });
  vehicle_->loop();
  complete_infotainment_handshake(*vehicle_, *mock_ble_);

  auto &command_queue = vehicle_->get_command_queue_for_testing();
  ASSERT_FALSE(command_queue.empty());
  auto command = command_queue.front();
  ASSERT_EQ(command->state, CommandState::WAITING_FOR_RESPONSE);
  const size_t writes_before_fault = mock_ble_->get_written_data().size();

  // The fault omits the request UUID, which the car may do for MTU faults.
  vehicle_->on_rx_data(
      make_signed_status_fault(UniversalMessage_MessageFault_E_MESSAGEFAULT_ERROR_RESPONSE_MTU_EXCEEDED));
  vehicle_->loop();

  EXPECT_EQ(completions, 1) << "The fault answers the request; the command must fail at the fault";
  EXPECT_NE(error, nullptr) << "the fault must fail the command";
  if (error) {
    EXPECT_NE(error->message().find("MTU"), std::string::npos) << error->message();
    EXPECT_TRUE(error->may_have_succeeded()) << "The car received the request and may have acted on it";
  }
  EXPECT_TRUE(command_queue.empty());

  // Field behaviour: the identical request went out again on every timeout.
  for (int i = 0; i < 6; ++i) {
    command->last_tx_at = std::chrono::steady_clock::now() - std::chrono::seconds(2);
    vehicle_->loop();
    command->next_retry_time = std::chrono::steady_clock::now() - std::chrono::milliseconds(1);
    vehicle_->loop();
  }
  EXPECT_EQ(mock_ble_->get_written_data().size(), writes_before_fault) << "No resend after the fault";
  EXPECT_EQ(completions, 1);
}

TEST_F(VehicleTest, ResponseTooLargeFaultEchoingRequestUuidFailsWithMtuError) {
  vehicle_->set_connected(true);
  vehicle_->set_sleep_state(TeslaBLE::SleepState::AWAKE);
  std::unique_ptr<CommandError> error;
  int completions = 0;
  vehicle_->send_command_result(
      UniversalMessage_Domain_DOMAIN_INFOTAINMENT, "Drive State Poll",
      [](Client *client, uint8_t *buff, size_t *len) {
        return client->build_car_server_get_vehicle_data_message(buff, len, CarServer_GetVehicleData_getDriveState_tag);
      },
      [&](TeslaBLE::OperationResult result) {
        ++completions;
        error = result.release_error();
      });
  vehicle_->loop();
  complete_infotainment_handshake(*vehicle_, *mock_ble_);

  size_t length = 0;
  auto uuid = extract_request_uuid(mock_ble_->get_written_data().back(), &length);
  auto fault = with_request_uuid(
      make_signed_status_fault(UniversalMessage_MessageFault_E_MESSAGEFAULT_ERROR_RESPONSE_MTU_EXCEEDED), uuid);
  vehicle_->on_rx_data(fault);
  vehicle_->loop();

  EXPECT_EQ(completions, 1);
  ASSERT_NE(error, nullptr);
  EXPECT_NE(error->message().find("MTU"), std::string::npos) << error->message();
}

TEST_F(VehicleTest, StaleMtuFaultAndUnattributedNonMtuFaultLeaveInFlightCommandAlone) {
  vehicle_->set_connected(true);
  vehicle_->set_sleep_state(TeslaBLE::SleepState::AWAKE);
  int completions = 0;
  vehicle_->send_command_result(
      UniversalMessage_Domain_DOMAIN_INFOTAINMENT, "Drive State Poll",
      [](Client *client, uint8_t *buff, size_t *len) {
        return client->build_car_server_get_vehicle_data_message(buff, len, CarServer_GetVehicleData_getDriveState_tag);
      },
      [&](TeslaBLE::OperationResult) { ++completions; });
  vehicle_->loop();
  complete_infotainment_handshake(*vehicle_, *mock_ble_);

  // A fault that names a different request must not fail the in-flight one.
  std::array<pb_byte_t, 16> other_uuid{};
  other_uuid.fill(0x5A);
  auto stale = with_request_uuid(
      make_signed_status_fault(UniversalMessage_MessageFault_E_MESSAGEFAULT_ERROR_RESPONSE_MTU_EXCEEDED), other_uuid);
  vehicle_->on_rx_data(stale);
  vehicle_->loop();

  // Non-MTU faults without a UUID stay dropped as before.
  vehicle_->on_rx_data(make_signed_status_fault(UniversalMessage_MessageFault_E_MESSAGEFAULT_ERROR_INVALID_COMMAND));
  vehicle_->loop();

  EXPECT_EQ(completions, 0);
  EXPECT_FALSE(vehicle_->get_command_queue_for_testing().empty());
}

std::vector<uint8_t> make_time_expired_fault(UniversalMessage_Domain domain, const std::array<pb_byte_t, 16> &uuid,
                                             bool wrong_route) {
  UniversalMessage_RoutableMessage message = UniversalMessage_RoutableMessage_init_default;
  message.has_from_destination = true;
  message.from_destination.which_sub_destination = UniversalMessage_Destination_domain_tag;
  message.from_destination.sub_destination.domain = domain;
  message.has_signedMessageStatus = true;
  message.signedMessageStatus.operation_status = UniversalMessage_OperationStatus_E_OPERATIONSTATUS_ERROR;
  message.signedMessageStatus.signed_message_fault = UniversalMessage_MessageFault_E_MESSAGEFAULT_ERROR_TIME_EXPIRED;
  message.request_uuid.size = uuid.size();
  std::copy(uuid.begin(), uuid.end(), message.request_uuid.bytes);
  if (wrong_route) {
    message.has_to_destination = true;
    message.to_destination.which_sub_destination = UniversalMessage_Destination_routing_address_tag;
    auto &address = message.to_destination.sub_destination.routing_address;
    address.size = 16;
    std::fill_n(address.bytes, address.size, static_cast<pb_byte_t>(0xA5));
  }
  return frame_universal_message(message);
}

TEST_F(VehicleTest, UnmatchedTimeExpiredResignsOnceThenFails) {
  vehicle_->set_connected(true);
  vehicle_->set_sleep_state(TeslaBLE::SleepState::AWAKE);
  std::unique_ptr<CommandError> error;
  int completions = 0;
  vehicle_->send_command_result(
      UniversalMessage_Domain_DOMAIN_INFOTAINMENT, "Charge State Poll",
      [](Client *client, uint8_t *buff, size_t *len) {
        return client->build_car_server_get_vehicle_data_message(buff, len,
                                                                 CarServer_GetVehicleData_getChargeState_tag);
      },
      [&](TeslaBLE::OperationResult result) {
        ++completions;
        error = result.release_error();
      });
  vehicle_->loop();
  complete_infotainment_handshake(*vehicle_, *mock_ble_);

  auto &command_queue = vehicle_->get_command_queue_for_testing();
  ASSERT_FALSE(command_queue.empty());
  ASSERT_EQ(command_queue.front()->state, CommandState::WAITING_FOR_RESPONSE);
  const auto original = mock_ble_->get_written_data().back();
  const auto writes_before = mock_ble_->get_written_data().size();

  const auto fault =
      make_time_expired_fault(UniversalMessage_Domain_DOMAIN_INFOTAINMENT, extract_request_uuid(original), false);
  // A second copy of the same fault must not consume the one fresh signature.
  vehicle_->on_rx_data(fault);
  vehicle_->on_rx_data(fault);
  vehicle_->loop();

  EXPECT_EQ(completions, 0);
  ASSERT_GT(mock_ble_->get_written_data().size(), writes_before);
  Client parser;
  UniversalMessage_RoutableMessage recovery = UniversalMessage_RoutableMessage_init_default;
  auto recovery_frame = mock_ble_->get_written_data().back();
  ASSERT_EQ(parser.parse_universal_message(recovery_frame.data() + 2, recovery_frame.size() - 2, &recovery),
            TeslaBLE_Status_E_OK);
  EXPECT_EQ(recovery.which_payload, UniversalMessage_RoutableMessage_session_info_request_tag);
  EXPECT_NE(recovery_frame, original);

  size_t length = 0;
  auto uuid = extract_request_uuid(recovery_frame, &length);
  vehicle_->on_rx_data(make_infotainment_session_info_with_valid_hmac(uuid.data(), length));
  vehicle_->loop();
  vehicle_->loop();
  ASSERT_FALSE(command_queue.empty());
  ASSERT_EQ(command_queue.front()->state, CommandState::WAITING_FOR_RESPONSE);
  const auto resigned = mock_ble_->get_written_data().back();
  EXPECT_NE(resigned, original) << "The retry must be a new signature, not the expired ciphertext";
  const auto writes_after_resign = mock_ble_->get_written_data().size();

  vehicle_->on_rx_data(
      make_time_expired_fault(UniversalMessage_Domain_DOMAIN_INFOTAINMENT, extract_request_uuid(resigned), false));
  vehicle_->loop();
  EXPECT_EQ(completions, 1);
  ASSERT_NE(error, nullptr);
  EXPECT_NE(error->message().find("expired"), std::string::npos) << error->message();
  EXPECT_FALSE(error->may_have_succeeded());
  EXPECT_TRUE(command_queue.empty());
  for (int i = 0; i < 6; ++i) {
    vehicle_->loop();
  }
  EXPECT_EQ(mock_ble_->get_written_data().size(), writes_after_resign);
}

TEST_F(VehicleTest, TimeExpiredWithSessionInfoDoesNotReplayExpiredRequest) {
  // Field shape: fault plus session info, operation_status left unset.
  vehicle_->set_connected(true);
  vehicle_->set_sleep_state(TeslaBLE::SleepState::AWAKE);
  std::unique_ptr<CommandError> error;
  int completions = 0;
  vehicle_->send_command_result(
      UniversalMessage_Domain_DOMAIN_INFOTAINMENT, "Flash Lights",
      [](Client *client, uint8_t *buff, size_t *len) {
        return client->build_car_server_vehicle_action_message(
            buff, len, CarServer_VehicleAction_vehicleControlFlashLightsAction_tag, nullptr);
      },
      [&](TeslaBLE::OperationResult result) {
        ++completions;
        error = result.release_error();
      });
  vehicle_->loop();
  complete_infotainment_handshake(*vehicle_, *mock_ble_);
  const auto original = mock_ble_->get_written_data().back();

  Client parser;
  UniversalMessage_RoutableMessage fault = UniversalMessage_RoutableMessage_init_default;
  auto framed = make_error_time_expired_message(UniversalMessage_Domain_DOMAIN_INFOTAINMENT);
  ASSERT_FALSE(framed.empty());
  ASSERT_EQ(parser.parse_universal_message(framed.data() + 2, framed.size() - 2, &fault), TeslaBLE_Status_E_OK);
  fault.signedMessageStatus.operation_status = UniversalMessage_OperationStatus_E_OPERATIONSTATUS_OK;
  const auto command_uuid = extract_request_uuid(original);
  fault.request_uuid.size = command_uuid.size();
  std::copy(command_uuid.begin(), command_uuid.end(), fault.request_uuid.bytes);
  const auto writes_before = mock_ble_->get_written_data().size();
  vehicle_->on_rx_data(frame_universal_message(fault));
  vehicle_->loop();

  EXPECT_EQ(completions, 0);
  ASSERT_GT(mock_ble_->get_written_data().size(), writes_before);
  const auto &recovery_frame = mock_ble_->get_written_data().back();
  EXPECT_NE(recovery_frame, original);
  UniversalMessage_RoutableMessage recovery = UniversalMessage_RoutableMessage_init_default;
  auto recovery_bytes = recovery_frame;
  ASSERT_EQ(parser.parse_universal_message(recovery_bytes.data() + 2, recovery_bytes.size() - 2, &recovery),
            TeslaBLE_Status_E_OK);
  EXPECT_EQ(recovery.which_payload, UniversalMessage_RoutableMessage_session_info_request_tag);

  for (int i = 0; i < 6; ++i) {
    auto command = vehicle_->get_command_queue_for_testing().front();
    command->last_tx_at = std::chrono::steady_clock::now() - std::chrono::seconds(2);
    command->next_retry_time = std::chrono::steady_clock::now() - std::chrono::milliseconds(1);
    vehicle_->loop();
  }
  EXPECT_EQ(completions, 0);
  EXPECT_EQ(mock_ble_->get_written_data().back(), recovery_frame);
}

TEST_F(VehicleTest, TimeExpiredSessionInfoIsAppliedBeforeResigning) {
  // The fault's session info is the new clock. Dropping it and waiting out a
  // fresh handshake is the ~19s hold.
  vehicle_->set_connected(true);
  vehicle_->set_sleep_state(TeslaBLE::SleepState::AWAKE);
  int completions = 0;
  vehicle_->send_command_result(
      UniversalMessage_Domain_DOMAIN_INFOTAINMENT, "Climate State Poll",
      [](Client *client, uint8_t *buff, size_t *len) {
        return client->build_car_server_get_vehicle_data_message(buff, len,
                                                                 CarServer_GetVehicleData_getClimateState_tag);
      },
      [&](TeslaBLE::OperationResult) { ++completions; });
  vehicle_->loop();
  complete_infotainment_handshake(*vehicle_, *mock_ble_);
  const auto original = mock_ble_->get_written_data().back();

  vehicle_->on_rx_data(
      make_time_expired_fault(UniversalMessage_Domain_DOMAIN_INFOTAINMENT, extract_request_uuid(original), false));
  vehicle_->loop();
  const auto session_request = mock_ble_->get_written_data().back();
  EXPECT_NE(session_request, original);
  size_t length = 0;
  auto uuid = extract_request_uuid(session_request, &length);
  auto session = make_infotainment_session_info_with_valid_hmac(uuid.data(), length);
  Client parser;
  UniversalMessage_RoutableMessage message = UniversalMessage_RoutableMessage_init_default;
  ASSERT_EQ(parser.parse_universal_message(session.data() + 2, session.size() - 2, &message), TeslaBLE_Status_E_OK);
  message.has_signedMessageStatus = true;
  message.signedMessageStatus.operation_status = UniversalMessage_OperationStatus_E_OPERATIONSTATUS_ERROR;
  message.signedMessageStatus.signed_message_fault = UniversalMessage_MessageFault_E_MESSAGEFAULT_ERROR_TIME_EXPIRED;
  const auto writes_before = mock_ble_->get_written_data().size();
  vehicle_->on_rx_data(frame_universal_message(message));
  vehicle_->loop();

  EXPECT_EQ(completions, 0);
  ASSERT_GT(mock_ble_->get_written_data().size(), writes_before);
  auto resigned = mock_ble_->get_written_data().back();
  UniversalMessage_RoutableMessage sent = UniversalMessage_RoutableMessage_init_default;
  ASSERT_EQ(parser.parse_universal_message(resigned.data() + 2, resigned.size() - 2, &sent), TeslaBLE_Status_E_OK);
  EXPECT_NE(sent.which_payload, UniversalMessage_RoutableMessage_session_info_request_tag);
  EXPECT_NE(resigned, original);
}

TEST_F(VehicleTest, SlowReplyKeepsTheOriginalSignature) {
  // A reply that has not arrived within expires_at is not ERROR_TIME_EXPIRED.
  // Rebuilding would drop a Drive State transfer or a flash that is still in flight.
  vehicle_->set_connected(true);
  vehicle_->set_sleep_state(TeslaBLE::SleepState::AWAKE);
  int completions = 0;
  vehicle_->send_command_result(
      UniversalMessage_Domain_DOMAIN_INFOTAINMENT, "Drive State Poll",
      [](Client *client, uint8_t *buff, size_t *len) {
        return client->build_car_server_get_vehicle_data_message(buff, len, CarServer_GetVehicleData_getDriveState_tag);
      },
      [&](TeslaBLE::OperationResult) { ++completions; });
  vehicle_->loop();
  complete_infotainment_handshake(*vehicle_, *mock_ble_);
  auto command = vehicle_->get_command_queue_for_testing().front();
  ASSERT_EQ(command->state, CommandState::WAITING_FOR_RESPONSE);
  const auto original = mock_ble_->get_written_data().back();
  const auto writes_before = mock_ble_->get_written_data().size();

  command->last_tx_at = std::chrono::steady_clock::now() - std::chrono::seconds(6);
  vehicle_->on_rx_data({0x00, 0x10});
  vehicle_->loop();
  EXPECT_EQ(mock_ble_->get_written_data().size(), writes_before);
  EXPECT_EQ(completions, 0);
  EXPECT_EQ(command->state, CommandState::WAITING_FOR_RESPONSE);

  command->last_tx_at = std::chrono::steady_clock::now() - std::chrono::seconds(2);
  vehicle_->loop();
  command->next_retry_time = std::chrono::steady_clock::now() - std::chrono::milliseconds(1);
  vehicle_->loop();
  ASSERT_EQ(command->state, CommandState::WAITING_FOR_RESPONSE);
  EXPECT_EQ(mock_ble_->get_written_data().back(), original);
  EXPECT_EQ(completions, 0);
}

TEST_F(VehicleTest, TimeExpiredFromOtherDomainDoesNotCancelLock) {
  vehicle_->set_connected(true);
  int completions = 0;
  vehicle_->lock([&](TeslaBLE::OperationResult result) {
    ++completions;
    EXPECT_TRUE(result.is_success());
  });
  vehicle_->loop();
  size_t length = 0;
  auto auth_uuid = extract_request_uuid(mock_ble_->get_written_data().front(), &length);
  vehicle_->on_rx_data(make_vcsec_session_info_with_valid_hmac(auth_uuid.data(), length));
  vehicle_->loop();
  auto request_uuid = extract_request_uuid(mock_ble_->get_written_data().back(), &length);
  const auto writes_before = mock_ble_->get_written_data().size();

  std::array<pb_byte_t, 16> other_uuid{};
  other_uuid.fill(0x11);
  vehicle_->on_rx_data(make_time_expired_fault(UniversalMessage_Domain_DOMAIN_INFOTAINMENT, other_uuid, false));
  vehicle_->loop();
  EXPECT_EQ(completions, 0);
  ASSERT_FALSE(vehicle_->get_command_queue_for_testing().empty());
  EXPECT_EQ(vehicle_->get_command_queue_for_testing().front()->state, CommandState::WAITING_FOR_RESPONSE);
  EXPECT_EQ(mock_ble_->get_written_data().size(), writes_before);

  const auto response =
      with_request_uuid(make_vcsec_command_status(VCSEC_OperationStatus_E_OPERATIONSTATUS_OK), request_uuid);
  ASSERT_FALSE(response.empty());
  vehicle_->on_rx_data(response);
  vehicle_->on_rx_data(response);
  vehicle_->loop();
  EXPECT_EQ(completions, 1);
  vehicle_->set_connected(false);
}

TEST_F(VehicleTest, MatchingInfotainmentTimeExpiredResignsAndResends) {
  vehicle_->set_connected(true);
  vehicle_->set_sleep_state(TeslaBLE::SleepState::AWAKE);
  int completions = 0;
  vehicle_->send_command_result(
      UniversalMessage_Domain_DOMAIN_INFOTAINMENT, "Charge State Poll",
      [](Client *client, uint8_t *buff, size_t *len) {
        return client->build_car_server_get_vehicle_data_message(buff, len,
                                                                 CarServer_GetVehicleData_getChargeState_tag);
      },
      [&](TeslaBLE::OperationResult) { ++completions; });
  vehicle_->loop();
  complete_infotainment_handshake(*vehicle_, *mock_ble_);

  const auto original = mock_ble_->get_written_data().back();
  const auto writes_before = mock_ble_->get_written_data().size();
  vehicle_->on_rx_data(
      make_time_expired_fault(UniversalMessage_Domain_DOMAIN_INFOTAINMENT, extract_request_uuid(original), false));
  vehicle_->loop();

  EXPECT_EQ(completions, 0);
  ASSERT_GT(mock_ble_->get_written_data().size(), writes_before);
  Client parser;
  UniversalMessage_RoutableMessage recovery = UniversalMessage_RoutableMessage_init_default;
  auto recovery_frame = mock_ble_->get_written_data().back();
  ASSERT_EQ(parser.parse_universal_message(recovery_frame.data() + 2, recovery_frame.size() - 2, &recovery),
            TeslaBLE_Status_E_OK);
  EXPECT_EQ(recovery.which_payload, UniversalMessage_RoutableMessage_session_info_request_tag);

  size_t length = 0;
  auto uuid = extract_request_uuid(recovery_frame, &length);
  vehicle_->on_rx_data(make_infotainment_session_info_with_valid_hmac(uuid.data(), length));
  vehicle_->loop();
  vehicle_->loop();
  ASSERT_FALSE(vehicle_->get_command_queue_for_testing().empty());
  EXPECT_EQ(vehicle_->get_command_queue_for_testing().front()->state, CommandState::WAITING_FOR_RESPONSE);
  EXPECT_NE(mock_ble_->get_written_data().back(), original);
  EXPECT_EQ(completions, 0);
}

TEST_F(VehicleTest, MismatchedInfotainmentTimeExpiredDoesNotResign) {
  vehicle_->set_connected(true);
  vehicle_->set_sleep_state(TeslaBLE::SleepState::AWAKE);
  int completions = 0;
  vehicle_->send_command_result(
      UniversalMessage_Domain_DOMAIN_INFOTAINMENT, "Charge State Poll",
      [](Client *client, uint8_t *buff, size_t *len) {
        return client->build_car_server_get_vehicle_data_message(buff, len,
                                                                 CarServer_GetVehicleData_getChargeState_tag);
      },
      [&](TeslaBLE::OperationResult) { ++completions; });
  vehicle_->loop();
  complete_infotainment_handshake(*vehicle_, *mock_ble_);

  auto command = vehicle_->get_command_queue_for_testing().front();
  ASSERT_EQ(command->state, CommandState::WAITING_FOR_RESPONSE);
  const auto writes_before = mock_ble_->get_written_data().size();
  std::array<pb_byte_t, 16> stale_uuid{};
  stale_uuid.fill(0x5A);
  vehicle_->on_rx_data(make_time_expired_fault(UniversalMessage_Domain_DOMAIN_INFOTAINMENT, stale_uuid, false));
  vehicle_->loop();

  EXPECT_EQ(completions, 0);
  ASSERT_FALSE(vehicle_->get_command_queue_for_testing().empty());
  EXPECT_EQ(command->state, CommandState::WAITING_FOR_RESPONSE);
  EXPECT_FALSE(command->time_expired_recovery);
  EXPECT_EQ(mock_ble_->get_written_data().size(), writes_before);
}

TEST_F(VehicleTest, UnrelatedFramesDoNotPostponeResponseTimeout) {
  vehicle_->set_connected(true);
  vehicle_->set_sleep_state(TeslaBLE::SleepState::AWAKE);
  int completions = 0;
  vehicle_->send_command_result(
      UniversalMessage_Domain_DOMAIN_INFOTAINMENT, "Drive State Poll",
      [](Client *client, uint8_t *buff, size_t *len) {
        return client->build_car_server_get_vehicle_data_message(buff, len, CarServer_GetVehicleData_getDriveState_tag);
      },
      [&](TeslaBLE::OperationResult) { ++completions; });
  vehicle_->loop();
  complete_infotainment_handshake(*vehicle_, *mock_ble_);

  auto command = vehicle_->get_command_queue_for_testing().front();
  ASSERT_EQ(command->state, CommandState::WAITING_FOR_RESPONSE);
  const auto original = mock_ble_->get_written_data().back();

  std::array<pb_byte_t, 16> stale_uuid{};
  stale_uuid.fill(0x5A);
  const auto unrelated = make_plain_infotainment_response(stale_uuid.data(), stale_uuid.size());
  ASSERT_FALSE(unrelated.empty());

  // Complete frames that do not answer this request must not refresh the wait.
  command->last_tx_at = std::chrono::steady_clock::now() - std::chrono::seconds(2);
  for (int i = 0; i < 4; ++i) {
    vehicle_->on_rx_data(unrelated);
  }
  vehicle_->loop();
  EXPECT_EQ(completions, 0);
  ASSERT_FALSE(vehicle_->get_command_queue_for_testing().empty());
  EXPECT_EQ(command->retry_count, 1);
  EXPECT_NE(command->state, CommandState::WAITING_FOR_RESPONSE);

  command->next_retry_time = std::chrono::steady_clock::now() - std::chrono::milliseconds(1);
  vehicle_->loop();
  ASSERT_EQ(command->state, CommandState::WAITING_FOR_RESPONSE);
  EXPECT_EQ(mock_ble_->get_written_data().back(), original);

  command->last_tx_at = std::chrono::steady_clock::now() - std::chrono::seconds(2);
  for (int i = 0; i < 4; ++i) {
    vehicle_->on_rx_data(unrelated);
  }
  vehicle_->loop();
  EXPECT_EQ(completions, 1);
  EXPECT_TRUE(vehicle_->get_command_queue_for_testing().empty());
}

TEST_F(VehicleTest, UnattributedNonMtuFaultLeavesInFlightCommandAlone) {
  vehicle_->set_connected(true);
  vehicle_->set_sleep_state(TeslaBLE::SleepState::AWAKE);
  int completions = 0;
  vehicle_->send_command_result(
      UniversalMessage_Domain_DOMAIN_INFOTAINMENT, "Drive State Poll",
      [](Client *client, uint8_t *buff, size_t *len) {
        return client->build_car_server_get_vehicle_data_message(buff, len, CarServer_GetVehicleData_getDriveState_tag);
      },
      [&](TeslaBLE::OperationResult) { ++completions; });
  vehicle_->loop();
  complete_infotainment_handshake(*vehicle_, *mock_ble_);

  vehicle_->on_rx_data(make_signed_status_fault(UniversalMessage_MessageFault_E_MESSAGEFAULT_ERROR_INVALID_COMMAND));
  vehicle_->loop();

  EXPECT_EQ(completions, 0);
  EXPECT_FALSE(vehicle_->get_command_queue_for_testing().empty());
}

TEST_F(VehicleInternalTest, CorrelatedChargeReportsIgnoreUnauthenticatedReplies) {
  int reports = 0;
  int ordinary_reports = 0;
  vehicle_->set_charge_state_callback([&](const CarServer_ChargeState &) { ++ordinary_reports; });
  vehicle_->set_correlated_charge_state_callback([&](const CarServer_ChargeState &) { ++reports; });
  vehicle_->charge_state_poll(TeslaBLE::WakePolicy::WAKE_IF_NEEDED);
  vehicle_->loop();
  auto writes = mock_ble_->get_written_data();
  ASSERT_FALSE(writes.empty());
  size_t length = 0;
  auto uuid = extract_request_uuid(writes.back(), &length);
  ASSERT_EQ(length, uuid.size());
  vehicle_->on_rx_data(make_vcsec_session_info_with_valid_hmac(uuid.data(), length));
  vehicle_->loop();
  writes = mock_ble_->get_written_data();
  uuid = extract_request_uuid(writes.back(), &length);
  vehicle_->on_rx_data(make_infotainment_session_info_with_valid_hmac(uuid.data(), length));
  vehicle_->loop();
  writes = mock_ble_->get_written_data();
  uuid = extract_request_uuid(writes.back(), &length);
  ASSERT_EQ(length, uuid.size());

  CarServer_Response response = CarServer_Response_init_default;
  response.which_response_msg = CarServer_Response_vehicleData_tag;
  response.response_msg.vehicleData.has_charge_state = true;
  auto &charge = response.response_msg.vehicleData.charge_state;
  charge.has_charging_state = true;
  charge.charging_state.which_type = CarServer_ChargeState_ChargingState_Stopped_tag;
  charge.which_optional_charger_actual_current = CarServer_ChargeState_charger_actual_current_tag;
  charge.optional_charger_actual_current.charger_actual_current = 0;
  charge.which_optional_charger_power = CarServer_ChargeState_charger_power_tag;
  charge.optional_charger_power.charger_power = 0;
  pb_byte_t buffer[256];
  size_t size = sizeof(buffer);
  ASSERT_EQ(TeslaBLE::pb_encode_fields(buffer, &size, CarServer_Response_fields, &response), TeslaBLE_Status_E_OK);
  UniversalMessage_RoutableMessage message = UniversalMessage_RoutableMessage_init_default;
  message.has_from_destination = true;
  message.from_destination.which_sub_destination = UniversalMessage_Destination_domain_tag;
  message.from_destination.sub_destination.domain = UniversalMessage_Domain_DOMAIN_INFOTAINMENT;
  message.which_payload = UniversalMessage_RoutableMessage_protobuf_message_as_bytes_tag;
  message.payload.protobuf_message_as_bytes.size = size;
  std::copy_n(buffer, size, message.payload.protobuf_message_as_bytes.bytes);
  // Unsolicited data may feed ordinary state; it cannot become recovery proof.
  vehicle_->on_rx_data(frame_universal_message(message));
  vehicle_->loop();
  EXPECT_EQ(reports, 0);
  message.request_uuid.size = uuid.size();
  std::copy(uuid.begin(), uuid.end(), message.request_uuid.bytes);
  message.request_uuid.bytes[0] ^= 1;
  vehicle_->on_rx_data(frame_universal_message(message));
  vehicle_->loop();
  EXPECT_EQ(reports, 0);
  // The request UUID travels unencrypted, so any BLE peer can echo it. A
  // plaintext reply that carries it still feeds ordinary state only.
  message.request_uuid.bytes[0] ^= 1;
  vehicle_->on_rx_data(frame_universal_message(message));
  vehicle_->loop();
  EXPECT_EQ(reports, 0);
  EXPECT_GT(ordinary_reports, 0);
}
