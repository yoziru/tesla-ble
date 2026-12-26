/**
 * @file test_encrypted_responses.cpp
 * @brief End-to-end coverage for AES-GCM encrypted response handling.
 *
 * The Vehicle always requests encrypted responses (FLAG_ENCRYPT_RESPONSE), so
 * response decryption is the primary real-vehicle path. These tests drive a
 * full command round trip with encrypted responses for both domains, and pin
 * the per-domain request hash used as AD metadata.
 */

#include <gtest/gtest.h>
#ifdef TESLABLE_HAS_ZLIB
#include <zlib.h>
#endif

#include <client.h>
#include <peer.h>
#include <tb_utils.h>
#include <vehicle.h>

#include "mocks/mock_adapters.h"
#include "test_constants.h"
#include "test_command_helpers.h"
#include "test_session_info.h"

#include <car_server.pb.h>
#include <pb_encode.h>
#include <vehicle.pb.h>
#include <signatures.pb.h>
#include <vcsec.pb.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstring>
#include <memory>
#include <optional>
#include <thread>
#include <vector>

using TeslaBLE::Client;
using TeslaBLE::MockBleAdapter;
using TeslaBLE::MockStorageAdapter;
using TeslaBLE::OperationOutcome;
using TeslaBLE::TeslaBLE_Status_E_OK;
using TeslaBLE::Vehicle;
using TeslaBLE::TestConstants::CLIENT_PRIVATE_KEY_PEM;
using TeslaBLE::TestConstants::EXPECTED_VEHICLE_PUBLIC_KEY;
using TeslaBLE::TestConstants::TEST_EPOCH;
using TeslaBLE::TestConstants::TEST_VIN;

namespace {

Signatures_SessionInfo make_session_info(uint32_t counter) {
  Signatures_SessionInfo info = Signatures_SessionInfo_init_default;
  info.counter = counter;
  info.clock_time = static_cast<uint32_t>(
      std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch()).count());
  info.status = Signatures_Session_Info_Status_SESSION_INFO_STATUS_OK;
  std::copy_n(TEST_EPOCH, sizeof(TEST_EPOCH), info.epoch);
  std::copy_n(EXPECTED_VEHICLE_PUBLIC_KEY, sizeof(EXPECTED_VEHICLE_PUBLIC_KEY), info.publicKey.bytes);
  info.publicKey.size = sizeof(EXPECTED_VEHICLE_PUBLIC_KEY);
  return info;
}

std::shared_ptr<Client> make_helper_client() {
  auto client = std::make_shared<Client>();
  client->set_vin(TEST_VIN);
  if (client->load_private_key(reinterpret_cast<const uint8_t *>(CLIENT_PRIVATE_KEY_PEM),
                               strlen(CLIENT_PRIVATE_KEY_PEM) + 1) != TeslaBLE_Status_E_OK) {
    return nullptr;
  }

  for (auto domain : {UniversalMessage_Domain_DOMAIN_VEHICLE_SECURITY, UniversalMessage_Domain_DOMAIN_INFOTAINMENT}) {
    Signatures_SessionInfo info = make_session_info(100);
    auto *peer = client->get_peer(domain);
    if (peer == nullptr || peer->update_session(&info) != TeslaBLE_Status_E_OK) {
      return nullptr;
    }
  }
  return client;
}

// Request hash derived from a built encrypted request frame: 1 auth bytes + tag.
std::array<pb_byte_t, 17> request_hash_from_frame(Client &parser, const std::vector<uint8_t> &frame) {
  std::array<pb_byte_t, 17> hash{};
  if (frame.size() <= 2) {
    return hash;
  }

  UniversalMessage_RoutableMessage request = UniversalMessage_RoutableMessage_init_default;
  if (parser.parse_universal_message(const_cast<pb_byte_t *>(frame.data()) + 2, frame.size() - 2, &request) !=
      TeslaBLE_Status_E_OK) {
    return hash;
  }

  hash[0] = static_cast<pb_byte_t>(Signatures_SignatureType_SIGNATURE_TYPE_AES_GCM_PERSONALIZED);
  std::copy_n(request.sub_sigData.signature_data.sig_type.AES_GCM_Personalized_data.tag, 16, hash.begin() + 1);
  return hash;
}

// Encrypt a payload the way the vehicle does for a response to request_frame:
// response AD (request hash, flags, fault, response counter) + AES-GCM with the session key.
std::vector<uint8_t> make_encrypted_response(
    Client &helper, UniversalMessage_Domain domain, uint32_t counter, const std::vector<uint8_t> &request_frame,
    const pb_byte_t *payload, size_t payload_length, std::optional<uint32_t> ad_counter_override = {},
    UniversalMessage_MessageFault_E fault = UniversalMessage_MessageFault_E_MESSAGEFAULT_ERROR_NONE,
    bool include_payload = true, uint32_t extra_flags = 0, uint32_t flags_flipped_after_encryption = 0) {
  if (request_frame.size() <= 2) {
    return {};
  }

  UniversalMessage_RoutableMessage request = UniversalMessage_RoutableMessage_init_default;
  if (helper.parse_universal_message(const_cast<pb_byte_t *>(request_frame.data()) + 2, request_frame.size() - 2,
                                     &request) != TeslaBLE_Status_E_OK) {
    return {};
  }

  const auto request_hash = request_hash_from_frame(helper, request_frame);

  auto *peer = helper.get_peer(domain);
  if (peer == nullptr) {
    return {};
  }

  const uint32_t flags = (1u << UniversalMessage_Flags_FLAG_ENCRYPT_RESPONSE) | extra_flags;
  std::array<pb_byte_t, 80> ad{};
  size_t ad_length = 0;
  // The response is authenticated with the counter reported in
  // AES_GCM_ResponseData; ad_counter_override lets tests sign with a
  // different counter than the one the message reports.
  if (peer->construct_ad_buffer(Signatures_SignatureType_SIGNATURE_TYPE_AES_GCM_RESPONSE, TEST_VIN, 0, ad.data(),
                                &ad_length, flags, request_hash.data(), request_hash.size(),
                                static_cast<uint32_t>(fault),
                                ad_counter_override.value_or(counter)) != TeslaBLE_Status_E_OK) {
    return {};
  }

  std::vector<pb_byte_t> ciphertext(payload_length);
  size_t ciphertext_length = 0;
  std::array<pb_byte_t, 16> response_tag{};
  std::array<pb_byte_t, 12> nonce{};
  if (peer->encrypt(const_cast<pb_byte_t *>(payload), payload_length, ciphertext.data(), ciphertext.size(),
                    &ciphertext_length, response_tag.data(), ad.data(), ad_length,
                    nonce.data()) != TeslaBLE_Status_E_OK) {
    return {};
  }

  UniversalMessage_RoutableMessage response = UniversalMessage_RoutableMessage_init_default;
  response.has_from_destination = true;
  response.has_to_destination = true;
  response.to_destination = request.from_destination;
  response.from_destination.which_sub_destination = UniversalMessage_Destination_domain_tag;
  response.from_destination.sub_destination.domain = domain;
  if (include_payload) {
    response.which_payload = UniversalMessage_RoutableMessage_protobuf_message_as_bytes_tag;
    response.payload.protobuf_message_as_bytes.size = static_cast<pb_size_t>(ciphertext_length);
    std::copy_n(ciphertext.begin(), ciphertext_length, response.payload.protobuf_message_as_bytes.bytes);
  }
  // Flip flag bits after encryption, as a tamperer would.
  response.flags = flags ^ flags_flipped_after_encryption;
  response.request_uuid.size = request.uuid.size;
  std::copy_n(request.uuid.bytes, request.uuid.size, response.request_uuid.bytes);
  if (fault != UniversalMessage_MessageFault_E_MESSAGEFAULT_ERROR_NONE) {
    response.has_signedMessageStatus = true;
    response.signedMessageStatus.operation_status = UniversalMessage_OperationStatus_E_OPERATIONSTATUS_ERROR;
    response.signedMessageStatus.signed_message_fault = fault;
  }

  response.which_sub_sigData = UniversalMessage_RoutableMessage_signature_data_tag;
  auto &signature_data = response.sub_sigData.signature_data;
  signature_data.which_sig_type = Signatures_SignatureData_AES_GCM_Response_data_tag;
  signature_data.sig_type.AES_GCM_Response_data.counter = counter;
  std::copy_n(nonce.begin(), nonce.size(), signature_data.sig_type.AES_GCM_Response_data.nonce);
  std::copy_n(response_tag.begin(), response_tag.size(), signature_data.sig_type.AES_GCM_Response_data.tag);

  return frame_universal_message(response);
}

}  // namespace

class EncryptedResponseTest : public ::testing::Test {
 protected:
  void SetUp() override {
    mock_ble_ = std::make_shared<MockBleAdapter>();
    mock_storage_ = std::make_shared<MockStorageAdapter>();

    size_t key_length = 0;
    while (CLIENT_PRIVATE_KEY_PEM[key_length] != '\0') {
      ++key_length;
    }
    std::vector<uint8_t> key(reinterpret_cast<const uint8_t *>(CLIENT_PRIVATE_KEY_PEM),
                             reinterpret_cast<const uint8_t *>(CLIENT_PRIVATE_KEY_PEM) + key_length + 1);
    mock_storage_->set_data("private_key", key);
    vehicle_ = std::make_shared<Vehicle>(mock_ble_, mock_storage_);
    vehicle_->set_vin(TEST_VIN);
    vehicle_->set_connected(true);
    vehicle_->set_awake(true);

    ASSERT_NO_FATAL_FAILURE(establish_sessions());

    helper_ = make_helper_client();
    ASSERT_NE(helper_, nullptr) << "Helper client with both sessions should be usable";
  }

  // Both handshakes, driven by a command whose request is never built.
  void establish_sessions() {
    vehicle_->send_command_result(
        UniversalMessage_Domain_DOMAIN_INFOTAINMENT, "Handshake", [](Client *, uint8_t *, size_t *) { return 1; },
        nullptr);
    for (auto [domain, counter] : {std::pair{UniversalMessage_Domain_DOMAIN_VEHICLE_SECURITY, 100U},
                                   std::pair{UniversalMessage_Domain_DOMAIN_INFOTAINMENT, 200U}}) {
      vehicle_->loop();
      vehicle_->loop();
      ASSERT_FALSE(mock_ble_->get_written_data().empty());
      const auto &frame = mock_ble_->get_written_data().back();
      Client parser;
      UniversalMessage_RoutableMessage request = UniversalMessage_RoutableMessage_init_default;
      ASSERT_EQ(parser.parse_universal_message(const_cast<pb_byte_t *>(frame.data() + 2), frame.size() - 2, &request),
                TeslaBLE_Status_E_OK);
      ASSERT_EQ(request.which_payload, UniversalMessage_RoutableMessage_session_info_request_tag);

      UniversalMessage_RoutableMessage reply = UniversalMessage_RoutableMessage_init_default;
      reply.has_from_destination = true;
      reply.from_destination.which_sub_destination = UniversalMessage_Destination_domain_tag;
      reply.from_destination.sub_destination.domain = domain;
      reply.which_payload = UniversalMessage_RoutableMessage_session_info_tag;
      size_t info_length = sizeof(reply.payload.session_info.bytes);
      const Signatures_SessionInfo info = make_session_info(counter);
      ASSERT_EQ(TeslaBLE::pb_encode_fields(reply.payload.session_info.bytes, &info_length,
                                           Signatures_SessionInfo_fields, &info),
                TeslaBLE_Status_E_OK);
      reply.payload.session_info.size = static_cast<pb_size_t>(info_length);
      reply.which_sub_sigData = UniversalMessage_RoutableMessage_signature_data_tag;
      reply.sub_sigData.signature_data.which_sig_type = Signatures_SignatureData_session_info_tag_tag;
      const auto unsigned_reply = frame_universal_message(reply);
      vehicle_->on_rx_data(make_session_info_response(request.uuid.bytes, request.uuid.size, unsigned_reply.data() + 2,
                                                      unsigned_reply.size() - 2));
    }
    vehicle_->loop();
    vehicle_->loop();
    ASSERT_EQ(vehicle_->pending_command_count(), 0U);
    mock_ble_->clear_written_data();
  }

  std::shared_ptr<MockBleAdapter> mock_ble_;
  std::shared_ptr<MockStorageAdapter> mock_storage_;
  std::shared_ptr<Vehicle> vehicle_;
  std::shared_ptr<Client> helper_;

  // Sends the standard "Climate On" command with the established session and
  // returns the encrypted request frame that was written. error_message, when given, receives the failure text.
  std::vector<uint8_t> send_climate_command(OperationOutcome *outcome, std::string *error_message = nullptr) {
    vehicle_->send_command_result(
        UniversalMessage_Domain_DOMAIN_INFOTAINMENT, "Climate On",
        [](Client *client, uint8_t *buff, size_t *len) {
          bool enabled = true;
          return client->build_car_server_vehicle_action_message(buff, len, CarServer_VehicleAction_hvacAutoAction_tag,
                                                                 &enabled);
        },
        [outcome, error_message](TeslaBLE::OperationResult result) {
          *outcome = result.outcome();
          if (error_message && result.error()) {
            *error_message = result.error()->message();
          }
        });
    vehicle_->loop();
    vehicle_->loop();

    const auto &writes = mock_ble_->get_written_data();
    if (writes.size() != 1U) {
      return {};
    }
    return writes.front();
  }

  // A CarServer OK response encrypted for request_frame.
  std::vector<uint8_t> make_ok_infotainment_response(const std::vector<uint8_t> &request_frame, uint32_t counter,
                                                     std::optional<uint32_t> ad_counter_override = {}) {
    CarServer_Response content = CarServer_Response_init_default;
    content.has_actionStatus = true;
    content.actionStatus.result = CarServer_OperationStatus_E_OPERATIONSTATUS_OK;
    pb_byte_t payload[256];
    size_t payload_length = sizeof(payload);
    if (TeslaBLE::pb_encode_fields(payload, &payload_length, CarServer_Response_fields, &content) !=
        TeslaBLE_Status_E_OK) {
      return {};
    }

    return make_encrypted_response(*helper_, UniversalMessage_Domain_DOMAIN_INFOTAINMENT, counter, request_frame,
                                   payload, payload_length, ad_counter_override);
  }
};

TEST_F(EncryptedResponseTest, InfotainmentCommandCompletesWithEncryptedResponse) {
  OperationOutcome outcome = OperationOutcome::FAILED;
  auto request = send_climate_command(&outcome);
  ASSERT_FALSE(request.empty()) << "Established sessions should send the encrypted command directly";

  auto response = make_ok_infotainment_response(request, 201);
  ASSERT_FALSE(response.empty()) << "Encrypted response should be built";

  vehicle_->on_rx_data(response);
  vehicle_->loop();

  EXPECT_EQ(outcome, OperationOutcome::SUCCESS) << "Encrypted response should complete the command";
}

TEST_F(EncryptedResponseTest, DelayedEncryptedResponseCompletesDuringRetryBackoff) {
  OperationOutcome outcome = OperationOutcome::FAILED;
  auto request = send_climate_command(&outcome);
  ASSERT_FALSE(request.empty());
  auto response = make_ok_infotainment_response(request, 1);
  ASSERT_FALSE(response.empty());
  std::this_thread::sleep_for(std::chrono::milliseconds(1100));
  vehicle_->loop();
  ASSERT_EQ(mock_ble_->get_written_data().size(), 1U);
  vehicle_->on_rx_data(response);
  vehicle_->loop();
  EXPECT_EQ(outcome, OperationOutcome::SUCCESS);
  EXPECT_EQ(mock_ble_->get_written_data().size(), 1U);
}

TEST_F(EncryptedResponseTest, TamperedResponseTagIsRejected) {
  OperationOutcome outcome = OperationOutcome::FAILED;
  auto request = send_climate_command(&outcome);
  ASSERT_FALSE(request.empty());

  auto response = make_ok_infotainment_response(request, 201);
  ASSERT_FALSE(response.empty());

  // Corrupt one byte of the response tag.
  TeslaBLE::Client parser;
  UniversalMessage_RoutableMessage parsed = UniversalMessage_RoutableMessage_init_default;
  ASSERT_EQ(parser.parse_universal_message(const_cast<pb_byte_t *>(response.data() + 2), response.size() - 2, &parsed),
            TeslaBLE_Status_E_OK);
  parsed.sub_sigData.signature_data.sig_type.AES_GCM_Response_data.tag[0] ^= 0xFF;
  auto tampered = frame_universal_message(parsed);
  ASSERT_FALSE(tampered.empty());

  vehicle_->on_rx_data(tampered);
  vehicle_->loop();

  EXPECT_EQ(outcome, OperationOutcome::FAILED) << "Tampered response must not complete the command";
}

TEST_F(EncryptedResponseTest, SoftwareUpdateVersionComesFromDecryptedPayload) {
  std::string version;
  int status = 0;
  vehicle_->set_software_update_state_callback([&](const auto &state, const auto &text) {
    status = state.status.which_type;
    version = text;
  });
  vehicle_->software_update_poll();
  vehicle_->loop();
  vehicle_->loop();
  const auto &writes = mock_ble_->get_written_data();
  ASSERT_EQ(writes.size(), 1U);
  const std::vector<pb_byte_t> payload = {0x12, 0x13, 0xba, 0x01, 0x10, 0x0a, 0x02, 0x22, 0x00, 0xda, 0x06,
                                          0x09, '2',  '0',  '2',  '6',  '.',  '4',  '0',  '.',  '1'};
  auto response = make_encrypted_response(*helper_, UniversalMessage_Domain_DOMAIN_INFOTAINMENT, 201, writes.front(),
                                          payload.data(), payload.size());
  ASSERT_FALSE(response.empty());
  vehicle_->on_rx_data(response);
  vehicle_->loop();
  EXPECT_EQ(status, CarServer_SoftwareUpdateState_SoftwareUpdateStatus_Available_tag);
  EXPECT_EQ(version, "2026.40.1");
}

TEST_F(EncryptedResponseTest, ChargeScheduleWindowComesFromDecryptedPayload) {
  std::optional<CarServer_ChargeSchedule> window;
  vehicle_->set_charge_schedule_state_callback([&](const CarServer_ChargeScheduleState &state) {
    if (state.which_optional_charge_schedule_window) {
      window = state.optional_charge_schedule_window.charge_schedule_window;
    }
  });
  vehicle_->charge_schedule_state_poll();
  vehicle_->loop();
  vehicle_->loop();
  const auto &writes = mock_ble_->get_written_data();
  ASSERT_EQ(writes.size(), 1U);

  // Friday 00:00-08:00, as a car reports it.
  CarServer_Response content = CarServer_Response_init_default;
  content.which_response_msg = CarServer_Response_vehicleData_tag;
  content.response_msg.vehicleData.has_charge_schedule_state = true;
  auto &state = content.response_msg.vehicleData.charge_schedule_state;
  state.which_optional_charge_schedule_window = CarServer_ChargeScheduleState_charge_schedule_window_tag;
  auto &sent = state.optional_charge_schedule_window.charge_schedule_window;
  sent.enabled = true;
  sent.days_of_week = 32;
  sent.start_enabled = true;
  sent.start_time = 0;
  sent.end_enabled = true;
  sent.end_time = 480;
  pb_byte_t payload[256];
  size_t payload_length = sizeof(payload);
  ASSERT_EQ(TeslaBLE::pb_encode_fields(payload, &payload_length, CarServer_Response_fields, &content),
            TeslaBLE_Status_E_OK);
  auto response = make_encrypted_response(*helper_, UniversalMessage_Domain_DOMAIN_INFOTAINMENT, 201, writes.front(),
                                          payload, payload_length);
  ASSERT_FALSE(response.empty());
  vehicle_->on_rx_data(response);
  vehicle_->loop();

  ASSERT_TRUE(window.has_value());
  EXPECT_TRUE(window->enabled);
  EXPECT_EQ(window->days_of_week, 32);
  EXPECT_TRUE(window->end_enabled);
  EXPECT_EQ(window->end_time, 480);
}

namespace {
bool encode_schedule_name(pb_ostream_t *stream, const pb_field_t *field, void *const *arg) {
  const auto *name = static_cast<const char *>(*arg);
  return pb_encode_tag_for_field(stream, field) &&
         pb_encode_string(stream, reinterpret_cast<const pb_byte_t *>(name), strlen(name));
}

bool encode_schedule_list(pb_ostream_t *stream, const pb_field_t *field, void *const *arg) {
  const auto *schedules = static_cast<const std::vector<CarServer_PreconditionSchedule> *>(*arg);
  for (const auto &schedule : *schedules) {
    if (!pb_encode_tag_for_field(stream, field) ||
        !pb_encode_submessage(stream, CarServer_PreconditionSchedule_fields, &schedule)) {
      return false;
    }
  }
  return true;
}
}  // namespace

TEST_F(EncryptedResponseTest, PreconditionSchedulesComeFromDecryptedPayload) {
  std::optional<CarServer_PreconditionSchedule> window;
  std::vector<TeslaBLE::PreconditionScheduleEntry> received;
  bool called = false;
  vehicle_->set_precondition_schedule_state_callback(
      [&](const CarServer_PreconditioningScheduleState &state,
          const std::vector<TeslaBLE::PreconditionScheduleEntry> &schedules) {
        called = true;
        if (state.which_optional_preconditioning_schedule_window) {
          window = state.optional_preconditioning_schedule_window.preconditioning_schedule_window;
        }
        received = schedules;
      });
  vehicle_->precondition_schedule_state_poll();
  vehicle_->loop();
  vehicle_->loop();
  const auto &writes = mock_ble_->get_written_data();
  ASSERT_EQ(writes.size(), 1U);

  std::vector<CarServer_PreconditionSchedule> schedules(2, CarServer_PreconditionSchedule_init_default);
  schedules[0].id = 1764100000;
  static const char kName[] = "Home";
  schedules[0].name.funcs.encode = encode_schedule_name;
  schedules[0].name.arg = const_cast<char *>(kName);
  schedules[0].days_of_week = 0x3E;
  schedules[0].precondition_time = 390;
  schedules[0].enabled = true;
  schedules[0].latitude = 37.39F;
  schedules[0].longitude = -122.15F;
  schedules[1].id = 1764200000;
  schedules[1].days_of_week = 0x01;
  schedules[1].precondition_time = 600;
  schedules[1].one_time = true;
  schedules[1].enabled = false;

  CarServer_Response content = CarServer_Response_init_default;
  content.which_response_msg = CarServer_Response_vehicleData_tag;
  content.response_msg.vehicleData.has_preconditioning_schedule_state = true;
  auto &state = content.response_msg.vehicleData.preconditioning_schedule_state;
  state.precondition_schedules.funcs.encode = encode_schedule_list;
  state.precondition_schedules.arg = &schedules;
  state.which_optional_preconditioning_schedule_window =
      CarServer_PreconditioningScheduleState_preconditioning_schedule_window_tag;
  state.optional_preconditioning_schedule_window.preconditioning_schedule_window = schedules[1];
  state.optional_preconditioning_schedule_window.preconditioning_schedule_window.name.funcs.encode = nullptr;
  pb_byte_t payload[512];
  size_t payload_length = sizeof(payload);
  ASSERT_EQ(TeslaBLE::pb_encode_fields(payload, &payload_length, CarServer_Response_fields, &content),
            TeslaBLE_Status_E_OK);
  auto response = make_encrypted_response(*helper_, UniversalMessage_Domain_DOMAIN_INFOTAINMENT, 201, writes.front(),
                                          payload, payload_length);
  ASSERT_FALSE(response.empty());
  vehicle_->on_rx_data(response);
  vehicle_->loop();

  ASSERT_TRUE(called);
  ASSERT_EQ(received.size(), 2U);
  EXPECT_EQ(received[0].id, 1764100000U);
  EXPECT_EQ(received[0].name, "Home");
  EXPECT_EQ(received[0].days_of_week, 0x3E);
  EXPECT_EQ(received[0].precondition_time, 390);
  EXPECT_TRUE(received[0].enabled);
  EXPECT_FALSE(received[0].one_time);
  EXPECT_FLOAT_EQ(received[0].latitude, 37.39F);
  EXPECT_FLOAT_EQ(received[0].longitude, -122.15F);
  EXPECT_EQ(received[1].id, 1764200000U);
  EXPECT_TRUE(received[1].name.empty());
  EXPECT_TRUE(received[1].one_time);
  EXPECT_FALSE(received[1].enabled);
  ASSERT_TRUE(window.has_value());
  EXPECT_EQ(window->id, 1764200000U);
  EXPECT_EQ(window->precondition_time, 600);
}

TEST_F(EncryptedResponseTest, EmptyPreconditionScheduleStateReportsNoSchedules) {
  bool called = false;
  bool has_window = true;
  size_t count = 1;
  vehicle_->set_precondition_schedule_state_callback(
      [&](const CarServer_PreconditioningScheduleState &state,
          const std::vector<TeslaBLE::PreconditionScheduleEntry> &schedules) {
        called = true;
        has_window = state.which_optional_preconditioning_schedule_window != 0;
        count = schedules.size();
      });
  vehicle_->precondition_schedule_state_poll();
  vehicle_->loop();
  vehicle_->loop();
  const auto &writes = mock_ble_->get_written_data();
  ASSERT_EQ(writes.size(), 1U);

  CarServer_Response content = CarServer_Response_init_default;
  content.which_response_msg = CarServer_Response_vehicleData_tag;
  content.response_msg.vehicleData.has_preconditioning_schedule_state = true;
  pb_byte_t payload[128];
  size_t payload_length = sizeof(payload);
  ASSERT_EQ(TeslaBLE::pb_encode_fields(payload, &payload_length, CarServer_Response_fields, &content),
            TeslaBLE_Status_E_OK);
  auto response = make_encrypted_response(*helper_, UniversalMessage_Domain_DOMAIN_INFOTAINMENT, 201, writes.front(),
                                          payload, payload_length);
  ASSERT_FALSE(response.empty());
  vehicle_->on_rx_data(response);
  vehicle_->loop();

  ASSERT_TRUE(called);
  EXPECT_FALSE(has_window);
  EXPECT_EQ(count, 0U);
}

#ifdef TESLABLE_HAS_ZLIB
namespace {

std::vector<pb_byte_t> deflate_zlib(const pb_byte_t *data, size_t length) {
  uLongf out_length = compressBound(length);
  std::vector<pb_byte_t> out(out_length);
  if (compress2(out.data(), &out_length, data, length, Z_BEST_COMPRESSION) != Z_OK) {
    return {};
  }
  out.resize(out_length);
  return out;
}

uint32_t frame_flags(Client &parser, const std::vector<uint8_t> &frame) {
  UniversalMessage_RoutableMessage request = UniversalMessage_RoutableMessage_init_default;
  parser.parse_universal_message(const_cast<pb_byte_t *>(frame.data()) + 2, frame.size() - 2, &request);
  return request.flags;
}

// A charge schedule reply, padded with an unknown field to the wanted size.
std::vector<pb_byte_t> schedule_reply(size_t padding) {
  CarServer_Response content = CarServer_Response_init_default;
  content.which_response_msg = CarServer_Response_vehicleData_tag;
  content.response_msg.vehicleData.has_charge_schedule_state = true;
  auto &state = content.response_msg.vehicleData.charge_schedule_state;
  state.which_optional_charge_schedule_window = CarServer_ChargeScheduleState_charge_schedule_window_tag;
  auto &window = state.optional_charge_schedule_window.charge_schedule_window;
  window.enabled = true;
  window.end_time = 480;
  pb_byte_t payload[256];
  size_t length = sizeof(payload);
  if (TeslaBLE::pb_encode_fields(payload, &length, CarServer_Response_fields, &content) != TeslaBLE_Status_E_OK) {
    return {};
  }
  std::vector<pb_byte_t> out(payload, payload + length);
  if (padding > 0) {
    // field 1000, length-delimited
    out.push_back(0xC2);
    out.push_back(0x3E);
    out.push_back(static_cast<pb_byte_t>(0x80 | (padding & 0x7F)));
    out.push_back(static_cast<pb_byte_t>(padding >> 7));
    out.insert(out.end(), padding, 'x');
  }
  return out;
}

}  // namespace

TEST_F(EncryptedResponseTest, OnlyVehicleDataRequestsOfferCompression) {
  OperationOutcome outcome = OperationOutcome::FAILED;
  auto command = send_climate_command(&outcome);
  ASSERT_FALSE(command.empty());
  EXPECT_EQ(frame_flags(*helper_, command), 0x02u);

  std::array<pb_byte_t, 1200> buffer{};
  size_t length = buffer.size();
  ASSERT_EQ(helper_->build_car_server_get_vehicle_data_message(buffer.data(), &length,
                                                               CarServer_GetVehicleData_getDriveState_tag),
            TeslaBLE_Status_E_OK);
  EXPECT_EQ(frame_flags(*helper_, std::vector<uint8_t>(buffer.begin(), buffer.begin() + length)), 0x12u);
}

class CompressedResponseTest : public EncryptedResponseTest {
 protected:
  // Returns whether the charge schedule callback ran with the sent values.
  bool deliver(const std::vector<pb_byte_t> &body, uint32_t extra_flags, uint32_t flipped_flags = 0) {
    bool delivered = false;
    vehicle_->set_charge_schedule_state_callback([&](const CarServer_ChargeScheduleState &state) {
      delivered = state.which_optional_charge_schedule_window &&
                  state.optional_charge_schedule_window.charge_schedule_window.end_time == 480;
    });
    vehicle_->charge_schedule_state_poll();
    vehicle_->loop();
    vehicle_->loop();
    const auto &writes = mock_ble_->get_written_data();
    if (writes.size() != 1U) {
      ADD_FAILURE() << "expected one request, got " << writes.size();
      return false;
    }
    auto response = make_encrypted_response(
        *helper_, UniversalMessage_Domain_DOMAIN_INFOTAINMENT, 201, writes.front(), body.data(), body.size(), {},
        UniversalMessage_MessageFault_E_MESSAGEFAULT_ERROR_NONE, true, extra_flags, flipped_flags);
    EXPECT_FALSE(response.empty());
    vehicle_->on_rx_data(response);
    vehicle_->loop();
    return delivered;
  }
};

TEST_F(CompressedResponseTest, CompressedReplyIsInflated) {
  const auto plain = schedule_reply(300);
  EXPECT_TRUE(deliver(deflate_zlib(plain.data(), plain.size()), 0x08));
}

TEST_F(CompressedResponseTest, InflatedReplyMayExceedTheFixedPayloadBuffer) {
  const auto plain = schedule_reply(2000);
  ASSERT_GT(plain.size(), 512u);
  EXPECT_TRUE(deliver(deflate_zlib(plain.data(), plain.size()), 0x08));
}

TEST_F(CompressedResponseTest, UncompressedReplyStillWorks) { EXPECT_TRUE(deliver(schedule_reply(0), 0)); }

TEST_F(CompressedResponseTest, TruncatedStreamIsRejected) {
  const auto plain = schedule_reply(100);
  auto body = deflate_zlib(plain.data(), plain.size());
  body.resize(body.size() - 3);
  EXPECT_FALSE(deliver(body, 0x08));
}

TEST_F(CompressedResponseTest, TrailingBytesAfterStreamAreRejected) {
  const auto plain = schedule_reply(100);
  auto body = deflate_zlib(plain.data(), plain.size());
  body.push_back(0x00);
  EXPECT_FALSE(deliver(body, 0x08));
}

// The compressed bit is covered by the response authentication: setting or
// clearing it after encryption must make the reply fail verification.
// Compressed body, so without verification it would inflate and be delivered.
TEST_F(CompressedResponseTest, CompressedFlagAddedAfterEncryptionIsRejected) {
  const auto plain = schedule_reply(100);
  EXPECT_FALSE(deliver(deflate_zlib(plain.data(), plain.size()), 0, TeslaBLE::FLAG_MASK_COMPRESSED_ZLIB));
}

// Plain body, so only failed verification (not a parse error) can stop it.
TEST_F(CompressedResponseTest, CompressedFlagRemovedAfterEncryptionIsRejected) {
  EXPECT_FALSE(deliver(schedule_reply(100), TeslaBLE::FLAG_MASK_COMPRESSED_ZLIB, TeslaBLE::FLAG_MASK_COMPRESSED_ZLIB));
}

TEST_F(CompressedResponseTest, OversizedInflationIsRejected) {
  const auto plain = schedule_reply(6000);
  EXPECT_FALSE(deliver(deflate_zlib(plain.data(), plain.size()), 0x08));
}
#endif

TEST_F(EncryptedResponseTest, ResponseWithMismatchedCounterIsRejected) {
  OperationOutcome outcome = OperationOutcome::FAILED;
  auto request = send_climate_command(&outcome);
  ASSERT_FALSE(request.empty());

  // Sign with a different counter than the one reported in AES_GCM_ResponseData.
  auto response = make_ok_infotainment_response(request, 201, /*ad_counter_override=*/202);
  ASSERT_FALSE(response.empty());

  vehicle_->on_rx_data(response);
  vehicle_->loop();

  EXPECT_EQ(outcome, OperationOutcome::FAILED) << "Response authenticated with a different counter must be rejected";
}

TEST_F(EncryptedResponseTest, VcsecCommandCompletesWithDelayedEncryptedResponse) {
  bool completed = false;
  bool success = false;
  TeslaBLE::TestHelpers::send_command_bool(
      *vehicle_, UniversalMessage_Domain_DOMAIN_VEHICLE_SECURITY, "Lock",
      [](Client *client, uint8_t *buff, size_t *len) {
        return client->build_vcsec_action_message(VCSEC_RKEAction_E_RKE_ACTION_LOCK, buff, len);
      },
      [&](bool ok) {
        completed = true;
        success = ok;
      });

  vehicle_->loop();
  vehicle_->loop();

  const auto &writes = mock_ble_->get_written_data();
  ASSERT_EQ(writes.size(), 1U) << "Established sessions should send the encrypted command directly";

  VCSEC_FromVCSECMessage content = VCSEC_FromVCSECMessage_init_default;
  content.which_sub_message = VCSEC_FromVCSECMessage_commandStatus_tag;
  content.sub_message.commandStatus.operationStatus = VCSEC_OperationStatus_E_OPERATIONSTATUS_OK;
  pb_byte_t payload[256];
  size_t payload_length = sizeof(payload);
  ASSERT_EQ(TeslaBLE::pb_encode_fields(payload, &payload_length, VCSEC_FromVCSECMessage_fields, &content),
            TeslaBLE_Status_E_OK);

  auto response = make_encrypted_response(*helper_, UniversalMessage_Domain_DOMAIN_VEHICLE_SECURITY, 101,
                                          writes.front(), payload, payload_length);
  ASSERT_FALSE(response.empty()) << "Encrypted response should be built";

  std::this_thread::sleep_for(std::chrono::milliseconds(1100));
  vehicle_->loop();
  vehicle_->on_rx_data(response);
  vehicle_->loop();

  EXPECT_TRUE(completed) << "Encrypted VCSEC response should complete the command";
  EXPECT_TRUE(success);
  EXPECT_EQ(mock_ble_->get_written_data().size(), 1U);
}

// Compression only applies to infotainment vehicle data: a VCSEC reply that
// carries the compressed bit is processed as-is, with or without zlib.
TEST_F(EncryptedResponseTest, CompressedFlagIsIgnoredOnVcsecReplies) {
  bool completed = false;
  bool success = false;
  TeslaBLE::TestHelpers::send_command_bool(
      *vehicle_, UniversalMessage_Domain_DOMAIN_VEHICLE_SECURITY, "Lock",
      [](Client *client, uint8_t *buff, size_t *len) {
        return client->build_vcsec_action_message(VCSEC_RKEAction_E_RKE_ACTION_LOCK, buff, len);
      },
      [&](bool ok) {
        completed = true;
        success = ok;
      });

  vehicle_->loop();
  vehicle_->loop();

  const auto &writes = mock_ble_->get_written_data();
  ASSERT_EQ(writes.size(), 1U);

  VCSEC_FromVCSECMessage content = VCSEC_FromVCSECMessage_init_default;
  content.which_sub_message = VCSEC_FromVCSECMessage_commandStatus_tag;
  content.sub_message.commandStatus.operationStatus = VCSEC_OperationStatus_E_OPERATIONSTATUS_OK;
  pb_byte_t payload[256];
  size_t payload_length = sizeof(payload);
  ASSERT_EQ(TeslaBLE::pb_encode_fields(payload, &payload_length, VCSEC_FromVCSECMessage_fields, &content),
            TeslaBLE_Status_E_OK);

  auto response = make_encrypted_response(
      *helper_, UniversalMessage_Domain_DOMAIN_VEHICLE_SECURITY, 101, writes.front(), payload, payload_length, {},
      UniversalMessage_MessageFault_E_MESSAGEFAULT_ERROR_NONE, true, TeslaBLE::FLAG_MASK_COMPRESSED_ZLIB);
  ASSERT_FALSE(response.empty());

  vehicle_->on_rx_data(response);
  vehicle_->loop();

  EXPECT_TRUE(completed) << "A VCSEC reply with the compressed bit should be handled uncompressed";
  EXPECT_TRUE(success);
}

TEST_F(EncryptedResponseTest, EmptyEncryptedVcsecResponseCompletesActions) {
  uint32_t counter = 101;
  for (int action = 0; action < 3; ++action) {
    mock_ble_->clear_written_data();
    int completions = 0;
    OperationOutcome outcome = OperationOutcome::FAILED;
    auto done = [&](TeslaBLE::OperationResult result) {
      ++completions;
      outcome = result.outcome();
    };
    if (action == 0) {
      vehicle_->lock(done);
    } else if (action == 1) {
      vehicle_->unlock(done);
    } else {
      vehicle_->open_trunk(done);
    }
    vehicle_->loop();
    vehicle_->loop();
    ASSERT_EQ(mock_ble_->get_written_data().size(), 1U);
    pb_byte_t payload[1] = {};
    auto response = make_encrypted_response(*helper_, UniversalMessage_Domain_DOMAIN_VEHICLE_SECURITY, counter++,
                                            mock_ble_->get_written_data().front(), payload, 0);
    ASSERT_FALSE(response.empty());
    vehicle_->on_rx_data(response);
    vehicle_->loop();
    EXPECT_EQ(completions, 1);
    EXPECT_EQ(outcome, OperationOutcome::SUCCESS);
    // No resend once the retry interval has passed (the follow-up poll is due later).
    std::this_thread::sleep_for(std::chrono::milliseconds(1100));
    vehicle_->loop();
    EXPECT_EQ(mock_ble_->get_written_data().size(), 1U);
    EXPECT_TRUE(vehicle_->get_command_queue_for_testing().empty());
  }
}

TEST_F(EncryptedResponseTest, EmptyEncryptedVcsecResponseDoesNotCompletePoll) {
  int completions = 0;
  vehicle_->vcsec_poll(TeslaBLE::WakePolicy::WAKE_IF_NEEDED, [&](TeslaBLE::OperationResult) { ++completions; });
  vehicle_->loop();
  vehicle_->loop();
  ASSERT_FALSE(mock_ble_->get_written_data().empty());
  pb_byte_t payload[1] = {};
  auto response = make_encrypted_response(*helper_, UniversalMessage_Domain_DOMAIN_VEHICLE_SECURITY, 101,
                                          mock_ble_->get_written_data().back(), payload, 0);
  ASSERT_FALSE(response.empty());
  vehicle_->on_rx_data(response);
  vehicle_->loop();
  EXPECT_EQ(completions, 0);
}

TEST_F(EncryptedResponseTest, ClientKeepsRequestHashPerDomain) {
  std::vector<pb_byte_t> vcsec_frame(UniversalMessage_RoutableMessage_size + 2);
  size_t vcsec_length = vcsec_frame.size();
  ASSERT_EQ(helper_->build_vcsec_action_message(VCSEC_RKEAction_E_RKE_ACTION_LOCK, vcsec_frame.data(), &vcsec_length),
            TeslaBLE_Status_E_OK);
  vcsec_frame.resize(vcsec_length);

  // Building an encrypted Infotainment request must not clobber the VCSEC slot.
  std::vector<pb_byte_t> info_frame(UniversalMessage_RoutableMessage_size + 2);
  size_t info_length = info_frame.size();
  bool enabled = true;
  ASSERT_EQ(helper_->build_car_server_vehicle_action_message(info_frame.data(), &info_length,
                                                             CarServer_VehicleAction_hvacAutoAction_tag, &enabled),
            TeslaBLE_Status_E_OK);
  info_frame.resize(info_length);

  size_t vcsec_hash_length = 0;
  size_t info_hash_length = 0;
  const pb_byte_t *vcsec_hash =
      helper_->get_last_request_hash(UniversalMessage_Domain_DOMAIN_VEHICLE_SECURITY, &vcsec_hash_length);
  const pb_byte_t *info_hash =
      helper_->get_last_request_hash(UniversalMessage_Domain_DOMAIN_INFOTAINMENT, &info_hash_length);

  ASSERT_NE(vcsec_hash, nullptr);
  ASSERT_NE(info_hash, nullptr);
  EXPECT_EQ(vcsec_hash_length, 17U);
  EXPECT_EQ(info_hash_length, 17U);

  const auto expected_vcsec_hash = request_hash_from_frame(*helper_, vcsec_frame);
  const auto expected_info_hash = request_hash_from_frame(*helper_, info_frame);
  EXPECT_TRUE(std::equal(vcsec_hash, vcsec_hash + vcsec_hash_length, expected_vcsec_hash.begin()))
      << "VCSEC request hash must survive a later Infotainment request";
  EXPECT_TRUE(std::equal(info_hash, info_hash + info_hash_length, expected_info_hash.begin()))
      << "Infotainment request hash must match its request";
}

TEST_F(EncryptedResponseTest, WakeAndProbeKeepIndependentRoutingAndReplayContexts) {
  for (bool explicit_wake : {false, true}) {
    SCOPED_TRACE(explicit_wake);
    vehicle_ = std::make_shared<Vehicle>(mock_ble_, mock_storage_);
    vehicle_->set_vin(TEST_VIN);
    vehicle_->set_connected(true);
    vehicle_->set_awake(true);
    mock_ble_->clear_written_data();
    ASSERT_NO_FATAL_FAILURE(establish_sessions());
    vehicle_->set_sleep_state(TeslaBLE::SleepState::ASLEEP);
    int completions = 0;
    auto completed = [&](TeslaBLE::OperationResult result) {
      ++completions;
      EXPECT_TRUE(result.is_success());
    };
    if (explicit_wake)
      vehicle_->wake(completed);
    else
      vehicle_->set_climate(true, completed);
    vehicle_->loop();
    vehicle_->loop();
    ASSERT_EQ(mock_ble_->get_written_data().size(), 1U);
    const auto wake = mock_ble_->get_written_data().front();
    std::this_thread::sleep_for(std::chrono::milliseconds(1100));
    vehicle_->loop();
    ASSERT_EQ(mock_ble_->get_written_data().size(), 2U);
    const auto probe_frame = mock_ble_->get_written_data().back();
    UniversalMessage_RoutableMessage probe = UniversalMessage_RoutableMessage_init_default;
    ASSERT_EQ(helper_->parse_universal_message(const_cast<pb_byte_t *>(probe_frame.data()) + 2, probe_frame.size() - 2,
                                               &probe),
              TeslaBLE_Status_E_OK);

    VCSEC_FromVCSECMessage content = VCSEC_FromVCSECMessage_init_default;
    content.which_sub_message = VCSEC_FromVCSECMessage_vehicleStatus_tag;
    content.sub_message.vehicleStatus.vehicleSleepStatus = VCSEC_VehicleSleepStatus_E_VEHICLE_SLEEP_STATUS_ASLEEP;
    pb_byte_t payload[256];
    size_t length = sizeof(payload);
    ASSERT_EQ(TeslaBLE::pb_encode_fields(payload, &length, VCSEC_FromVCSECMessage_fields, &content),
              TeslaBLE_Status_E_OK);
    const auto encrypted =
        make_encrypted_response(*helper_, UniversalMessage_Domain_DOMAIN_VEHICLE_SECURITY, 0, wake, payload, length);
    UniversalMessage_RoutableMessage reply = UniversalMessage_RoutableMessage_init_default;
    ASSERT_EQ(
        helper_->parse_universal_message(const_cast<pb_byte_t *>(encrypted.data()) + 2, encrypted.size() - 2, &reply),
        TeslaBLE_Status_E_OK);
    reply.request_uuid.size = 0;
    int observations = 0;
    vehicle_->set_vehicle_status_callback([&](const auto &) { ++observations; });
    auto forged_fault = reply;
    forged_fault.has_signedMessageStatus = true;
    forged_fault.signedMessageStatus.operation_status = UniversalMessage_OperationStatus_E_OPERATIONSTATUS_ERROR;
    forged_fault.signedMessageStatus.signed_message_fault =
        UniversalMessage_MessageFault_E_MESSAGEFAULT_ERROR_INVALID_TOKEN_OR_COUNTER;
    vehicle_->on_rx_data(frame_universal_message(forged_fault));
    vehicle_->loop();
    EXPECT_EQ(mock_ble_->get_written_data().size(), 2U);
    EXPECT_EQ(completions, 0);
    auto wrong_address = reply;
    wrong_address.to_destination = probe.from_destination;
    vehicle_->on_rx_data(frame_universal_message(wrong_address));
    vehicle_->loop();
    EXPECT_EQ(observations, 0);
    const auto delayed = frame_universal_message(reply);
    vehicle_->on_rx_data(delayed);
    vehicle_->on_rx_data(delayed);
    vehicle_->loop();
    EXPECT_EQ(observations, 1);
    EXPECT_EQ(completions, 0);

    std::this_thread::sleep_for(std::chrono::milliseconds(1100));
    vehicle_->loop();
    EXPECT_EQ(mock_ble_->get_written_data().back(), probe_frame);
    content.sub_message.vehicleStatus.vehicleSleepStatus = VCSEC_VehicleSleepStatus_E_VEHICLE_SLEEP_STATUS_AWAKE;
    length = sizeof(payload);
    ASSERT_EQ(TeslaBLE::pb_encode_fields(payload, &length, VCSEC_FromVCSECMessage_fields, &content),
              TeslaBLE_Status_E_OK);
    reply = UniversalMessage_RoutableMessage_init_default;
    reply.has_from_destination = true;
    reply.from_destination.which_sub_destination = UniversalMessage_Destination_domain_tag;
    reply.from_destination.sub_destination.domain = UniversalMessage_Domain_DOMAIN_VEHICLE_SECURITY;
    reply.has_to_destination = true;
    reply.to_destination = probe.from_destination;
    reply.which_payload = UniversalMessage_RoutableMessage_protobuf_message_as_bytes_tag;
    reply.payload.protobuf_message_as_bytes.size = length;
    std::copy_n(payload, length, reply.payload.protobuf_message_as_bytes.bytes);
    vehicle_->on_rx_data(frame_universal_message(reply));
    vehicle_->loop();
    if (!explicit_wake) {
      vehicle_->loop();
      vehicle_->on_rx_data(make_ok_infotainment_response(mock_ble_->get_written_data().back(), 0));
      vehicle_->loop();
    }
    EXPECT_EQ(completions, 1);

    vehicle_->lock();
    vehicle_->loop();
    vehicle_->loop();
    const auto next_request = mock_ble_->get_written_data().back();
    const auto before = observations;
    vehicle_->on_rx_data(delayed);
    vehicle_->loop();
    EXPECT_EQ(observations, before);
    vehicle_->on_rx_data(make_encrypted_response(*helper_, UniversalMessage_Domain_DOMAIN_VEHICLE_SECURITY, 0,
                                                 next_request, payload, length));
    vehicle_->loop();
    EXPECT_EQ(observations, before + 1);
    EXPECT_TRUE(vehicle_->get_command_queue_for_testing().empty());
    vehicle_->set_vehicle_status_callback(nullptr);
  }
}

TEST_F(EncryptedResponseTest, CorrelatedChargeReportFiresOncePerRequest) {
  int reports = 0;
  vehicle_->set_correlated_charge_state_callback([&](const CarServer_ChargeState &) { ++reports; });
  vehicle_->charge_state_poll(TeslaBLE::WakePolicy::WAKE_IF_NEEDED);
  vehicle_->loop();
  vehicle_->loop();
  const auto writes = mock_ble_->get_written_data();
  ASSERT_EQ(writes.size(), 1U) << "Established sessions should send the poll directly";

  CarServer_Response content = CarServer_Response_init_default;
  content.which_response_msg = CarServer_Response_vehicleData_tag;
  content.response_msg.vehicleData.has_charge_state = true;
  auto &charge = content.response_msg.vehicleData.charge_state;
  charge.has_charging_state = true;
  charge.charging_state.which_type = CarServer_ChargeState_ChargingState_Stopped_tag;
  pb_byte_t payload[256];
  size_t payload_length = sizeof(payload);
  ASSERT_EQ(TeslaBLE::pb_encode_fields(payload, &payload_length, CarServer_Response_fields, &content),
            TeslaBLE_Status_E_OK);
  const auto response = make_encrypted_response(*helper_, UniversalMessage_Domain_DOMAIN_INFOTAINMENT, 201,
                                                writes.front(), payload, payload_length);
  ASSERT_FALSE(response.empty());

  vehicle_->on_rx_data(response);
  vehicle_->loop();
  EXPECT_EQ(reports, 1);

  // A replay of the same authenticated frame cannot produce a second report.
  vehicle_->on_rx_data(response);
  vehicle_->loop();
  EXPECT_EQ(reports, 1);

  // Nor can a second, genuinely new authenticated frame for the same request.
  // A completed poll clears the request, so keep it open to reach the guard,
  // as when a frame arrives while the command is not awaiting a response.
  vehicle_->charge_state_poll(TeslaBLE::WakePolicy::WAKE_IF_NEEDED);
  vehicle_->loop();
  vehicle_->loop();
  const auto next_writes = mock_ble_->get_written_data();
  ASSERT_EQ(next_writes.size(), 2U);
  auto &queue = vehicle_->get_command_queue_for_testing();
  ASSERT_FALSE(queue.empty());
  queue.front()->state = TeslaBLE::CommandState::IDLE;
  queue.front()->next_retry_time = std::chrono::steady_clock::now() + std::chrono::hours(1);
  const auto first_of_next = make_encrypted_response(*helper_, UniversalMessage_Domain_DOMAIN_INFOTAINMENT, 202,
                                                     next_writes.back(), payload, payload_length);
  ASSERT_FALSE(first_of_next.empty());
  vehicle_->on_rx_data(first_of_next);
  vehicle_->loop();
  EXPECT_EQ(reports, 2) << "A new request gets its own report";
  const auto second = make_encrypted_response(*helper_, UniversalMessage_Domain_DOMAIN_INFOTAINMENT, 203,
                                              next_writes.back(), payload, payload_length);
  ASSERT_FALSE(second.empty());
  vehicle_->on_rx_data(second);
  vehicle_->loop();
  EXPECT_EQ(reports, 2) << "A second authenticated frame for the same request is not a new report";
}

// The car's MTU fault has no payload, and its tag does not verify against the request. Here the tag is
// signed with counter 202 while the message reports 201, so it cannot verify.
TEST_F(EncryptedResponseTest, MtuFaultWithoutPayloadFailsCommandWhenTagDoesNotVerify) {
  OperationOutcome outcome = OperationOutcome::SUCCESS;
  std::string error_message;
  auto request = send_climate_command(&outcome, &error_message);
  ASSERT_FALSE(request.empty());
  const pb_byte_t no_payload[1] = {0};
  const auto mtu_fault = UniversalMessage_MessageFault_E_MESSAGEFAULT_ERROR_RESPONSE_MTU_EXCEEDED;
  auto response = make_encrypted_response(*helper_, UniversalMessage_Domain_DOMAIN_INFOTAINMENT, 201, request,
                                          no_payload, 0, 202, mtu_fault, false);
  ASSERT_FALSE(response.empty());
  vehicle_->on_rx_data(response);
  vehicle_->loop();
  EXPECT_TRUE(vehicle_->get_command_queue_for_testing().empty())
      << "The MTU fault answers the request; nothing is resent";
  EXPECT_EQ(outcome, OperationOutcome::FAILED);
  EXPECT_NE(error_message.find("MTU"), std::string::npos) << "Failed with: " << error_message;
}

// Only an MTU fault without a payload skips the authenticated branch. An authenticated reply with no payload and
// another fault is still dropped: the command stays in flight and nothing is resent.
TEST_F(EncryptedResponseTest, AuthenticatedPayloadlessNonMtuFaultIsDroppedWithoutResend) {
  // Sentinel: the command has not completed until the outcome changes from SKIPPED.
  OperationOutcome outcome = OperationOutcome::SKIPPED;
  auto request = send_climate_command(&outcome);
  ASSERT_FALSE(request.empty());
  const pb_byte_t no_payload[1] = {0};
  auto response =
      make_encrypted_response(*helper_, UniversalMessage_Domain_DOMAIN_INFOTAINMENT, 201, request, no_payload, 0, {},
                              UniversalMessage_MessageFault_E_MESSAGEFAULT_ERROR_TIME_EXPIRED, false);
  ASSERT_FALSE(response.empty());
  const auto writes_before = mock_ble_->get_written_data().size();
  vehicle_->on_rx_data(response);
  vehicle_->loop();
  vehicle_->loop();
  EXPECT_FALSE(vehicle_->get_command_queue_for_testing().empty()) << "A dropped reply leaves the command in flight";
  EXPECT_EQ(outcome, OperationOutcome::SKIPPED) << "A dropped reply must not complete the command";
  EXPECT_EQ(mock_ble_->get_written_data().size(), writes_before) << "A dropped reply must not resend";
}
