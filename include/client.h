#pragma once

#include <memory>
#include <string>
#include <array>
#include <cstdint>
#include <vector>

#include "crypto_context.h"
#include "message_builders.h"
#include "peer.h"
#include "car_server.pb.h"
#include "universal_message.pb.h"
#include "vcsec.pb.h"
#include "keys.pb.h"
#include "errors.h"

namespace TeslaBLE {
/**
 * @brief Now-playing text of CarServer.MediaState
 *
 * The generated MediaState keeps artist and title as callbacks (unbounded strings),
 * so pb_decode skips them. They are read from the raw CarServer.Response instead,
 * truncated to MAX_LENGTH bytes on a UTF-8 character boundary.
 */
struct MediaNowPlaying {
  static constexpr size_t MAX_LENGTH = 128;
  bool has_artist = false;
  bool has_title = false;
  std::string artist;
  std::string title;
};

/**
 * @brief Read the now-playing artist and title from an encoded CarServer.Response
 * (vehicleData.media_state). Returns false if the response has no media state.
 */
bool extract_media_now_playing(const pb_byte_t *response, size_t length, MediaNowPlaying *output);

// The software-update version is an unbounded string in the generated struct;
// it is extracted from the raw response separately.
bool extract_software_update_version(const pb_byte_t *response, size_t length, std::string &output);

/**
 * One entry of PreconditioningScheduleState.precondition_schedules. The generated struct keeps that
 * repeated field (and each entry's name) as callbacks, so pb_decode skips them; they are read from the
 * raw CarServer.Response instead. days_of_week is a Sunday=bit0 .. Saturday=bit6 mask and
 * precondition_time is minutes after midnight.
 */
struct PreconditionScheduleEntry {
  static constexpr size_t MAX_NAME_LENGTH = 64;
  uint64_t id = 0;
  std::string name;
  int32_t days_of_week = 0;
  int32_t precondition_time = 0;
  bool one_time = false;
  bool enabled = false;
  float latitude = 0.0F;
  float longitude = 0.0F;
};

/**
 * @brief Read every precondition schedule from an encoded CarServer.Response
 * (vehicleData.preconditioning_schedule_state), at most MAX_PRECONDITION_SCHEDULES entries.
 * Returns false if the response has no preconditioning schedule state.
 */
constexpr size_t MAX_PRECONDITION_SCHEDULES = 32;
bool extract_precondition_schedules(const pb_byte_t *response, size_t length,
                                    std::vector<PreconditionScheduleEntry> &output);

/**
 * @brief Main client class for Tesla BLE communication
 *
 * This class provides a high-level interface for communicating with Tesla vehicles
 * over BLE. It manages cryptographic contexts, sessions, and message building/parsing.
 */
class Client {
 public:
  /**
   * @brief Constructor
   * Initializes crypto context and peer sessions
   */
  Client();

  /**
   * @brief Destructor
   */
  ~Client() = default;

  // Delete copy and move: peers hold an aliasing shared_ptr to
  // crypto_context_, so moving would leave them pointing at a moved-from
  // object's member.
  Client(const Client &) = delete;
  Client &operator=(const Client &) = delete;
  Client(Client &&) = delete;
  Client &operator=(Client &&) = delete;

  // Configuration methods
  void set_vin(const std::string &vin);
  const std::string &vin() const { return vin_; }
  void set_connection_id(const pb_byte_t connection_id[16]);
  void generate_connection_id();

  // Key management
  int create_private_key();
  int load_private_key(const uint8_t *private_key_buffer, size_t private_key_length);
  int get_private_key(pb_byte_t *output_buffer, size_t output_buffer_length, size_t *output_length);
  bool has_private_key() const;

  // Message building
  // output_buffer must be at least UniversalMessage_RoutableMessage_size + 2 bytes
  // (2-byte BLE length prefix + largest encodable routable message).
  int build_white_list_message(Keys_Role role, VCSEC_KeyFormFactor form_factor, pb_byte_t *output_buffer,
                               size_t *output_length);

  int build_session_info_request_message(UniversalMessage_Domain domain, pb_byte_t *output_buffer,
                                         size_t *output_length);

  int build_universal_message_with_payload(pb_byte_t *payload, size_t payload_length, UniversalMessage_Domain domain,
                                           pb_byte_t *output_buffer, size_t *output_length,
                                           bool encrypt_payload = false, uint32_t extra_flags = 0);

  int build_vcsec_information_request_message(VCSEC_InformationRequestType request_type, pb_byte_t *output_buffer,
                                              size_t *output_length, uint32_t key_slot = 0);

  int build_vcsec_action_message(VCSEC_RKEAction_E action, pb_byte_t *output_buffer, size_t *output_length);

  int build_vcsec_closure_message(const VCSEC_ClosureMoveRequest *closure_request, pb_byte_t *output_buffer,
                                  size_t *output_length);

  int build_car_server_get_vehicle_data_message(pb_byte_t *output_buffer, size_t *output_length,
                                                int32_t which_vehicle_data);

  /**
   * @brief Build a vehicle action message using the new factory pattern
   * @param output_buffer Buffer to write the encoded message
   * @param output_length Pointer to size variable that will contain the output length
   * @param which_vehicle_action The type of action to build
   * @param action_data Optional data for the action (can be nullptr for simple actions)
   * @return Error code (0 on success)
   */
  int build_car_server_vehicle_action_message(pb_byte_t *output_buffer, size_t *output_length,
                                              int32_t which_vehicle_action, const void *action_data = nullptr);

  // Session management (public for testing)
  Peer *get_peer(UniversalMessage_Domain domain);
  const Peer *get_peer(UniversalMessage_Domain domain) const;

  // Message parsing (public for testing)
  int parse_from_vcsec_message(UniversalMessage_RoutableMessage_protobuf_message_as_bytes_t *input_buffer,
                               VCSEC_FromVCSECMessage *output);

  int parse_universal_message(pb_byte_t *input_buffer, size_t input_buffer_length,
                              UniversalMessage_RoutableMessage *output);

  int parse_universal_message_ble(pb_byte_t *input_buffer, size_t input_buffer_length,
                                  UniversalMessage_RoutableMessage *output);

  int parse_payload_session_info(UniversalMessage_RoutableMessage_session_info_t *input_buffer,
                                 Signatures_SessionInfo *output);
  // Decodes an already decrypted CarServer.Response of any length (an inflated
  // reply can exceed the fixed protobuf_message_as_bytes buffer).
  int decode_car_server_response(const pb_byte_t *data, size_t length, CarServer_Response *output,
                                 MediaNowPlaying *media_now_playing = nullptr,
                                 std::string *software_update_version = nullptr,
                                 std::vector<PreconditionScheduleEntry> *precondition_schedules = nullptr);

  int parse_payload_car_server_response(UniversalMessage_RoutableMessage_protobuf_message_as_bytes_t *input_buffer,
                                        Signatures_SignatureData *signature_data, pb_size_t which_sub_sig_data,
                                        UniversalMessage_MessageFault_E signed_message_fault, uint32_t response_flags,
                                        CarServer_Response *output, uint32_t *response_counter = nullptr,
                                        MediaNowPlaying *media_now_playing = nullptr,
                                        std::string *software_update_version = nullptr,
                                        std::vector<PreconditionScheduleEntry> *precondition_schedules = nullptr);

  const pb_byte_t *get_last_request_hash(UniversalMessage_Domain domain, size_t *length) const;
  bool get_last_request_uuid(UniversalMessage_Domain domain, pb_byte_t *uuid, size_t *uuid_length) const;
  bool verify_session_info_tag(const Signatures_SessionInfo &session_info, const pb_byte_t *session_info_bytes,
                               size_t session_info_length, const pb_byte_t *request_uuid, size_t request_uuid_length,
                               const pb_byte_t *tag, size_t tag_length);

 private:
  // Internal message builders
  int build_unsigned_message_payload_(VCSEC_UnsignedMessage *message, pb_byte_t *output_buffer, size_t *output_length,
                                      bool encrypt_payload = false);

  int build_car_server_action_payload_(CarServer_Action *action, pb_byte_t *output_buffer, size_t *output_length,
                                       uint32_t extra_flags = 0);

  // Core components
  CryptoContext crypto_context_;
  std::unique_ptr<Peer> session_vcsec_;
  std::unique_ptr<Peer> session_infotainment_;

  // Vehicle identification
  std::string vin_;
  std::array<pb_byte_t, 16> connection_id_{};

  // Key data
  std::array<pb_byte_t, 4> public_key_id_{};
  // NOLINTNEXTLINE(readability-math-missing-parentheses) - macro from external library
  std::array<pb_byte_t, MBEDTLS_ECP_MAX_PT_LEN> public_key_{};
  size_t public_key_size_ = 0;

  // Request tracking for response validation
  // Per-domain: responses are decrypted with the request hash of the last
  // encrypted request sent to that domain, so VCSEC and Infotainment must
  // not share one slot.
  std::array<pb_byte_t, 33> last_request_hash_vcsec_{};  // 1 byte type + up to 32 bytes tag
  std::array<pb_byte_t, 33> last_request_hash_infotainment_{};
  size_t last_request_hash_vcsec_length_ = 0;
  size_t last_request_hash_infotainment_length_ = 0;
  std::array<pb_byte_t, 16> last_request_uuid_vcsec_{};
  std::array<pb_byte_t, 16> last_request_uuid_infotainment_{};
  size_t last_request_uuid_vcsec_length_ = 0;
  size_t last_request_uuid_infotainment_length_ = 0;

  // Helper methods
  static void prepend_length(const pb_byte_t *input_buffer, size_t input_buffer_length, pb_byte_t *output_buffer,
                             size_t *output_buffer_length);

  void prepare_routable_message_(UniversalMessage_RoutableMessage &msg, UniversalMessage_Domain domain);

  void generate_connection_id_();

  void generate_uuid_(pb_byte_t uuid[16]);

  void store_last_request_uuid_(UniversalMessage_Domain domain, const pb_byte_t *uuid, pb_size_t uuid_size);

  int generate_public_key_data_();
  int generate_key_id_();

  // Initialize peer sessions
  void initialize_peers_();
};

}  // namespace TeslaBLE
