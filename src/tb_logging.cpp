#include "tb_logging.h"

#include <cinttypes>
#include <string>

#include "defs.h"
#include "tb_utils.h"

namespace TeslaBLE {

// Helper function to convert OperationStatus enum to string
// Both UniversalMessage and VCSEC use the same underlying values for these.
template<typename T> const char *generic_operation_status_to_string(T status) {
  switch (static_cast<int>(status)) {
    case 0:  // OK
      return "OK";
    case 1:  // WAIT
      return "WAIT";
    case 2:  // ERROR
      return "ERROR";
    default:
      return "UNKNOWN_STATUS";
  }
}

const char *operation_status_to_string(UniversalMessage_OperationStatus_E status) {
  return generic_operation_status_to_string(status);
}

const char *vcsec_operation_status_to_string(VCSEC_OperationStatus_E status) {
  return generic_operation_status_to_string(status);
}

const char *information_request_type_to_string(VCSEC_InformationRequestType request_type) {
  switch (request_type) {
    case VCSEC_InformationRequestType_INFORMATION_REQUEST_TYPE_GET_STATUS:
      return "GET_STATUS";
    case VCSEC_InformationRequestType_INFORMATION_REQUEST_TYPE_GET_WHITELIST_INFO:
      return "GET_WHITELIST_INFO";
    case VCSEC_InformationRequestType_INFORMATION_REQUEST_TYPE_GET_WHITELIST_ENTRY_INFO:
      return "GET_WHITELIST_ENTRY_INFO";
    default:
      return "UNKNOWN_REQUEST_TYPE";
  }
}

// Helper function to convert UniversalMessage_MessageFault_E enum to string
const char *message_fault_to_string(UniversalMessage_MessageFault_E fault) {
  switch (fault) {
    case UniversalMessage_MessageFault_E_MESSAGEFAULT_ERROR_NONE:
      return "ERROR_NONE";
    case UniversalMessage_MessageFault_E_MESSAGEFAULT_ERROR_BUSY:
      return "ERROR_BUSY";
    case UniversalMessage_MessageFault_E_MESSAGEFAULT_ERROR_TIMEOUT:
      return "ERROR_TIMEOUT";
    case UniversalMessage_MessageFault_E_MESSAGEFAULT_ERROR_UNKNOWN_KEY_ID:
      return "ERROR_UNKNOWN_KEY_ID";
    case UniversalMessage_MessageFault_E_MESSAGEFAULT_ERROR_INACTIVE_KEY:
      return "ERROR_INACTIVE_KEY";
    case UniversalMessage_MessageFault_E_MESSAGEFAULT_ERROR_INVALID_SIGNATURE:
      return "ERROR_INVALID_SIGNATURE";
    case UniversalMessage_MessageFault_E_MESSAGEFAULT_ERROR_INVALID_TOKEN_OR_COUNTER:
      return "ERROR_INVALID_TOKEN_OR_COUNTER";
    case UniversalMessage_MessageFault_E_MESSAGEFAULT_ERROR_INSUFFICIENT_PRIVILEGES:
      return "ERROR_INSUFFICIENT_PRIVILEGES";
    case UniversalMessage_MessageFault_E_MESSAGEFAULT_ERROR_INVALID_DOMAINS:
      return "ERROR_INVALID_DOMAINS";
    case UniversalMessage_MessageFault_E_MESSAGEFAULT_ERROR_INVALID_COMMAND:
      return "ERROR_INVALID_COMMAND";
    case UniversalMessage_MessageFault_E_MESSAGEFAULT_ERROR_DECODING:
      return "ERROR_DECODING";
    case UniversalMessage_MessageFault_E_MESSAGEFAULT_ERROR_INTERNAL:
      return "ERROR_INTERNAL";
    case UniversalMessage_MessageFault_E_MESSAGEFAULT_ERROR_WRONG_PERSONALIZATION:
      return "ERROR_WRONG_PERSONALIZATION";
    case UniversalMessage_MessageFault_E_MESSAGEFAULT_ERROR_BAD_PARAMETER:
      return "ERROR_BAD_PARAMETER";
    case UniversalMessage_MessageFault_E_MESSAGEFAULT_ERROR_KEYCHAIN_IS_FULL:
      return "ERROR_KEYCHAIN_IS_FULL";
    case UniversalMessage_MessageFault_E_MESSAGEFAULT_ERROR_INCORRECT_EPOCH:
      return "ERROR_INCORRECT_EPOCH";
    case UniversalMessage_MessageFault_E_MESSAGEFAULT_ERROR_IV_INCORRECT_LENGTH:
      return "ERROR_IV_INCORRECT_LENGTH";
    case UniversalMessage_MessageFault_E_MESSAGEFAULT_ERROR_TIME_EXPIRED:
      return "ERROR_TIME_EXPIRED";
    case UniversalMessage_MessageFault_E_MESSAGEFAULT_ERROR_NOT_PROVISIONED_WITH_IDENTITY:
      return "ERROR_NOT_PROVISIONED_WITH_IDENTITY";
    case UniversalMessage_MessageFault_E_MESSAGEFAULT_ERROR_COULD_NOT_HASH_METADATA:
      return "ERROR_COULD_NOT_HASH_METADATA";
    case UniversalMessage_MessageFault_E_MESSAGEFAULT_ERROR_TIME_TO_LIVE_TOO_LONG:
      return "ERROR_TIME_TO_LIVE_TOO_LONG";
    case UniversalMessage_MessageFault_E_MESSAGEFAULT_ERROR_REMOTE_ACCESS_DISABLED:
      return "ERROR_REMOTE_ACCESS_DISABLED";
    case UniversalMessage_MessageFault_E_MESSAGEFAULT_ERROR_REMOTE_SERVICE_ACCESS_DISABLED:
      return "ERROR_REMOTE_SERVICE_ACCESS_DISABLED";
    case UniversalMessage_MessageFault_E_MESSAGEFAULT_ERROR_COMMAND_REQUIRES_ACCOUNT_CREDENTIALS:
      return "ERROR_COMMAND_REQUIRES_ACCOUNT_CREDENTIALS";
    case UniversalMessage_MessageFault_E_MESSAGEFAULT_ERROR_REQUEST_MTU_EXCEEDED:
      return "ERROR_REQUEST_MTU_EXCEEDED";
    case UniversalMessage_MessageFault_E_MESSAGEFAULT_ERROR_RESPONSE_MTU_EXCEEDED:
      return "ERROR_RESPONSE_MTU_EXCEEDED";
    case UniversalMessage_MessageFault_E_MESSAGEFAULT_ERROR_REPEATED_COUNTER:
      return "ERROR_REPEATED_COUNTER";
    case UniversalMessage_MessageFault_E_MESSAGEFAULT_ERROR_INVALID_KEY_HANDLE:
      return "ERROR_INVALID_KEY_HANDLE";
    case UniversalMessage_MessageFault_E_MESSAGEFAULT_ERROR_REQUIRES_RESPONSE_ENCRYPTION:
      return "ERROR_REQUIRES_RESPONSE_ENCRYPTION";
    default:
      return "UNKNOWN_FAULT";
  }
}

// Function to log UniversalMessage_MessageStatus
void log_message_status(const char *tag, const UniversalMessage_MessageStatus *status, const char *vehicle_id) {
  LOG_ERROR("  MessageStatus:");
  LOG_DEBUG("    operation_status: %s", operation_status_to_string(status->operation_status));
  if (status->signed_message_fault != UniversalMessage_MessageFault_E_MESSAGEFAULT_ERROR_NONE) {
    if (vehicle_id != nullptr && vehicle_id[0] != '\0') {
      LOG_ERROR("[%s] signed_message_fault: %s", vehicle_id, message_fault_to_string(status->signed_message_fault));
    } else {
      LOG_ERROR("    signed_message_fault: %s", message_fault_to_string(status->signed_message_fault));
    }
  } else {
    LOG_DEBUG("    signed_message_fault: %s", message_fault_to_string(status->signed_message_fault));
  }
}

const char *vssec_signed_message_information_to_string(VCSEC_SignedMessage_information_E information) {
  switch (information) {
    case VCSEC_SignedMessage_information_E_SIGNEDMESSAGE_INFORMATION_NONE:
      return "NONE";
    case VCSEC_SignedMessage_information_E_SIGNEDMESSAGE_INFORMATION_FAULT_UNKNOWN:
      return "UNKNOWN";
    case VCSEC_SignedMessage_information_E_SIGNEDMESSAGE_INFORMATION_FAULT_NOT_ON_WHITELIST:
      return "NOT_ON_WHITELIST";
    case VCSEC_SignedMessage_information_E_SIGNEDMESSAGE_INFORMATION_FAULT_IV_SMALLER_THAN_EXPECTED:
      return "IV_SMALLER_THAN_EXPECTED";
    case VCSEC_SignedMessage_information_E_SIGNEDMESSAGE_INFORMATION_FAULT_INVALID_TOKEN:
      return "INVALID_TOKEN";
    case VCSEC_SignedMessage_information_E_SIGNEDMESSAGE_INFORMATION_FAULT_TOKEN_AND_COUNTER_INVALID:
      return "TOKEN_AND_COUNTER_INVALID";
    case VCSEC_SignedMessage_information_E_SIGNEDMESSAGE_INFORMATION_FAULT_AES_DECRYPT_AUTH:
      return "AES_DECRYPT_AUTH";
    case VCSEC_SignedMessage_information_E_SIGNEDMESSAGE_INFORMATION_FAULT_ECDSA_INPUT:
      return "ECDSA_INPUT";
    case VCSEC_SignedMessage_information_E_SIGNEDMESSAGE_INFORMATION_FAULT_ECDSA_SIGNATURE:
      return "ECDSA_SIGNATURE";
    case VCSEC_SignedMessage_information_E_SIGNEDMESSAGE_INFORMATION_FAULT_LOCAL_ENTITY_START:
      return "LOCAL_ENTITY_START";
    case VCSEC_SignedMessage_information_E_SIGNEDMESSAGE_INFORMATION_FAULT_LOCAL_ENTITY_RESULT:
      return "LOCAL_ENTITY_RESULT";
    case VCSEC_SignedMessage_information_E_SIGNEDMESSAGE_INFORMATION_FAULT_COULD_NOT_RETRIEVE_KEY:
      return "COULD_NOT_RETRIEVE_KEY";
    case VCSEC_SignedMessage_information_E_SIGNEDMESSAGE_INFORMATION_FAULT_COULD_NOT_RETRIEVE_TOKEN:
      return "COULD_NOT_RETRIEVE_TOKEN";
    case VCSEC_SignedMessage_information_E_SIGNEDMESSAGE_INFORMATION_FAULT_SIGNATURE_TOO_SHORT:
      return "SIGNATURE_TOO_SHORT";
    case VCSEC_SignedMessage_information_E_SIGNEDMESSAGE_INFORMATION_FAULT_TOKEN_IS_INCORRECT_LENGTH:
      return "TOKEN_IS_INCORRECT_LENGTH";
    case VCSEC_SignedMessage_information_E_SIGNEDMESSAGE_INFORMATION_FAULT_INCORRECT_EPOCH:
      return "INCORRECT_EPOCH";
    case VCSEC_SignedMessage_information_E_SIGNEDMESSAGE_INFORMATION_FAULT_IV_INCORRECT_LENGTH:
      return "IV_INCORRECT_LENGTH";
    case VCSEC_SignedMessage_information_E_SIGNEDMESSAGE_INFORMATION_FAULT_TIME_EXPIRED:
      return "TIME_EXPIRED";
    case VCSEC_SignedMessage_information_E_SIGNEDMESSAGE_INFORMATION_FAULT_NOT_PROVISIONED_WITH_IDENTITY:
      return "NOT_PROVISIONED_WITH_IDENTITY";
    case VCSEC_SignedMessage_information_E_SIGNEDMESSAGE_INFORMATION_FAULT_COULD_NOT_HASH_METADATA:
      return "COULD_NOT_HASH_METADATA";
    default:
      return "UNKNOWN_INFORMATION";
  }
}

const char *vssec_whitelist_operation_information_to_string(VCSEC_WhitelistOperation_information_E request_type) {
  switch (request_type) {
    case VCSEC_WhitelistOperation_information_E_WHITELISTOPERATION_INFORMATION_NONE:
      return "NONE";
    case VCSEC_WhitelistOperation_information_E_WHITELISTOPERATION_INFORMATION_UNDOCUMENTED_ERROR:
      return "UNDOCUMENTED_ERROR";
    case VCSEC_WhitelistOperation_information_E_WHITELISTOPERATION_INFORMATION_NO_PERMISSION_TO_REMOVE_ONESELF:
      return "NO_PERMISSION_TO_REMOVE_ONESELF";
    case VCSEC_WhitelistOperation_information_E_WHITELISTOPERATION_INFORMATION_KEYFOB_SLOTS_FULL:
      return "KEYFOB_SLOTS_FULL";
    case VCSEC_WhitelistOperation_information_E_WHITELISTOPERATION_INFORMATION_WHITELIST_FULL:
      return "WHITELIST_FULL";
    case VCSEC_WhitelistOperation_information_E_WHITELISTOPERATION_INFORMATION_NO_PERMISSION_TO_ADD:
      return "NO_PERMISSION_TO_ADD";
    case VCSEC_WhitelistOperation_information_E_WHITELISTOPERATION_INFORMATION_INVALID_PUBLIC_KEY:
      return "INVALID_PUBLIC_KEY";
    case VCSEC_WhitelistOperation_information_E_WHITELISTOPERATION_INFORMATION_NO_PERMISSION_TO_REMOVE:
      return "NO_PERMISSION_TO_REMOVE";
    case VCSEC_WhitelistOperation_information_E_WHITELISTOPERATION_INFORMATION_NO_PERMISSION_TO_CHANGE_PERMISSIONS:
      return "NO_PERMISSION_TO_CHANGE_PERMISSIONS";
    case VCSEC_WhitelistOperation_information_E_WHITELISTOPERATION_INFORMATION_ATTEMPTING_TO_ELEVATE_OTHER_ABOVE_ONESELF:
      return "ATTEMPTING_TO_ELEVATE_OTHER_ABOVE_ONESELF";
    case VCSEC_WhitelistOperation_information_E_WHITELISTOPERATION_INFORMATION_ATTEMPTING_TO_DEMOTE_SUPERIOR_TO_ONESELF:
      return "ATTEMPTING_TO_DEMOTE_SUPERIOR_TO_ONESELF";
    case VCSEC_WhitelistOperation_information_E_WHITELISTOPERATION_INFORMATION_ATTEMPTING_TO_REMOVE_OWN_PERMISSIONS:
      return "ATTEMPTING_TO_REMOVE_OWN_PERMISSIONS";
    case VCSEC_WhitelistOperation_information_E_WHITELISTOPERATION_INFORMATION_PUBLIC_KEY_NOT_ON_WHITELIST:
      return "PUBLIC_KEY_NOT_ON_WHITELIST";
    case VCSEC_WhitelistOperation_information_E_WHITELISTOPERATION_INFORMATION_ATTEMPTING_TO_ADD_KEY_THAT_IS_ALREADY_ON_THE_WHITELIST:
      return "ATTEMPTING_TO_ADD_KEY_THAT_IS_ALREADY_ON_THE_WHITELIST";
    case VCSEC_WhitelistOperation_information_E_WHITELISTOPERATION_INFORMATION_NOT_ALLOWED_TO_ADD_UNLESS_ON_READER:
      return "NOT_ALLOWED_TO_ADD_UNLESS_ON_READER";
    case VCSEC_WhitelistOperation_information_E_WHITELISTOPERATION_INFORMATION_FM_MODIFYING_OUTSIDE_OF_F_MODE:
      return "FM_MODIFYING_OUTSIDE_OF_F_MODE";
    case VCSEC_WhitelistOperation_information_E_WHITELISTOPERATION_INFORMATION_FM_ATTEMPTING_TO_ADD_PERMANENT_KEY:
      return "FM_ATTEMPTING_TO_ADD_PERMANENT_KEY";
    case VCSEC_WhitelistOperation_information_E_WHITELISTOPERATION_INFORMATION_FM_ATTEMPTING_TO_REMOVE_PERMANENT_KEY:
      return "FM_ATTEMPTING_TO_REMOVE_PERMANENT_KEY";
    case VCSEC_WhitelistOperation_information_E_WHITELISTOPERATION_INFORMATION_KEYCHAIN_WHILE_FS_FULL:
      return "KEYCHAIN_WHILE_FS_FULL";
    case VCSEC_WhitelistOperation_information_E_WHITELISTOPERATION_INFORMATION_ATTEMPTING_TO_ADD_KEY_WITHOUT_ROLE:
      return "ATTEMPTING_TO_ADD_KEY_WITHOUT_ROLE";
    case VCSEC_WhitelistOperation_information_E_WHITELISTOPERATION_INFORMATION_ATTEMPTING_TO_ADD_KEY_WITH_SERVICE_ROLE:
      return "ATTEMPTING_TO_ADD_KEY_WITH_SERVICE_ROLE";
    case VCSEC_WhitelistOperation_information_E_WHITELISTOPERATION_INFORMATION_NON_SERVICE_KEY_ATTEMPTING_TO_ADD_SERVICE_TECH:
      return "NON_SERVICE_KEY_ATTEMPTING_TO_ADD_SERVICE_TECH";
    case VCSEC_WhitelistOperation_information_E_WHITELISTOPERATION_INFORMATION_SERVICE_KEY_ATTEMPTING_TO_ADD_SERVICE_TECH_OUTSIDE_SERVICE_MODE:
      return "SERVICE_KEY_ATTEMPTING_TO_ADD_SERVICE_TECH_OUTSIDE_SERVICE_MODE";
    default:
      return "UNKNOWN_REQUEST_TYPE";
  }
}

// Function to convert UniversalMessage_Domain enum to string
const char *domain_to_string(UniversalMessage_Domain domain) {
  switch (domain) {
    case UniversalMessage_Domain_DOMAIN_BROADCAST:
      return "DOMAIN_BROADCAST";
    case UniversalMessage_Domain_DOMAIN_VEHICLE_SECURITY:
      return "DOMAIN_VEHICLE_SECURITY";
    case UniversalMessage_Domain_DOMAIN_INFOTAINMENT:
      return "DOMAIN_INFOTAINMENT";
    default:
      return "UNKNOWN_DOMAIN";
  }
}

const char *generic_error_to_string(Errors_GenericError_E error) {
  switch (error) {
    case Errors_GenericError_E_GENERICERROR_NONE:
      return "NONE";
    case Errors_GenericError_E_GENERICERROR_UNKNOWN:
      return "UNKNOWN";
    case Errors_GenericError_E_GENERICERROR_CLOSURES_OPEN:
      return "CLOSURES_OPEN";
    case Errors_GenericError_E_GENERICERROR_ALREADY_ON:
      return "ALREADY_ON";
    case Errors_GenericError_E_GENERICERROR_DISABLED_FOR_USER_COMMAND:
      return "DISABLED_FOR_USER_COMMAND";
    case Errors_GenericError_E_GENERICERROR_VEHICLE_NOT_IN_PARK:
      return "VEHICLE_NOT_IN_PARK";
    case Errors_GenericError_E_GENERICERROR_UNAUTHORIZED:
      return "UNAUTHORIZED";
    case Errors_GenericError_E_GENERICERROR_NOT_ALLOWED_OVER_TRANSPORT:
      return "NOT_ALLOWED_OVER_TRANSPORT";
    default:
      return "UNKNOWN_ERROR";
  }
}

void log_destination(const char *tag, const char *prefix, const UniversalMessage_Destination *dest) {
  LOG_DEBUG("Destination: %s", prefix);
  LOG_DEBUG("  which_sub_destination: %d", dest->which_sub_destination);
  switch (dest->which_sub_destination) {
    case UniversalMessage_Destination_domain_tag:
      LOG_DEBUG("  domain: %s", domain_to_string(dest->sub_destination.domain));
      break;
    case UniversalMessage_Destination_routing_address_tag:
      LOG_DEBUG(
          "  routing_address: %s",
          format_hex(dest->sub_destination.routing_address.bytes, dest->sub_destination.routing_address.size).c_str());
      break;
    default:
      LOG_DEBUG("  unknown sub_destination");
  }
}

void log_session_info_request(const char *tag, const UniversalMessage_SessionInfoRequest *req) {
  LOG_DEBUG("  SessionInfoRequest:");
  LOG_VERBOSE("    public_key: %s", format_hex(req->public_key.bytes, req->public_key.size).c_str());
  LOG_VERBOSE("    challenge: %s", format_hex(req->challenge.bytes, req->challenge.size).c_str());
}

void log_session_info(const char *tag, const Signatures_SessionInfo *req) {
  LOG_DEBUG("SessionInfo:");
  LOG_VERBOSE("  counter: %" PRIu32, req->counter);
  LOG_VERBOSE("  publicKey: %s", format_hex(req->publicKey.bytes, req->publicKey.size).c_str());
  LOG_VERBOSE("  epoch: %s", format_hex(req->epoch, 16).c_str());
  LOG_VERBOSE("  clock_time: %" PRIu32, req->clock_time);
  LOG_VERBOSE("  status: %s",
              req->status == Signatures_Session_Info_Status_SESSION_INFO_STATUS_OK ? "OK" : "KEY_NOT_ON_WHITELIST");
}

void log_aes_gcm_personalized_signature_data(const char *tag,
                                             const Signatures_AES_GCM_Personalized_Signature_Data *data) {
  LOG_DEBUG("    AES_GCM_Personalized_Signature_Data:");
  LOG_VERBOSE("      epoch: %s", format_hex(data->epoch, 16).c_str());
  LOG_VERBOSE("      nonce: %s", format_hex(data->nonce, 12).c_str());
  LOG_VERBOSE("      counter: %" PRIu32, data->counter);
  LOG_VERBOSE("      expires_at: %" PRIu32, data->expires_at);
  LOG_VERBOSE("      tag: %s", format_hex(data->tag, 16).c_str());
}

void log_signature_data(const char *tag, const Signatures_SignatureData *sig) {
  LOG_DEBUG("  SignatureData:");
  LOG_DEBUG("    has_signer_identity: %s", sig->has_signer_identity ? "true" : "false");
  if (sig->has_signer_identity) {
    LOG_VERBOSE("    signer_identity: ");
    LOG_VERBOSE("      public_key: %s", format_hex(sig->signer_identity.identity_type.public_key.bytes,
                                                   sig->signer_identity.identity_type.public_key.size)
                                            .c_str());
  }
  LOG_DEBUG("    which_sig_type: %d", sig->which_sig_type);
  switch (sig->which_sig_type) {
    case Signatures_SignatureData_AES_GCM_Personalized_data_tag:
      log_aes_gcm_personalized_signature_data(tag, &sig->sig_type.AES_GCM_Personalized_data);
      return;
    case Signatures_SignatureData_session_info_tag_tag:
      LOG_VERBOSE(
          "    session_info_tag: %s",
          format_hex(sig->sig_type.session_info_tag.tag.bytes, sig->sig_type.session_info_tag.tag.size).c_str());
      return;
    case Signatures_SignatureData_HMAC_Personalized_data_tag:
      LOG_VERBOSE("    HMAC_Personalized_data: ");
      LOG_VERBOSE("      epoch: %s", format_hex(sig->sig_type.HMAC_Personalized_data.epoch, 16).c_str());
      LOG_VERBOSE("      counter: %" PRIu32, sig->sig_type.HMAC_Personalized_data.counter);
      LOG_VERBOSE("      expires_at: %" PRIu32, sig->sig_type.HMAC_Personalized_data.expires_at);
      LOG_VERBOSE("      tag: %s", format_hex(sig->sig_type.HMAC_Personalized_data.tag, 16).c_str());
      return;
    case Signatures_SignatureData_AES_GCM_Response_data_tag:
      LOG_VERBOSE("    AES_GCM_Response_data: ");
      LOG_VERBOSE("      nonce: %s", format_hex(sig->sig_type.AES_GCM_Response_data.nonce, 12).c_str());
      LOG_VERBOSE("      counter: %" PRIu32, sig->sig_type.AES_GCM_Response_data.counter);
      LOG_VERBOSE("      tag: %s", format_hex(sig->sig_type.AES_GCM_Response_data.tag, 16).c_str());
      return;
    default:
      LOG_DEBUG("    unknown sig_type");
      return;
  }
}

void log_information_request(const char *tag, const VCSEC_InformationRequest *msg) {
  LOG_DEBUG("VCSEC_InformationRequest:");
  LOG_DEBUG("  which_request: %d", msg->which_key);

  LOG_DEBUG("  informationRequestType: %s", information_request_type_to_string(msg->informationRequestType));
  LOG_VERBOSE("  publicKeySHA1: %s",
              format_hex(msg->key.keyId.publicKeySHA1.bytes, msg->key.keyId.publicKeySHA1.size).c_str());
  LOG_VERBOSE("  publicKey: %s", format_hex(msg->key.publicKey.bytes, msg->key.publicKey.size).c_str());
  LOG_VERBOSE("  slot: %" PRIu32, msg->key.slot);
}

void log_routable_message(const char *tag, const UniversalMessage_RoutableMessage *msg, const char *vehicle_id) {
  LOG_DEBUG("UniversalMessage_RoutableMessage:");
  LOG_DEBUG("  has_to_destination: %s", msg->has_to_destination ? "true" : "false");
  if (msg->has_to_destination) {
    log_destination(tag, "to_destination", &msg->to_destination);
  }

  LOG_DEBUG("  has_from_destination: %s", msg->has_from_destination ? "true" : "false");
  if (msg->has_from_destination) {
    log_destination(tag, "from_destination", &msg->from_destination);
  }

  LOG_DEBUG("  which_payload: %d", msg->which_payload);
  switch (msg->which_payload) {
    case UniversalMessage_RoutableMessage_protobuf_message_as_bytes_tag:
      LOG_DEBUG("  payload: protobuf_message_as_bytes (callback)");
      LOG_VERBOSE("    payload: %s",
                  format_hex(msg->payload.protobuf_message_as_bytes.bytes, msg->payload.protobuf_message_as_bytes.size)
                      .c_str());
      break;
    case UniversalMessage_RoutableMessage_session_info_request_tag:
      LOG_DEBUG("  payload: session_info_request");
      log_session_info_request(tag, &msg->payload.session_info_request);
      break;
    case UniversalMessage_RoutableMessage_session_info_tag:
      LOG_DEBUG("  payload: session_info (callback)");
      LOG_VERBOSE("    payload: %s",
                  format_hex(msg->payload.session_info.bytes, msg->payload.session_info.size).c_str());
      break;
    default:
      LOG_DEBUG("  payload: unknown");
      break;
  }

  LOG_DEBUG("  has_signedMessageStatus: %s", msg->has_signedMessageStatus ? "true" : "false");
  if (msg->has_signedMessageStatus) {
    log_message_status(tag, &msg->signedMessageStatus, vehicle_id);
  }

  LOG_DEBUG("  which_sub_sigData: %d", msg->which_sub_sigData);
  switch (msg->which_sub_sigData) {
    case UniversalMessage_RoutableMessage_signature_data_tag:
      log_signature_data(tag, &msg->sub_sigData.signature_data);
      break;
    default:
      LOG_DEBUG("  sub_sigData: unknown");
      break;
  }

  switch (msg->flags) {
    case UniversalMessage_Flags_FLAG_USER_COMMAND:
      LOG_DEBUG("  flags: FLAG_USER_COMMAND");
      break;
    case UniversalMessage_Flags_FLAG_ENCRYPT_RESPONSE:
      LOG_DEBUG("  flags: FLAG_ENCRYPT_RESPONSE");
      break;
    default:
      LOG_DEBUG("  flags: %" PRIu32, msg->flags);
      break;
  }

  if (msg->request_uuid.size > 0) {
    LOG_DEBUG("  request_uuid: %s", format_hex(msg->request_uuid.bytes, msg->request_uuid.size).c_str());
  }
  if (msg->uuid.size > 0) {
    LOG_DEBUG("  uuid: %s", format_hex(msg->uuid.bytes, msg->uuid.size).c_str());
  }
}

const char *closure_state_to_string(VCSEC_ClosureState_E state) {
  switch (state) {
    case VCSEC_ClosureState_E_CLOSURESTATE_CLOSED:
      return "CLOSED";
    case VCSEC_ClosureState_E_CLOSURESTATE_OPEN:
      return "OPEN";
    case VCSEC_ClosureState_E_CLOSURESTATE_AJAR:
      return "AJAR";
    case VCSEC_ClosureState_E_CLOSURESTATE_UNKNOWN:
      return "UNKNOWN";
    case VCSEC_ClosureState_E_CLOSURESTATE_FAILED_UNLATCH:
      return "FAILED_UNLATCH";
    case VCSEC_ClosureState_E_CLOSURESTATE_OPENING:
      return "OPENING";
    case VCSEC_ClosureState_E_CLOSURESTATE_CLOSING:
      return "CLOSING";
    default:
      return "UNKNOWN_STATE";
  }
}

const char *vehicle_lock_state_to_string(VCSEC_VehicleLockState_E state) {
  switch (state) {
    case VCSEC_VehicleLockState_E_VEHICLELOCKSTATE_UNLOCKED:
      return "UNLOCKED";
    case VCSEC_VehicleLockState_E_VEHICLELOCKSTATE_LOCKED:
      return "LOCKED";
    case VCSEC_VehicleLockState_E_VEHICLELOCKSTATE_INTERNAL_LOCKED:
      return "INTERNAL_LOCKED";
    case VCSEC_VehicleLockState_E_VEHICLELOCKSTATE_SELECTIVE_UNLOCKED:
      return "SELECTIVE_UNLOCKED";
    default:
      return "UNKNOWN_STATE";
  }
}

const char *vehicle_sleep_status_to_string(VCSEC_VehicleSleepStatus_E state) {
  switch (state) {
    case VCSEC_VehicleSleepStatus_E_VEHICLE_SLEEP_STATUS_UNKNOWN:
      return "UNKNOWN";
    case VCSEC_VehicleSleepStatus_E_VEHICLE_SLEEP_STATUS_AWAKE:
      return "AWAKE";
    case VCSEC_VehicleSleepStatus_E_VEHICLE_SLEEP_STATUS_ASLEEP:
      return "ASLEEP";
    default:
      return "UNKNOWN_STATE";
  }
}

const char *user_presence_to_string(VCSEC_UserPresence_E state) {
  switch (state) {
    case VCSEC_UserPresence_E_VEHICLE_USER_PRESENCE_UNKNOWN:
      return "UNKNOWN";
    case VCSEC_UserPresence_E_VEHICLE_USER_PRESENCE_NOT_PRESENT:
      return "NOT_PRESENT";
    case VCSEC_UserPresence_E_VEHICLE_USER_PRESENCE_PRESENT:
      return "PRESENT";
    default:
      return "UNKNOWN_STATE";
  }
}

void log_vehicle_status(const char *tag, const VCSEC_VehicleStatus *msg) {
  LOG_DEBUG("VCSEC_VehicleStatus:");
  LOG_DEBUG("  has_closureStatuses: %s", msg->has_closureStatuses ? "true" : "false");
  if (msg->has_closureStatuses) {
    LOG_DEBUG("  closureStatuses:");
    LOG_DEBUG("    frontDriverDoor: %s", closure_state_to_string(msg->closureStatuses.frontDriverDoor));
    LOG_DEBUG("    frontPassengerDoor: %s", closure_state_to_string(msg->closureStatuses.frontPassengerDoor));
    LOG_DEBUG("    rearDriverDoor: %s", closure_state_to_string(msg->closureStatuses.rearDriverDoor));
    LOG_DEBUG("    rearPassengerDoor: %s", closure_state_to_string(msg->closureStatuses.rearPassengerDoor));
    LOG_DEBUG("    rearTrunk: %s", closure_state_to_string(msg->closureStatuses.rearTrunk));
    LOG_DEBUG("    frontTrunk: %s", closure_state_to_string(msg->closureStatuses.frontTrunk));
    LOG_DEBUG("    chargePort: %s", closure_state_to_string(msg->closureStatuses.chargePort));
  }
  LOG_DEBUG("  vehicleLockState: %s", vehicle_lock_state_to_string(msg->vehicleLockState));
  LOG_DEBUG("  vehicleSleepStatus: %s", vehicle_sleep_status_to_string(msg->vehicleSleepStatus));
  LOG_DEBUG("  userPresence: %s", user_presence_to_string(msg->userPresence));
}

void log_vssec_signed_message_status(const char *tag, const VCSEC_SignedMessage_status *status) {
  LOG_INFO("  SignedMessage status:");
  LOG_INFO("    counter: %" PRIu32, status->counter);
  LOG_INFO("    signed_message_information: %s",
           vssec_signed_message_information_to_string(status->signedMessageInformation));
}

void log_vssec_whitelist_operation_status(const char *tag, const VCSEC_WhitelistOperation_status *status) {
  LOG_INFO("  WhitelistOperation status:");
  // has_signerOfOperation;
  if (status->has_signerOfOperation) {
    LOG_DEBUG("    signerOfOperation:");
    LOG_VERBOSE("      public_key: %s",
                format_hex(status->signerOfOperation.publicKeySHA1.bytes, status->signerOfOperation.publicKeySHA1.size)
                    .c_str());
  }
  LOG_INFO("    operation_status: %s", vcsec_operation_status_to_string(status->operationStatus));
  LOG_INFO("    information: %s",
           vssec_whitelist_operation_information_to_string(status->whitelistOperationInformation));
}

void log_vcsec_command_status(const char *tag, const VCSEC_CommandStatus *msg) {
  LOG_INFO("VCSEC_CommandStatus:");
  LOG_INFO("  commandStatus: %s", vcsec_operation_status_to_string(msg->operationStatus));

  LOG_INFO("  which_sub_message: %d", msg->which_sub_message);
  switch (msg->which_sub_message) {
    case VCSEC_CommandStatus_signedMessageStatus_tag:
      log_vssec_signed_message_status(tag, &msg->sub_message.signedMessageStatus);
      break;
    case VCSEC_CommandStatus_whitelistOperationStatus_tag:
      log_vssec_whitelist_operation_status(tag, &msg->sub_message.whitelistOperationStatus);
      break;
    default:
      LOG_DEBUG("  unknown sub_message");
  }
}

void carserver_result_reason_to_string(const char *tag, const CarServer_ResultReason *reason) {
  LOG_ERROR("  ResultReason:");
  LOG_ERROR("    which_reason: %d", reason->which_reason);
  switch (reason->which_reason) {
    case CarServer_ResultReason_plain_text_tag:
      LOG_ERROR("    plain_text: %s", reason->reason.plain_text);
      break;
    default:
      LOG_DEBUG("    unknown reason");
  }
}

const char *carserver_operation_status_to_string(CarServer_OperationStatus_E status) {
  switch (status) {
    case CarServer_OperationStatus_E_OPERATIONSTATUS_OK:
      return "OK";
    case CarServer_OperationStatus_E_OPERATIONSTATUS_ERROR:
      return "ERROR";
    default:
      return "UNKNOWN_STATUS";
  }
}

void log_charging_state(const char *tag, const CarServer_ChargeState_ChargingState &state) {
  const char *state_str = "Unknown";
  switch (state.which_type) {
    case CarServer_ChargeState_ChargingState_Unknown_tag:
      state_str = "Unknown";
      break;
    case CarServer_ChargeState_ChargingState_Disconnected_tag:
      state_str = "Disconnected";
      break;
    case CarServer_ChargeState_ChargingState_NoPower_tag:
      state_str = "NoPower";
      break;
    case CarServer_ChargeState_ChargingState_Starting_tag:
      state_str = "Starting";
      break;
    case CarServer_ChargeState_ChargingState_Charging_tag:
      state_str = "Charging";
      break;
    case CarServer_ChargeState_ChargingState_Complete_tag:
      state_str = "Complete";
      break;
    case CarServer_ChargeState_ChargingState_Stopped_tag:
      state_str = "Stopped";
      break;
    case CarServer_ChargeState_ChargingState_Calibrating_tag:
      state_str = "Calibrating";
      break;
  }
  LOG_DEBUG("Charging State: %s", state_str);
}

void log_charge_state(const char *tag, const CarServer_ChargeState &charge_state) {
  LOG_DEBUG("=== Charge State ===");

  if (charge_state.has_charging_state) {
    log_charging_state(tag, charge_state.charging_state);
  }

  if (charge_state.which_optional_battery_level) {
    LOG_DEBUG("Battery Level: %" PRId32 "%%", charge_state.optional_battery_level.battery_level);
  }

  if (charge_state.which_optional_battery_range) {
    LOG_DEBUG("Battery Range: %.1f", charge_state.optional_battery_range.battery_range);
  }

  if (charge_state.which_optional_charger_power) {
    LOG_DEBUG("Charger Power: %" PRId32, charge_state.optional_charger_power.charger_power);
  }

  if (charge_state.which_optional_charge_rate_mph) {
    LOG_DEBUG("Charge Rate: %" PRId32 " mph", charge_state.optional_charge_rate_mph.charge_rate_mph);
  }

  if (charge_state.which_optional_minutes_to_full_charge) {
    LOG_DEBUG("Minutes to Full: %" PRId32, charge_state.optional_minutes_to_full_charge.minutes_to_full_charge);
  }

  if (charge_state.which_optional_minutes_to_charge_limit) {
    LOG_DEBUG("Minutes to Charge Limit: %" PRId32,
              charge_state.optional_minutes_to_charge_limit.minutes_to_charge_limit);
  }

  if (charge_state.which_optional_charger_voltage) {
    LOG_DEBUG("Charger Voltage: %" PRId32, charge_state.optional_charger_voltage.charger_voltage);
  }

  if (charge_state.which_optional_charger_pilot_current) {
    LOG_DEBUG("Charger Pilot Current: %" PRId32, charge_state.optional_charger_pilot_current.charger_pilot_current);
  }

  if (charge_state.which_optional_charger_actual_current) {
    LOG_DEBUG("Charger Actual Current: %" PRId32, charge_state.optional_charger_actual_current.charger_actual_current);
  }

  if (charge_state.which_optional_charge_current_request) {
    LOG_DEBUG("Charge Current Request: %" PRId32, charge_state.optional_charge_current_request.charge_current_request);
  }

  if (charge_state.which_optional_charge_current_request_max) {
    LOG_DEBUG("Charge Current Request Max: %" PRId32,
              charge_state.optional_charge_current_request_max.charge_current_request_max);
  }

  if (charge_state.which_optional_user_charge_enable_request) {
    LOG_DEBUG("User Charge Enable Request: %s",
              charge_state.optional_user_charge_enable_request.user_charge_enable_request ? "true" : "false");
  }

  if (charge_state.which_optional_charge_enable_request) {
    LOG_DEBUG("Charge Enable Request: %s",
              charge_state.optional_charge_enable_request.charge_enable_request ? "true" : "false");
  }

  if (charge_state.which_optional_charge_port_door_open) {
    LOG_DEBUG("Charge Port Door Open: %s",
              charge_state.optional_charge_port_door_open.charge_port_door_open ? "true" : "false");
  }

  if (charge_state.which_optional_charge_port_cold_weather_mode) {
    LOG_DEBUG("Charge Port Cold Weather Mode: %s",
              charge_state.optional_charge_port_cold_weather_mode.charge_port_cold_weather_mode ? "true" : "false");
  }

  if (charge_state.which_optional_charge_cable_unlatched) {
    LOG_DEBUG("Charge Cable Unlatched: %s",
              charge_state.optional_charge_cable_unlatched.charge_cable_unlatched ? "true" : "false");
  }

  if (charge_state.which_optional_charger_phases) {
    LOG_DEBUG("Charger Phases: %" PRId32, charge_state.optional_charger_phases.charger_phases);
  }

  if (charge_state.which_optional_charge_port_color) {
    LOG_DEBUG("Charge Port Color: %d", static_cast<int>(charge_state.optional_charge_port_color.charge_port_color));
  }

  if (charge_state.which_optional_charge_limit_reason) {
    LOG_DEBUG("Charge Limit Reason: %d",
              static_cast<int>(charge_state.optional_charge_limit_reason.charge_limit_reason));
  }

  if (charge_state.has_managed_charging_state) {
    LOG_DEBUG("Managed Charging State present");
    if (charge_state.managed_charging_state.has_charge_on_solar_state) {
      LOG_DEBUG("Charge On Solar State: %d", charge_state.managed_charging_state.charge_on_solar_state.which_state);
    }
    if (charge_state.managed_charging_state.which_optional_minutes_to_lower_limit) {
      LOG_DEBUG("Managed Charging Minutes to Lower Limit: %" PRId32,
                charge_state.managed_charging_state.optional_minutes_to_lower_limit.minutes_to_lower_limit);
    }
  }

  if (charge_state.which_optional_outlet_state) {
    LOG_DEBUG("Outlet State: %d", static_cast<int>(charge_state.optional_outlet_state.outlet_state));
  }

  if (charge_state.which_optional_power_feed_state) {
    LOG_DEBUG("Power Feed State: %d", static_cast<int>(charge_state.optional_power_feed_state.power_feed_state));
  }
}

void log_carserver_response(const char *tag, const CarServer_Response *msg) {
  if (!msg) {
    LOG_DEBUG("CarServerResponse: NULL");
    return;
  }

  LOG_DEBUG("CarServerResponse:");
  LOG_DEBUG("  has_actionStatus: %d", msg->has_actionStatus);
  LOG_DEBUG("  which_response_msg: %d", msg->which_response_msg);

  if (msg->has_actionStatus) {
    if (msg->actionStatus.result != CarServer_OperationStatus_E_OPERATIONSTATUS_OK) {
      LOG_ERROR("  ActionStatus:");
      LOG_ERROR("    result: %s", carserver_operation_status_to_string(msg->actionStatus.result));
      if (msg->actionStatus.has_result_reason) {
        carserver_result_reason_to_string(tag, &msg->actionStatus.result_reason);
      }
    } else {
      LOG_DEBUG("  ActionStatus:");
      LOG_DEBUG("    result: %s", carserver_operation_status_to_string(msg->actionStatus.result));
    }
  }

  switch (msg->which_response_msg) {
    case CarServer_Response_vehicleData_tag:
      LOG_DEBUG("  vehicleData:");

      // Add this before all your has_X checks
      LOG_DEBUG("    VehicleData size: %zu", sizeof(msg->response_msg.vehicleData));

      if (msg->response_msg.vehicleData.has_charge_state) {
        log_charge_state(tag, msg->response_msg.vehicleData.charge_state);
      }

      if (msg->response_msg.vehicleData.has_climate_state) {
        LOG_DEBUG("  Climate State:");
        if (msg->response_msg.vehicleData.climate_state.which_optional_inside_temp_celsius) {
          LOG_DEBUG("    Inside Temp: %.1f",
                    msg->response_msg.vehicleData.climate_state.optional_inside_temp_celsius.inside_temp_celsius);
        }
        if (msg->response_msg.vehicleData.climate_state.which_optional_outside_temp_celsius) {
          LOG_DEBUG("    Outside Temp: %.1f",
                    msg->response_msg.vehicleData.climate_state.optional_outside_temp_celsius.outside_temp_celsius);
        }
        if (msg->response_msg.vehicleData.climate_state.which_optional_is_climate_on) {
          LOG_DEBUG("    HVAC On: %s", msg->response_msg.vehicleData.climate_state.optional_is_climate_on.is_climate_on
                                           ? "true"
                                           : "false");
        }
      }

      if (msg->response_msg.vehicleData.has_drive_state) {
        LOG_DEBUG("  Drive State:");
        // Shift state might be an enum or int in a union, checking common pattern
        if (msg->response_msg.vehicleData.drive_state.which_optional_speed_float) {
          LOG_DEBUG("    Speed: %.1f", msg->response_msg.vehicleData.drive_state.optional_speed_float.speed_float);
        }
        if (msg->response_msg.vehicleData.drive_state.which_optional_power) {
          LOG_DEBUG("    Power: %" PRId32, msg->response_msg.vehicleData.drive_state.optional_power.power);
        }
      }

      if (msg->response_msg.vehicleData.has_location_state) {
        LOG_DEBUG("  Location State: present");
      }

      if (msg->response_msg.vehicleData.has_closures_state) {
        LOG_DEBUG("  Closures State: present");
      }

      if (msg->response_msg.vehicleData.has_tire_pressure_state) {
        LOG_DEBUG("  Tire Pressure State:");
        if (msg->response_msg.vehicleData.tire_pressure_state.which_optional_tpms_pressure_fl) {
          LOG_DEBUG("    Front Left: %.2f",
                    msg->response_msg.vehicleData.tire_pressure_state.optional_tpms_pressure_fl.tpms_pressure_fl);
        }
        if (msg->response_msg.vehicleData.tire_pressure_state.which_optional_tpms_pressure_fr) {
          LOG_DEBUG("    Front Right: %.2f",
                    msg->response_msg.vehicleData.tire_pressure_state.optional_tpms_pressure_fr.tpms_pressure_fr);
        }
        if (msg->response_msg.vehicleData.tire_pressure_state.which_optional_tpms_pressure_rl) {
          LOG_DEBUG("    Rear Left: %.2f",
                    msg->response_msg.vehicleData.tire_pressure_state.optional_tpms_pressure_rl.tpms_pressure_rl);
        }
        if (msg->response_msg.vehicleData.tire_pressure_state.which_optional_tpms_pressure_rr) {
          LOG_DEBUG("    Rear Right: %.2f",
                    msg->response_msg.vehicleData.tire_pressure_state.optional_tpms_pressure_rr.tpms_pressure_rr);
        }
      }

      break;
    case CarServer_Response_getSessionInfoResponse_tag:
      LOG_DEBUG("  getSessionInfoResponse:");
      log_session_info(tag, &msg->response_msg.getSessionInfoResponse);
      break;
    case CarServer_Response_getNearbyChargingSites_tag:
      LOG_DEBUG("  getNearbyChargingSites:");
      break;
    case CarServer_Response_ping_tag:
      LOG_DEBUG("  ping:");
      LOG_DEBUG("    ping: %" PRId32, msg->response_msg.ping.ping_id);
      break;
    default:
      // do nothing
      break;
  }
}

}  // namespace TeslaBLE
