#pragma once

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <vector>

inline uint32_t host_unix_time() {
  return static_cast<uint32_t>(
      std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch()).count());
}

// The stored form of a session: version, save time, SessionInfo protobuf.
inline std::vector<uint8_t> make_stored_session(const uint8_t *session_info, size_t length,
                                                uint32_t saved_at = host_unix_time()) {
  std::vector<uint8_t> blob = {1, static_cast<uint8_t>(saved_at >> 24), static_cast<uint8_t>(saved_at >> 16),
                               static_cast<uint8_t>(saved_at >> 8), static_cast<uint8_t>(saved_at)};
  blob.insert(blob.end(), session_info, session_info + length);
  return blob;
}
