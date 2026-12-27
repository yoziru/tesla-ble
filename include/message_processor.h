/**
 * @file message_processor.h
 * @brief Ordered message processing to prevent race conditions
 *
 * This class provides a queue-based message processor that ensures
 * messages are processed in the order they are received, preventing
 * race conditions between error handling and session info processing.
 */

#pragma once

#include <queue>
#include <mutex>
#include <memory>
#include <functional>
#include "universal_message.pb.h"

namespace TeslaBLE {

/**
 * @brief Message processor with guaranteed order preservation
 *
 * Messages are queued and processed sequentially to prevent race conditions
 * that were causing issues like:
 * - ERROR_INVALID_SIGNATURE followed by immediate SessionInfo with cleared error state
 * - Session update being processed before error state could be checked
 */
class MessageProcessor {
 public:
  // The message is the processor's own copy; the handler may change it in place.
  using MessageHandler = std::function<void(UniversalMessage_RoutableMessage &)>;

  /**
   * @brief Constructor with message handler
   * @param handler Function to handle processed messages
   */
  explicit MessageProcessor(MessageHandler handler);

  /**
   * @brief Destructor
   */
  ~MessageProcessor();

  /**
   * @brief Queue a message for processing
   * @param msg Message to queue
   */
  void queue_message(const UniversalMessage_RoutableMessage &msg);

  /**
   * @brief Process all queued messages
   *
   * This should be called regularly to process messages in order.
   * Returns the number of messages processed.
   */
  size_t process_messages();
  void clear();

 private:
  // Messages are processed on every loop, so a long backlog means something is
  // stuck; at ~750 bytes each, 1000 would need far more heap than an ESP32 has.
  static constexpr size_t MAX_QUEUE_SIZE = 16;
  MessageHandler message_handler_;
  std::queue<UniversalMessage_RoutableMessage> message_queue_;
  mutable std::mutex queue_mutex_;
  uint64_t generation_{0};
};

}  // namespace TeslaBLE
