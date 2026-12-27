# Changelog

## Unreleased

### Changed

- The receive path needs about 4 KB less stack: the vehicle data reply and the
  received messages are held on the heap, a reply is decrypted in place, and the
  1 KB log buffer is only reserved when no log callback is set.
  `MessageProcessor::MessageHandler` now takes a non-const reference.

### Fixed

- `ERROR_TIME_EXPIRED` refreshes that domain's session clock and signs the
  in-flight command once. An infotainment fault must name the request UUID
  that is in flight; a late fault for an earlier request is dropped. VCSEC
  faults still apply when the car omits the UUID. Session info attached to
  the fault is applied and the command is signed again immediately. A
  handshake that does not answer within 3 seconds ends the command, instead
  of resending the expired ciphertext or the session request for the full
  retry budget. A second fault, after the new signature has been sent, ends
  the command. A duplicate while that refresh is still in progress does not
  use up the retry. A fault from another domain does not cancel a VCSEC
  command; an infotainment reply still accepts the fault. A reply that is
  merely slow is not treated as expiry: the car checks `expires_at` when it
  accepts the request. Chunks of a reply, and a complete reply that matches
  the request, postpone the resend. Unrelated frames do not, and the wait
  cannot be postponed past `COMMAND_TIMEOUT`.
- A command that receives no reply is resent once, then ends. That matches
  vehicle-command: a wait timeout may have succeeded, so `ShouldRetry` is
  false, and BLE only discards a partial buffer after a one-second gap
  between chunks. Chunks of a reply still postpone the wait.
- Authenticated requests are given a 10-second lifetime. vehicle-command's
  5-second default applies only when the caller sets no deadline;
  `session.authorize` otherwise uses the full context deadline. This client
  signs before the asynchronous BLE flush, so the lifetime covers that delay.
- A signed-message fault is handled even when `operation_status` is left
  unset, matching `protocol.GetError`.
- Warning and error lines for these faults include the VIN's last six
  characters, so two cars in one process can be told apart.
- Saved sessions are reused after a restart. The old age check compared the car's
  clock with Unix time, so a host with the right time rejected every session, and
  a host without it could load an out-of-date one (#154). A session is now stored
  with the host's save time, and is reused for up to an hour when the host clock
  is set. Sessions saved by earlier releases are renewed once.
- A session is dropped when the car no longer knows the key.

## 6.7.0

### Added

- Infotainment replies can be zlib-compressed, which avoids
  `RESPONSE_MTU_EXCEEDED` on larger responses (#142).

## 6.6.1

### Fixed

- A `RESPONSE_MTU_EXCEEDED` fault with no payload now fails the in-flight command
  once, even when its authentication tag does not verify. It used to be dropped,
  and the command was resent until the retries ran out.

## 6.6.0

Crypto now goes through the PSA Crypto API, so the library builds on Mbed TLS
3.6 (ESP-IDF 5.3+) and Mbed TLS 4.x (ESP-IDF 6). Saved private keys keep the
same PEM format, so upgrading or downgrading keeps pairing.

### Breaking changes

- Removed `CryptoContext::get_private_key_context()`, `get_ecdh_context()` and
  `get_drbg_context()`.
- `CryptoUtils::generate_random_bytes()` no longer takes a
  `mbedtls_ctr_drbg_context *`; it uses the PSA random generator.
- Needs ESP-IDF 5.3 or later (Mbed TLS 3.6).

### Added

- `Vehicle::set_correlated_charge_state_callback()` reports a charge state only
  for an authenticated reply to the active request, at most once per request
  (#126).

### Fixed

- Retained RX data is bounded to one frame after a failed recovery (#141).

### Notes

- PSA keys are shared by the whole process. Without Mbed TLS threading
  (`MBEDTLS_THREADING_C`), don't call the library from more than one thread at
  once. See "Dependencies" in the README.
- `get_vin_advertisement_name()` returns an empty string if PSA Crypto fails to
  initialise.

## 6.5.0

### Added

- Add, remove and read precondition schedules (#128).

### Fixed

- An empty VCSEC reply now completes RKE and closure actions such as lock,
  unlock, and trunk, instead of resending them (#135, fixes #134).
- Step timers start when a command becomes runnable, not when it is queued
  (#127).

## 6.4.1

### Fixed

- A `RESPONSE_MTU_EXCEEDED` reply from the car now fails the in-flight command
  once, with a permanent, may-have-succeeded error, instead of resending the
  same request up to five times.

## 6.4.0

### Added

- `InfotainmentPollPolicy::begin_probe_window()` and `probe_window_active()`
  (C++ and Python): opt-in bounded awake-cadence polling without changing idle
  timing or wake policy.

## 6.0.0

This release moves the shared host logic into the library and cleans up the
public API. It is a breaking release; see "Breaking changes" below.

### Added

- Python bindings (`bindings/python`, PyPI package `tesla-ble`): the full
  `Vehicle` state machine with subclassable `BleAdapter`/`StorageAdapter`,
  state callbacks delivered as plain dicts, a log bridge and a
  `SimulatedVehicle` test double. Used by the Home Assistant integration
  [yoziru/ha-tesla-ble](https://github.com/yoziru/ha-tesla-ble).
- `state_text`: enum/tag -> text and flag conversions (moved from
  esphome-tesla-ble), including closure state helpers.
- `InfotainmentPollPolicy` (moved from esphome-tesla-ble): decides the
  infotainment polling cadence and wake policy from vehicle state.
- `Vehicle::has_private_key()`: pairing state for hosts.
- `Vehicle::pending_command_count()`: queued + in-flight commands, so hosts
  can avoid disconnecting while work is pending.
- All high-level actions accept an `OperationResultCallback` and report
  success / skipped / failure with a rich `CommandError`.
- Successful actions queue a follow-up poll for the state they changed
  (VCSEC / charge / climate / closures, `NO_WAKE_SKIP`), so hosts converge
  without their own refresh bookkeeping.
- `Vehicle::vcsec_poll(WakePolicy)`; `wake()` takes a result callback.
- `BleAdapter::connect`/`disconnect` are now optional (default no-ops); the
  library never calls them, hosts own the connection lifecycle.
- VIN helpers recognize all advertised name schemes: `S<16 hex>C/R/D/P`
  and the 2023+ `Tesla <last 6 of VIN>`.

### Breaking changes

- Removed the legacy `Vehicle::send_command` and `send_command_bool`
  overloads. Use `send_command_result` (or a high-level action method).
- `Client` is no longer movable (moving left its peers aliasing the
  moved-from crypto context).
- `Vehicle::rx_buffer_` is private; tests use `rx_buffer_for_testing()`.
- `Vehicle::get_command_queue_for_testing()` returns a mutable reference.

### Changed

- `vehicle.h` includes `polling_policy.h`, which now defines `WakePolicy`
  (the enum moved there from `vehicle.h`).
