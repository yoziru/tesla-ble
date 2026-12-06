#include "crypto_context.h"

// Taking the member's address forces the linker to pull in the ECDH path,
// so a missing Mbed TLS / PSA symbol fails the build.
extern "C" void app_main(void) { [[maybe_unused]] auto ecdh = &TeslaBLE::CryptoContext::perform_tesla_ecdh; }
