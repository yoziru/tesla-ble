# Define generated files directory - used by both ESP-IDF and standalone builds
set(GENERATED_INCLUDE_DIR "${CMAKE_CURRENT_SOURCE_DIR}/generated/include")
set(GENERATED_SRC_DIR "${CMAKE_CURRENT_SOURCE_DIR}/generated/src")

# Common source files across all builds
set(TESLABLE_SRCS
    "src/charging_power.cpp"
    "src/client.cpp"
    "src/crypto_context.cpp"
    "src/errors.cpp"
    "src/message_builders.cpp"
    "src/message_processor.cpp"
    "src/peer.cpp"
    "src/state_text.cpp"
    "src/tb_logging.cpp"
    "src/tb_utils.cpp"
    "src/vehicle.cpp"
    "src/vin_utils.cpp"
    "src/logging_bridge.cpp"
)

# Protobuf generated source files
set(TESLABLE_PROTO_SRCS
    "${GENERATED_SRC_DIR}/car_server.pb.c"
    "${GENERATED_SRC_DIR}/common.pb.c"
    "${GENERATED_SRC_DIR}/errors.pb.c"
    "${GENERATED_SRC_DIR}/google/protobuf/timestamp.pb.c"
    "${GENERATED_SRC_DIR}/keys.pb.c"
    "${GENERATED_SRC_DIR}/managed_charging.pb.c"
    "${GENERATED_SRC_DIR}/signatures.pb.c"
    "${GENERATED_SRC_DIR}/universal_message.pb.c"
    "${GENERATED_SRC_DIR}/vcsec.pb.c"
    "${GENERATED_SRC_DIR}/vehicle.pb.c"
)

# Public headers
set(TESLABLE_PUBLIC_HEADERS
    include/charging_power.h
    include/adapters.h
    include/client.h
    include/command_error.h
    include/crypto_context.h
    include/defs.h
    include/errors.h
    include/message_builders.h
    include/message_processor.h
    include/peer.h
    include/polling_policy.h
    include/sliding_window.h
    include/state_text.h
    include/tb_logging.h
    include/tb_utils.h
    include/vehicle.h
    include/vin_utils.h
)

# Detect if we're being used as an ESP-IDF component
# ESP-IDF sets IDF_PATH and includes component.cmake before processing CMakeLists.txt
if(DEFINED ENV{IDF_PATH} AND COMMAND idf_component_register)
    # ============================================================================
    # ESP-IDF Component Mode
    # ============================================================================
    # ESP-IDF runs CMakeLists.txt twice:
    # 1. In script mode to extract requirements (CMAKE_SCRIPT_MODE_FILE is set)
    # 2. In normal mode during actual build
    
    if(CMAKE_SCRIPT_MODE_FILE)
        # Script mode: register with minimal info for dependency resolution
        idf_component_register(
            SRCS ${TESLABLE_SRCS}
            INCLUDE_DIRS "include"
            REQUIRES mbedtls
        )
    else()
        # Normal build mode: fetch dependencies and build with prebuilt protobuf sources
        include(FetchContent)
        
        # Use FetchContent_Populate to avoid adding nanopb's build targets
        # which conflict with ESP-IDF's build system
        if(POLICY CMP0169)
            cmake_policy(SET CMP0169 OLD)
        endif()
        
        FetchContent_Declare(
            nanopb
            GIT_REPOSITORY https://github.com/nanopb/nanopb.git
            GIT_TAG 0.4.9.3
            GIT_SHALLOW TRUE
        )
        FetchContent_GetProperties(nanopb)
        if(NOT nanopb_POPULATED)
            FetchContent_Populate(nanopb)
        endif()
        
        # Nanopb library sources (must be defined after nanopb is populated)
        set(TESLABLE_NANOPB_SRCS
            "${nanopb_SOURCE_DIR}/pb_common.c"
            "${nanopb_SOURCE_DIR}/pb_decode.c"
            "${nanopb_SOURCE_DIR}/pb_encode.c"
        )
        
        idf_component_register(
            SRCS
                ${TESLABLE_SRCS}
                ${TESLABLE_PROTO_SRCS}
                ${TESLABLE_NANOPB_SRCS}
            INCLUDE_DIRS
                "include"
                "${GENERATED_INCLUDE_DIR}"
                "${nanopb_SOURCE_DIR}"
            REQUIRES
                mbedtls
        )
    endif()

else()
    # ============================================================================
    # Standalone CMake Build Mode
    # ============================================================================
    
    cmake_minimum_required(VERSION 3.22)

    include(FetchContent)
    file(READ "${CMAKE_CURRENT_SOURCE_DIR}/VERSION" TESLABLE_VERSION)
    string(STRIP "${TESLABLE_VERSION}" TESLABLE_VERSION)
    project(TeslaBLE
            VERSION ${TESLABLE_VERSION}
            DESCRIPTION "CPP Tesla BLE Library"
            LANGUAGES CXX C
    )
    set(CMAKE_EXPORT_COMPILE_COMMANDS ON)
    set(CMAKE_CXX_STANDARD 23)
    set(CMAKE_CXX_STANDARD_REQUIRED ON)
    set(CMAKE_CXX_EXTENSIONS OFF)
    
    # Enable strict standard compliance
    if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
        add_compile_options(-pedantic -Werror=vla)
    endif()
    
    # Disable mbedtls tests/programs/examples
    set(MBEDTLS_AS_SUBPROJECT ON)
    set(ENABLE_PROGRAMS OFF CACHE BOOL "" FORCE)
    set(ENABLE_TESTING OFF CACHE BOOL "" FORCE)
    set(BUILD_EXAMPLES OFF CACHE BOOL "" FORCE)

    # nanopb's generator target shells out to a real protoc (and its
    # find_program check can latch onto its own wrapper script). Our protobuf
    # code is pre-generated under generated/, so skip it entirely - this keeps
    # protoc out of the build environment (e.g. manylinux wheel builds).
    set(nanopb_BUILD_GENERATOR OFF CACHE BOOL "" FORCE)
    
    FetchContent_Declare(
        nanopb
        GIT_REPOSITORY https://github.com/nanopb/nanopb.git
        GIT_TAG 0.4.9.3
        GIT_SHALLOW TRUE
    )
    # Host builds default to the ESP-IDF 5.x fork; CI also builds against
    # Mbed TLS 4.x (TF-PSA-Crypto), which ESP-IDF 6 ships.
    set(TESLABLE_MBEDTLS_REPO https://github.com/espressif/mbedtls.git CACHE STRING "Mbed TLS git repository")
    set(TESLABLE_MBEDTLS_TAG mbedtls-3.6.8-idf CACHE STRING "Mbed TLS git tag")
    FetchContent_Declare(
        mbedtls
        GIT_REPOSITORY ${TESLABLE_MBEDTLS_REPO}
        GIT_TAG ${TESLABLE_MBEDTLS_TAG}
        GIT_SHALLOW TRUE
    )
    FetchContent_MakeAvailable(nanopb mbedtls)

    set(CMAKE_MODULE_PATH ${nanopb_SOURCE_DIR}/extra)
    find_package(Nanopb REQUIRED)

    # Nanopb library sources (must be defined after nanopb is available)
    set(TESLABLE_NANOPB_SRCS
        "${nanopb_SOURCE_DIR}/pb_common.c"
        "${nanopb_SOURCE_DIR}/pb_decode.c"
        "${nanopb_SOURCE_DIR}/pb_encode.c"
    )

    add_library(TeslaBLE STATIC
        ${TESLABLE_SRCS}
        ${TESLABLE_PROTO_SRCS}
        ${TESLABLE_NANOPB_SRCS}
    )

    target_include_directories(TeslaBLE
        PRIVATE
             src/
             ${GENERATED_INCLUDE_DIR}
             ${GENERATED_SRC_DIR}
             ${NANOPB_INCLUDE_DIRS}
             ${nanopb_SOURCE_DIR}
        PUBLIC
             include/
             ${GENERATED_INCLUDE_DIR}
             ${NANOPB_INCLUDE_DIRS}
     )
    
    # Mbed TLS 4.x moved the crypto library into TF-PSA-Crypto (tfpsacrypto).
    if(TARGET tfpsacrypto)
        target_link_libraries(TeslaBLE PUBLIC tfpsacrypto mbedtls mbedx509)
    else()
        target_link_libraries(TeslaBLE PUBLIC mbedcrypto mbedtls mbedx509)
    endif()

    # Uses zlib when it is found; without it the library builds as before and
    # never offers compressed replies.
    option(TESLABLE_WITH_ZLIB "Offer and inflate zlib-compressed vehicle data replies if zlib is found" ON)
    if(TESLABLE_WITH_ZLIB)
        find_package(ZLIB)
        if(ZLIB_FOUND)
            target_link_libraries(TeslaBLE PUBLIC ZLIB::ZLIB)
            target_compile_definitions(TeslaBLE PUBLIC TESLABLE_HAS_ZLIB=1)
        else()
            message(STATUS "TeslaBLE: zlib not found, building without compressed vehicle data replies")
        endif()
    endif()

    # Strict warnings for the library's own C++ sources. Scoped to this target and
    # language so third-party deps (mbedtls, nanopb) and generated .pb.c files are
    # unaffected. -Wno-format-nonliteral allows variadic log-forwarding helpers.
    # Host ABIs still miss xtensa-only int32_t/long mismatches; use PRI macros
    # from <cinttypes> for fixed-width values.
    if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
        target_compile_options(TeslaBLE PRIVATE
            $<$<COMPILE_LANGUAGE:CXX>:-Wall -Wformat=2 -Wno-format-nonliteral -Werror>
        )
    endif()

    set_target_properties(TeslaBLE PROPERTIES PUBLIC_HEADER "${TESLABLE_PUBLIC_HEADERS}")
    
    # Only build tests if this is the main project
    if(CMAKE_PROJECT_NAME STREQUAL PROJECT_NAME)
        # Enable testing
        enable_testing()
        
        # Add tests subdirectory
        add_subdirectory(tests)
    endif()
endif()
