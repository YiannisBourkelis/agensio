cmake_minimum_required(VERSION 3.24)
project(agensio VERSION 0.1.0 LANGUAGES CXX)
set(AGENSIO_VERSION_STRING "0.1.0-alpha.175")  # what `agensio -v`, the status command and the release tag say

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
  set(CMAKE_BUILD_TYPE Release CACHE STRING "Build type" FORCE)
endif()

option(AGENSIO_TLS "Build TLS support (requires OpenSSL)" ON)
option(AGENSIO_TESTS "Build unit tests" ON)
option(AGENSIO_NATIVE "Compile for the build machine's CPU (-march=native)" OFF)
option(AGENSIO_HARDEN "Hardened build: stack protector, fortify, hardened std library, zero-init locals, RELRO/PIE" ON)
set(AGENSIO_SANITIZE "" CACHE STRING "Sanitizers for all targets, e.g. address,undefined")
option(AGENSIO_FUZZ "Build libFuzzer targets (needs clang with libFuzzer, e.g. brew llvm)" OFF)
option(AGENSIO_HARDEN_ZERO_INIT "Part of AGENSIO_HARDEN: zero-initialise automatic variables (-ftrivial-auto-var-init=zero)" ON)
option(AGENSIO_HTTPARENA "Compile the HttpArena benchmark handler (handler = \"httparena\", bench/httparena/); never in a release build" OFF)
option(AGENSIO_INTEROP "Compile the QUIC interop runner's hq-interop protocol and the SSLKEYLOGFILE export (bench/quic-interop/); never in a release build" OFF)

# ---------------------------------------------------------------- asio (standalone, header-only)
find_path(ASIO_INCLUDE_DIR asio.hpp
  HINTS ${ASIO_ROOT} $ENV{ASIO_ROOT}
  PATHS /opt/homebrew/include /usr/local/include /usr/include)
if(NOT ASIO_INCLUDE_DIR)
  message(STATUS "asio not found on the system, fetching asio-1-38-2 from GitHub")
  include(FetchContent)
  FetchContent_Declare(asio
    GIT_REPOSITORY https://github.com/chriskohlhoff/asio.git
    GIT_TAG        asio-1-38-2
    GIT_SHALLOW    TRUE)
  FetchContent_MakeAvailable(asio)
  set(ASIO_INCLUDE_DIR ${asio_SOURCE_DIR}/asio/include)
endif()
message(STATUS "asio include dir: ${ASIO_INCLUDE_DIR}")

find_package(Threads REQUIRED)
add_library(asio INTERFACE)
target_include_directories(asio SYSTEM INTERFACE ${ASIO_INCLUDE_DIR})
target_compile_definitions(asio INTERFACE ASIO_STANDALONE ASIO_NO_DEPRECATED
  $<$<PLATFORM_ID:Windows>:_WIN32_WINNT=0x0A00>)
target_link_libraries(asio INTERFACE Threads::Threads)

# ---------------------------------------------------------------- toml++ (vendored, header-only)
add_library(tomlplusplus INTERFACE)
target_include_directories(tomlplusplus SYSTEM INTERFACE ${CMAKE_CURRENT_SOURCE_DIR}/third_party/tomlplusplus)
target_compile_definitions(tomlplusplus INTERFACE TOML_LANG_MINOR=0)  # the language of a configuration stays TOML 1.0; the library reads 1.1 unless told

# ---------------------------------------------------------------- OpenSSL (optional)
set(AGENSIO_HAS_TLS OFF)
if(AGENSIO_TLS)
  if(APPLE AND NOT OPENSSL_ROOT_DIR)
    execute_process(COMMAND brew --prefix openssl@3 OUTPUT_VARIABLE _brew_ssl
                    OUTPUT_STRIP_TRAILING_WHITESPACE ERROR_QUIET)
    if(_brew_ssl)
      set(OPENSSL_ROOT_DIR ${_brew_ssl})
    endif()
  endif()
  find_package(OpenSSL)
  if(OpenSSL_FOUND)
    set(AGENSIO_HAS_TLS ON)
    message(STATUS "TLS enabled with OpenSSL ${OPENSSL_VERSION}")
  else()
    message(WARNING "OpenSSL not found; building without TLS")
  endif()
endif()

# ---------------------------------------------------------------- libxcrypt (Basic authentication)
# Password checks for [[site.auth]] (docs/design-site-operations.md section 25) use the
# system's libxcrypt (crypt_rn: yescrypt, bcrypt, sha-crypt) and OpenSSL's HMAC; without
# both, authentication is compiled out and a configuration that asks for it is refused.
set(AGENSIO_HAS_AUTH OFF)
find_path(XCRYPT_INCLUDE_DIR crypt.h)
find_library(XCRYPT_LIBRARY NAMES crypt)
if(AGENSIO_HAS_TLS AND XCRYPT_INCLUDE_DIR AND XCRYPT_LIBRARY)
  include(CheckSymbolExists)
  set(CMAKE_REQUIRED_INCLUDES ${XCRYPT_INCLUDE_DIR})
  set(CMAKE_REQUIRED_LIBRARIES ${XCRYPT_LIBRARY})
  check_symbol_exists(crypt_rn crypt.h AGENSIO_HAVE_CRYPT_RN)
  unset(CMAKE_REQUIRED_INCLUDES)
  unset(CMAKE_REQUIRED_LIBRARIES)
  if(AGENSIO_HAVE_CRYPT_RN)
    set(AGENSIO_HAS_AUTH ON)
    message(STATUS "Basic authentication enabled (libxcrypt ${XCRYPT_LIBRARY})")
  endif()
endif()
if(NOT AGENSIO_HAS_AUTH)
  message(STATUS "Basic authentication disabled: needs libxcrypt (crypt_rn) and OpenSSL")
endif()

# ---------------------------------------------------------------- HTTP/3 (phase I, docs/design-http3.md)
# Our own QUIC transport over OpenSSL 3.5's QUIC TLS API (SSL_set_quic_tls_cbs) and its
# primitives; the UDP endpoint uses recvmmsg, sendmmsg, UDP_GRO and UDP_SEGMENT, so it is
# Linux for now. Without the API the build has TLS, HTTP/1 and HTTP/2 and refuses "h3".
# 3.5.1 at least: 3.5.0 cleared the transport parameters when the SNI callback switched the
# SSL_CTX (OpenSSL PR 27706), which agensio's certificate selection does on every TLS listener.
set(AGENSIO_HAS_QUIC OFF)
option(AGENSIO_QUIC_TRACE "Print every QUIC packet and event to stderr (development only)" OFF)
if(AGENSIO_HAS_TLS AND CMAKE_SYSTEM_NAME STREQUAL "Linux")
  include(CheckSymbolExists)
  set(CMAKE_REQUIRED_INCLUDES ${OPENSSL_INCLUDE_DIR})
  set(CMAKE_REQUIRED_LIBRARIES OpenSSL::SSL OpenSSL::Crypto)
  check_symbol_exists(SSL_set_quic_tls_cbs "openssl/ssl.h" AGENSIO_OPENSSL_QUIC_TLS)
  include(CheckCXXSourceCompiles)
  check_cxx_source_compiles("#include <openssl/opensslv.h>
#if OPENSSL_VERSION_NUMBER < 0x30500010L
#error OpenSSL before 3.5.1
#endif
int main(void) { return 0; }" AGENSIO_OPENSSL_351)
  unset(CMAKE_REQUIRED_INCLUDES)
  unset(CMAKE_REQUIRED_LIBRARIES)
  if(AGENSIO_OPENSSL_QUIC_TLS AND AGENSIO_OPENSSL_351)
    set(AGENSIO_HAS_QUIC ON)
    message(STATUS "HTTP/3 enabled (OpenSSL QUIC TLS API)")
  elseif(AGENSIO_OPENSSL_QUIC_TLS)
    message(STATUS "HTTP/3 disabled: OpenSSL ${OPENSSL_VERSION} drops the QUIC transport parameters when SNI switches the context (3.5.1 or later needed)")
  else()
    message(STATUS "HTTP/3 disabled: OpenSSL ${OPENSSL_VERSION} has no QUIC TLS API (3.5 or later needed)")
  endif()
endif()

# ---------------------------------------------------------------- zlib (optional: site-install archives)
# gzip and deflate for the archive extractor behind `site-install` (.tar.gz and .zip);
# present on every Linux, macOS and BSD system. Without it plain .tar still works.
find_package(ZLIB)
set(AGENSIO_HAS_ZLIB ${ZLIB_FOUND})
if(NOT ZLIB_FOUND)
  message(WARNING "zlib not found; site-install handles only plain .tar archives")
endif()

# ---------------------------------------------------------------- zstd and brotli (optional: response compression)
# The codings 83 % and 97 % of browsers take (docs/design-compression.md): the copies of cached
# files made once, and (later steps) answers compressed per request. Each optional at build time
# like zlib; a build without one offers the other codings, and a configuration naming the missing
# one is refused at -t with the package to install (libzstd-dev, libbrotli-dev).
option(AGENSIO_ZSTD "Offer the zstd content coding (libzstd)" ON)
option(AGENSIO_BROTLI "Offer the brotli content coding (libbrotli)" ON)
find_package(PkgConfig QUIET)
set(AGENSIO_HAS_ZSTD OFF)
set(AGENSIO_HAS_BROTLI OFF)
if(PKG_CONFIG_FOUND)
  if(AGENSIO_ZSTD)
    pkg_check_modules(ZSTD IMPORTED_TARGET libzstd)
    if(ZSTD_FOUND)
      set(AGENSIO_HAS_ZSTD ON)
    endif()
  endif()
  if(AGENSIO_BROTLI)
    pkg_check_modules(BROTLIENC IMPORTED_TARGET libbrotlienc)
    # The decoder, from the same package, for the tests and the fuzzers alone: what they compress in
    # pieces is decoded back at every flush (the server never decodes).
    pkg_check_modules(BROTLIDEC IMPORTED_TARGET libbrotlidec)
    if(BROTLIENC_FOUND)
      set(AGENSIO_HAS_BROTLI ON)
    endif()
  endif()
endif()
if(NOT AGENSIO_HAS_ZSTD)
  message(STATUS "libzstd not found; response compression offers no zstd (apt install libzstd-dev)")
endif()
if(NOT AGENSIO_HAS_BROTLI)
  message(STATUS "libbrotli not found; response compression offers no brotli (apt install libbrotli-dev)")
endif()

# ---------------------------------------------------------------- core library
# The list is shared with agensio_core_fuzz (the connection fuzzer's instrumented copy, below).
set(AGENSIO_CORE_SOURCES
  src/config.cpp
  src/http_date.cpp
  src/mime.cpp
  src/compress.cpp
  src/handlers/compressed_body.cpp
  src/services/copy_maker.cpp
  src/file.cpp
  src/net/acked_bytes.cpp
  src/path.cpp
  src/http1/parser.cpp
  src/cache.cpp
  src/core/router.cpp
  src/core/rewrite.cpp
  src/core/response_rules.cpp
  lib/linre/linre.cpp
  src/services/log.cpp
  src/services/root_commands.cpp
  src/services/root_paths.cpp
  src/services/pools.cpp
  src/services/accounts.cpp
  src/services/cgi_starter.cpp
  src/services/php_requirements.cpp
  src/services/php_runtimes.cpp
  src/control/php.cpp
  src/services/certificates.cpp
  src/services/acme.cpp
  src/services/provision.cpp
  src/services/archive.cpp
  src/services/fetch.cpp
  src/services/install.cpp
  src/services/tasks.cpp
  src/services/sitebinary.cpp
  src/services/appenv.cpp
  src/services/dotenv.cpp
  src/services/totp.cpp
  src/services/files.cpp
  src/services/history.cpp
  src/services/tree.cpp
  src/services/log_retention.cpp
  src/services/approvers.cpp
  src/control/approvals.cpp
  src/control/site_approval.cpp
  src/control/site_files.cpp
  src/control/binaries.cpp
  src/control/handler.cpp
  src/control/commands.cpp
  src/control/loglines.cpp
  src/control/protection.cpp
  src/control/probe.cpp
  src/control/sites.cpp
  src/control/preset_copy.cpp
  src/control/settings.cpp
  src/control/reference.cpp
  src/control/mcp.cpp
  src/control/client.cpp
  src/response.cpp
  src/http/field_codec.cpp
  src/http2/hpack.cpp
  src/http3/qpack.cpp
  $<$<BOOL:${AGENSIO_HAS_QUIC}>:src/quic/crypto.cpp>
  $<$<BOOL:${AGENSIO_HAS_QUIC}>:src/quic/tls.cpp>
  src/handlers/static.cpp
  src/handlers/static_methods.cpp
  src/handlers/fastcgi.cpp
  src/handlers/proxy.cpp
  src/handlers/cgi.cpp
  src/handlers/upstream_common.cpp
  src/handlers/dispatch.cpp
  src/handlers/dispatch_notes.cpp
  $<$<BOOL:${AGENSIO_HAS_AUTH}>:src/core/auth.cpp>
  $<$<BOOL:${AGENSIO_HAS_AUTH}>:src/services/authusers.cpp>
  $<$<BOOL:${AGENSIO_HTTPARENA}>:src/handlers/httparena.cpp>
  src/upstream/client.cpp
  src/upstream/fcgi_client.cpp
  src/upstream/http_client.cpp
  src/upstream/shared_pool.cpp
  src/upstream/cgi_client.cpp
  src/server.cpp
  src/core/router_spellings.cpp  # after the request path's code, which it would move (its header says why)
  src/core/refuse.cpp            # the same: only a site with patterns comes here
  src/core/compress_exclude.cpp  # the same: only a site with exclude_paths
  src/core/other_readings.cpp    # the same: only a path with a ';' or a '%' left in it
  $<$<BOOL:${AGENSIO_HAS_TLS}>:src/core/openssl_compat.cpp>)
add_library(agensio_core STATIC ${AGENSIO_CORE_SOURCES})
# lib/linre: the engine behind [[site.rewrite]]'s patterns (core/rewrite.*), compiled into the core
# from its one source file, as the server is compiled (the library's own target, below, is for its
# tests and benchmarks).
target_include_directories(agensio_core PUBLIC src lib/linre)
target_link_libraries(agensio_core PUBLIC asio tomlplusplus)
target_compile_definitions(agensio_core PUBLIC
  AGENSIO_VERSION="${AGENSIO_VERSION_STRING}"
  $<$<BOOL:${AGENSIO_HAS_TLS}>:AGENSIO_HAS_TLS=1>
  $<$<BOOL:${AGENSIO_HAS_QUIC}>:AGENSIO_HAS_QUIC=1>
  $<$<BOOL:${AGENSIO_QUIC_TRACE}>:AGENSIO_QUIC_TRACE=1>
  $<$<BOOL:${AGENSIO_HTTPARENA}>:AGENSIO_HTTPARENA=1>
  $<$<BOOL:${AGENSIO_INTEROP}>:AGENSIO_INTEROP=1>
  $<$<BOOL:${AGENSIO_HAS_ZLIB}>:AGENSIO_HAS_ZLIB=1>
  $<$<BOOL:${AGENSIO_HAS_ZSTD}>:AGENSIO_HAS_ZSTD=1>
  $<$<BOOL:${AGENSIO_HAS_BROTLI}>:AGENSIO_HAS_BROTLI=1>
  $<$<BOOL:${AGENSIO_HAS_AUTH}>:AGENSIO_HAS_AUTH=1>)
if(AGENSIO_HAS_TLS)
  target_link_libraries(agensio_core PUBLIC OpenSSL::SSL OpenSSL::Crypto)
endif()
if(AGENSIO_HAS_ZLIB)
  target_link_libraries(agensio_core PUBLIC ZLIB::ZLIB)
endif()
if(AGENSIO_HAS_ZSTD)
  target_link_libraries(agensio_core PUBLIC PkgConfig::ZSTD)
endif()
if(AGENSIO_HAS_BROTLI)
  target_link_libraries(agensio_core PUBLIC PkgConfig::BROTLIENC)
endif()
if(AGENSIO_HAS_AUTH)
  target_include_directories(agensio_core PUBLIC ${XCRYPT_INCLUDE_DIR})
  target_link_libraries(agensio_core PUBLIC ${XCRYPT_LIBRARY})
endif()
if(MSVC)
  target_compile_options(agensio_core PUBLIC /W4 /permissive- $<$<BOOL:${AGENSIO_HARDEN}>:/GS /guard:cf /sdl>)
else()
  target_compile_options(agensio_core PUBLIC -Wall -Wextra -Wpedantic
    $<$<BOOL:${AGENSIO_NATIVE}>:-march=native>)
  if(AGENSIO_HARDEN)
    # Measured cost of this set on the request path: see CLAUDE.md "Performance notes".
    target_compile_options(agensio_core PUBLIC -fstack-protector-strong
      $<$<BOOL:${AGENSIO_HARDEN_ZERO_INIT}>:-ftrivial-auto-var-init=zero>)
    target_compile_definitions(agensio_core PUBLIC
      $<$<NOT:$<CONFIG:Debug>>:_FORTIFY_SOURCE=2>
      _LIBCPP_HARDENING_MODE=_LIBCPP_HARDENING_MODE_FAST   # libc++: bounds checks on [] and iterators
      _GLIBCXX_ASSERTIONS)                                 # libstdc++: same
    if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
      set_target_properties(agensio_core PROPERTIES POSITION_INDEPENDENT_CODE ON)
      target_link_options(agensio_core PUBLIC -Wl,-z,relro,-z,now -pie)
    endif()
  endif()
  if(AGENSIO_SANITIZE)
    target_compile_options(agensio_core PUBLIC -fsanitize=${AGENSIO_SANITIZE} -fno-omit-frame-pointer -g)
    target_link_options(agensio_core PUBLIC -fsanitize=${AGENSIO_SANITIZE})
  endif()
endif()

add_executable(agensio src/main.cpp)
target_link_libraries(agensio PRIVATE agensio_core)

# ---------------------------------------------------------------- tests
if(AGENSIO_TESTS)
  enable_testing()
  add_executable(agensio_tests tests/tests.cpp)
  target_link_libraries(agensio_tests PRIVATE agensio_core)
  if(AGENSIO_HAS_BROTLI AND BROTLIDEC_FOUND)
    target_link_libraries(agensio_tests PRIVATE PkgConfig::BROTLIDEC)
    target_compile_definitions(agensio_tests PRIVATE AGENSIO_TEST_BROTLIDEC=1)
  endif()
  target_compile_definitions(agensio_tests PRIVATE AGENSIO_REGRESSIONS_DIR="${CMAKE_CURRENT_SOURCE_DIR}/tests/fuzz/regressions"
                                                   AGENSIO_SOURCE_DIR="${CMAKE_CURRENT_SOURCE_DIR}")
  add_test(NAME unit COMMAND agensio_tests)
endif()

if(AGENSIO_TESTS AND NOT WIN32)
  add_test(NAME integration COMMAND ${CMAKE_CURRENT_SOURCE_DIR}/tests/integration.sh $<TARGET_FILE:agensio>)
endif()

add_executable(agensio_bench_header tests/bench_header.cpp)

# ---------------------------------------------------------------- linre (lib/linre)
# The regular-expression engine for pattern rules: a library of its own (one source file, no
# dependency), matching in linear time. The server holds it since [[site.rewrite]] (docs/design-rewrite.md
# step 2): its source file is one of the core's, above. The library's own target is built here for
# its unit tests, its fuzzer (scripts/fuzz-all.sh) and its benchmark, compiled as the server is, with
# the same hardening and sanitizers; nothing that links the core links it too.
set(LINRE_TESTS ${AGENSIO_TESTS} CACHE BOOL "Build linre's tests" FORCE)
set(LINRE_FUZZ ${AGENSIO_FUZZ} CACHE BOOL "Build linre's libFuzzer target (clang)" FORCE)
add_subdirectory(lib/linre)
target_compile_options(linre PUBLIC $<TARGET_PROPERTY:agensio_core,INTERFACE_COMPILE_OPTIONS>)
target_compile_definitions(linre PUBLIC $<$<BOOL:${AGENSIO_HARDEN}>:$<$<NOT:$<CONFIG:Debug>>:_FORTIFY_SOURCE=2>>
                                         $<$<BOOL:${AGENSIO_HARDEN}>:_LIBCPP_HARDENING_MODE=_LIBCPP_HARDENING_MODE_FAST>
                                         $<$<BOOL:${AGENSIO_HARDEN}>:_GLIBCXX_ASSERTIONS>)
target_link_options(linre PUBLIC $<TARGET_PROPERTY:agensio_core,INTERFACE_LINK_OPTIONS>)
set_target_properties(linre PROPERTIES POSITION_INDEPENDENT_CODE ON)
if(AGENSIO_TESTS)
  add_test(NAME linre_unit COMMAND linre_tests)
  # The redirect and refuse matchers beside the same rules as patterns, and the rewrite rules' tables.
  add_executable(agensio_bench_regex tests/bench_regex.cpp)
  target_link_libraries(agensio_bench_regex PRIVATE agensio_core)
endif()

# Benchmark upstream for the reverse proxy (roadmap D0): shares nothing with agensio_core.
add_executable(agensio_upstream bench/upstream/upstream.cpp)
target_link_libraries(agensio_upstream PRIVATE asio Threads::Threads)

# ---------------------------------------------------------------- fuzzers (parsers only, no asio)
if(AGENSIO_FUZZ)
  foreach(t parser path chunked fcgi http_head json archive hpack hpack_roundtrip quic_packet transport_params qpack refuse fields log_line redirect sql_scan php_constraint)
    add_executable(fuzz_${t} tests/fuzz/fuzz_${t}.cpp src/http1/parser.cpp src/path.cpp src/services/archive.cpp src/http2/hpack.cpp
                   src/http/field_codec.cpp src/http3/qpack.cpp src/control/loglines.cpp src/services/php_requirements.cpp)
    target_include_directories(fuzz_${t} PRIVATE src lib/linre)  # config.hpp names the rewrite rules' types
    target_link_libraries(fuzz_${t} PRIVATE asio)
    target_compile_features(fuzz_${t} PRIVATE cxx_std_20)
    target_compile_definitions(fuzz_${t} PRIVATE $<$<BOOL:${AGENSIO_HAS_ZLIB}>:AGENSIO_HAS_ZLIB=1>)
    # -UNDEBUG: the targets state their invariants with assert(), which a Release or
    # RelWithDebInfo build would compile out (it did until 2026-10-07: the recorded runs
    # checked memory safety only, never the invariants). -fno-sanitize-recover: undefined
    # behaviour stops the run and leaves its input, as a memory error does (until 2026-10-12
    # UBSan printed and went on, and scripts/fuzz-all.sh called such a run clean).
    target_compile_options(fuzz_${t} PRIVATE -fsanitize=fuzzer,address,undefined -fno-sanitize-recover=undefined -g -O1 -fno-omit-frame-pointer -UNDEBUG)
    target_link_options(fuzz_${t} PRIVATE -fsanitize=fuzzer,address,undefined)
    if(AGENSIO_HAS_ZLIB)
      target_link_libraries(fuzz_${t} PRIVATE ZLIB::ZLIB)
    endif()
  endforeach()
  # A site's own decision asks which script a path runs: the router and the file test behind it.
  target_sources(fuzz_refuse PRIVATE src/core/refuse.cpp src/core/other_readings.cpp src/core/router.cpp src/core/router_spellings.cpp src/file.cpp)
  # The rewrite rules ([[site.rewrite]], core/rewrite.*) with the engine their patterns compile to:
  # the rule compiler, the index and the writer, without the rest of the core.
  add_executable(fuzz_rewrite tests/fuzz/fuzz_rewrite.cpp src/core/rewrite.cpp src/path.cpp lib/linre/linre.cpp)
  target_include_directories(fuzz_rewrite PRIVATE src lib/linre)
  target_link_libraries(fuzz_rewrite PRIVATE asio)
  target_compile_features(fuzz_rewrite PRIVATE cxx_std_20)
  target_compile_options(fuzz_rewrite PRIVATE -fsanitize=fuzzer,address,undefined -fno-sanitize-recover=undefined -g -O1 -fno-omit-frame-pointer -UNDEBUG)
  target_link_options(fuzz_rewrite PRIVATE -fsanitize=fuzzer,address,undefined)
  # The password files and Basic credentials: the server's own parser, so a build with
  # authentication only (libxcrypt and OpenSSL), linked as the server links them.
  if(AGENSIO_HAS_AUTH)
    add_executable(fuzz_auth_users tests/fuzz/fuzz_auth_users.cpp src/core/auth.cpp)
    target_include_directories(fuzz_auth_users PRIVATE src lib/linre ${XCRYPT_INCLUDE_DIR})
    target_compile_features(fuzz_auth_users PRIVATE cxx_std_20)
    target_compile_definitions(fuzz_auth_users PRIVATE AGENSIO_HAS_TLS=1 AGENSIO_HAS_AUTH=1)
    target_compile_options(fuzz_auth_users PRIVATE -fsanitize=fuzzer,address,undefined -fno-sanitize-recover=undefined -g -O1 -fno-omit-frame-pointer -UNDEBUG)
    target_link_options(fuzz_auth_users PRIVATE -fsanitize=fuzzer,address,undefined)
    target_link_libraries(fuzz_auth_users PRIVATE asio ${XCRYPT_LIBRARY} OpenSSL::Crypto)
  endif()
  # The connection fuzzer needs the transport's crypto: a fuzz build configured with
  # -DAGENSIO_TLS=ON on a host whose OpenSSL has the QUIC TLS API (3.5).
  if(AGENSIO_HAS_QUIC)
    add_executable(fuzz_quic_conn tests/fuzz/fuzz_quic_conn.cpp src/quic/crypto.cpp src/quic/tls.cpp src/file.cpp)
    target_include_directories(fuzz_quic_conn PRIVATE src lib/linre)
    target_compile_features(fuzz_quic_conn PRIVATE cxx_std_20)
    target_compile_definitions(fuzz_quic_conn PRIVATE AGENSIO_HAS_TLS=1 AGENSIO_HAS_QUIC=1 AGENSIO_FUZZ_HOOKS=1)
    target_compile_options(fuzz_quic_conn PRIVATE -fsanitize=fuzzer,address,undefined -fno-sanitize-recover=undefined -g -O1 -fno-omit-frame-pointer -UNDEBUG)
    target_link_options(fuzz_quic_conn PRIVATE -fsanitize=fuzzer,address,undefined)
    target_link_libraries(fuzz_quic_conn PRIVATE asio OpenSSL::SSL OpenSSL::Crypto)
  endif()
  # The HTTP/2 connection fuzzer drives the server's own connection, dispatcher and handlers, so
  # it links a copy of the whole core built with the fuzzer's coverage, the sanitizers, the
  # assertions and the fuzz hook (Http2Connection::fuzz_age); agensio_core itself is unchanged.
  add_library(agensio_core_fuzz STATIC ${AGENSIO_CORE_SOURCES})
  target_include_directories(agensio_core_fuzz PUBLIC src lib/linre)
  target_compile_features(agensio_core_fuzz PUBLIC cxx_std_20)
  target_link_libraries(agensio_core_fuzz PUBLIC asio tomlplusplus)
  target_compile_definitions(agensio_core_fuzz PUBLIC $<TARGET_PROPERTY:agensio_core,INTERFACE_COMPILE_DEFINITIONS> AGENSIO_FUZZ_HOOKS=1)
  target_compile_options(agensio_core_fuzz PUBLIC -fsanitize=fuzzer-no-link,address,undefined -fno-sanitize-recover=undefined
                         -g -O1 -fno-omit-frame-pointer -UNDEBUG)
  target_link_options(agensio_core_fuzz PUBLIC -fsanitize=address,undefined)
  if(AGENSIO_HAS_TLS)
    target_link_libraries(agensio_core_fuzz PUBLIC OpenSSL::SSL OpenSSL::Crypto)
  endif()
  if(AGENSIO_HAS_ZLIB)
    target_link_libraries(agensio_core_fuzz PUBLIC ZLIB::ZLIB)
  endif()
  # The compression encoders, as agensio_core links them: the core's definitions above turn their
  # code on (from 2026-10-30 until 2026-11-01 this copy linked neither, and the fuzz build failed).
  if(AGENSIO_HAS_ZSTD)
    target_link_libraries(agensio_core_fuzz PUBLIC PkgConfig::ZSTD)
  endif()
  if(AGENSIO_HAS_BROTLI)
    target_link_libraries(agensio_core_fuzz PUBLIC PkgConfig::BROTLIENC)
  endif()
  if(AGENSIO_HAS_AUTH)
    target_include_directories(agensio_core_fuzz PUBLIC ${XCRYPT_INCLUDE_DIR})
    target_link_libraries(agensio_core_fuzz PUBLIC ${XCRYPT_LIBRARY})
  endif()
  add_executable(fuzz_h2_conn tests/fuzz/fuzz_h2_conn.cpp)
  target_link_libraries(fuzz_h2_conn PRIVATE agensio_core_fuzz)
  target_compile_options(fuzz_h2_conn PRIVATE -fsanitize=fuzzer)
  target_link_options(fuzz_h2_conn PRIVATE -fsanitize=fuzzer)
  # [[site.response_headers]]: the loader's parse, checks and resolution, then the writers' and the
  # upstream loop's application, held to their invariants (tests/fuzz/fuzz_response_headers.cpp).
  add_executable(fuzz_response_headers tests/fuzz/fuzz_response_headers.cpp)
  target_link_libraries(fuzz_response_headers PRIVATE agensio_core_fuzz)
  target_compile_options(fuzz_response_headers PRIVATE -fsanitize=fuzzer)
  target_link_options(fuzz_response_headers PRIVATE -fsanitize=fuzzer)
  # An answer compressed in pieces (handlers/compressed_body.hpp): a source's pieces, pauses and end
  # from the input, the output decoded back at every flush and at the end (2026-11-07).
  add_executable(fuzz_compressed_body tests/fuzz/fuzz_compressed_body.cpp)
  target_link_libraries(fuzz_compressed_body PRIVATE agensio_core_fuzz)
  if(AGENSIO_HAS_BROTLI AND BROTLIDEC_FOUND)
    target_link_libraries(fuzz_compressed_body PRIVATE PkgConfig::BROTLIDEC)
    target_compile_definitions(fuzz_compressed_body PRIVATE AGENSIO_TEST_BROTLIDEC=1)
  endif()
  target_compile_options(fuzz_compressed_body PRIVATE -fsanitize=fuzzer -UNDEBUG)
  target_link_options(fuzz_compressed_body PRIVATE -fsanitize=fuzzer)
  # The HTTP/2 writer pulling answers from a source: the connection and the proxy in front of an
  # origin the fuzzer plays, its pieces, the client's windows and resets from the input, every answer
  # decoded and compared with what the origin sent (tests/fuzz/fuzz_h2_bodies.cpp, 2026-11-07).
  add_executable(fuzz_h2_bodies tests/fuzz/fuzz_h2_bodies.cpp)
  target_link_libraries(fuzz_h2_bodies PRIVATE agensio_core_fuzz)
  if(AGENSIO_HAS_BROTLI AND BROTLIDEC_FOUND)
    target_link_libraries(fuzz_h2_bodies PRIVATE PkgConfig::BROTLIDEC)
    target_compile_definitions(fuzz_h2_bodies PRIVATE AGENSIO_TEST_BROTLIDEC=1)
  endif()
  target_compile_options(fuzz_h2_bodies PRIVATE -fsanitize=fuzzer)
  target_link_options(fuzz_h2_bodies PRIVATE -fsanitize=fuzzer)
  # A Laravel site's .env and the masking of a credential file's diff, and the scheduler's crontab
  # reader: text a site's account writes, read by the provisioning helper as root (2026-11-04).
  foreach(t dotenv cron_lines)
    add_executable(fuzz_${t} tests/fuzz/fuzz_${t}.cpp)
    target_link_libraries(fuzz_${t} PRIVATE agensio_core_fuzz)
    target_compile_options(fuzz_${t} PRIVATE -fsanitize=fuzzer -UNDEBUG)
    target_link_options(fuzz_${t} PRIVATE -fsanitize=fuzzer)
  endforeach()
endif()

# ---------------------------------------------------------------- install and packages (H7)
include(GNUInstallDirs)
set(CMAKE_INSTALL_DEFAULT_DIRECTORY_PERMISSIONS OWNER_READ OWNER_WRITE OWNER_EXECUTE GROUP_READ GROUP_EXECUTE WORLD_READ WORLD_EXECUTE)
install(TARGETS agensio RUNTIME DESTINATION ${CMAKE_INSTALL_SBINDIR})
install(FILES packaging/etc/agensio.toml DESTINATION /etc/agensio)
install(FILES packaging/etc/sites.d/default.toml DESTINATION /etc/agensio/sites.d)
install(FILES packaging/agensio.logrotate DESTINATION /etc/logrotate.d RENAME agensio)
install(FILES packaging/agensio.service DESTINATION /usr/lib/systemd/system)
install(FILES packaging/www/index.html DESTINATION ${CMAKE_INSTALL_DATADIR}/agensio/www)
# Host protection (docs/configuration.md 18): the firewall ruleset, the fail2ban jails and filters,
# and the unit that loads the ruleset at boot; shipped inactive, root installs them by hand.
install(FILES packaging/firewall/agensio.nft DESTINATION ${CMAKE_INSTALL_DATADIR}/agensio/firewall)
install(DIRECTORY packaging/fail2ban/ DESTINATION ${CMAKE_INSTALL_DATADIR}/agensio/fail2ban)
install(FILES packaging/agensio-firewall.service DESTINATION /usr/lib/systemd/system)
install(FILES README.md CHANGELOG.md LICENSE docs/configuration.md docs/keys.md docs/install.md docs/mcp.md
              docs/security-control-plane.md docs/approvals.md docs/fail2ban.md docs/mariadb.md docs/auth.md docs/tls.md docs/configuration-security.md docs/redirects.md docs/headers.md docs/online-checks.md docs/examples.md DESTINATION ${CMAKE_INSTALL_DOCDIR})
install(DIRECTORY docs/examples DESTINATION ${CMAKE_INSTALL_DOCDIR})

set(CPACK_PACKAGE_NAME agensio)
set(CPACK_PACKAGE_VENDOR "Yiannis Bourkelis")
set(CPACK_PACKAGE_CONTACT "Yiannis Bourkelis <yiannis@grbytes.com>")
set(CPACK_PACKAGE_DESCRIPTION_SUMMARY "Fast web server with PHP, reverse proxy, automatic TLS and an MCP control plane")
set(CPACK_PACKAGE_HOMEPAGE_URL "https://github.com/YiannisBourkelis/agensio")
set(CPACK_PACKAGE_VERSION ${PROJECT_VERSION})
set(CPACK_PACKAGING_INSTALL_PREFIX /usr)
set(CPACK_STRIP_FILES ON)
set(CPACK_RESOURCE_FILE_LICENSE ${CMAKE_CURRENT_SOURCE_DIR}/LICENSE)
set(CPACK_GENERATOR "DEB;RPM")
# Debian: a pre-release sorts before the release with a tilde.
string(REPLACE "-" "~" AGENSIO_DEB_VERSION ${AGENSIO_VERSION_STRING})
# A build for one distribution release names it in its version (the release workflow's Debian 13
# job: -DAGENSIO_DEB_SUFFIX=deb13 gives 0.1.0~alpha.110+deb13), so the two .deb files of a release
# differ; a plus sorts after the plain version and before the next release.
set(AGENSIO_DEB_SUFFIX "" CACHE STRING "Suffix for the Debian package version (+SUFFIX), empty for the build that runs everywhere")
if(AGENSIO_DEB_SUFFIX)
  string(APPEND AGENSIO_DEB_VERSION "+${AGENSIO_DEB_SUFFIX}")
endif()
set(CPACK_DEBIAN_PACKAGE_VERSION ${AGENSIO_DEB_VERSION})
set(CPACK_DEBIAN_FILE_NAME DEB-DEFAULT)
set(CPACK_DEBIAN_PACKAGE_SECTION httpd)
set(CPACK_DEBIAN_PACKAGE_SHLIBDEPS ON)
set(CPACK_DEBIAN_PACKAGE_DEPENDS "adduser")
set(CPACK_DEBIAN_PACKAGE_RECOMMENDS "php-fpm, logrotate")
set(CPACK_DEBIAN_PACKAGE_CONTROL_EXTRA
    ${CMAKE_CURRENT_SOURCE_DIR}/packaging/deb/conffiles
    ${CMAKE_CURRENT_SOURCE_DIR}/packaging/deb/postinst
    ${CMAKE_CURRENT_SOURCE_DIR}/packaging/deb/prerm
    ${CMAKE_CURRENT_SOURCE_DIR}/packaging/deb/postrm)
set(CPACK_DEBIAN_PACKAGE_CONTROL_STRICT_PERMISSION ON)
# /etc files are conffiles (packaging/deb/conffiles): dpkg keeps the administrator's edits on upgrade.
# RPM: version without the pre-release part, release carries it.
set(CPACK_RPM_PACKAGE_VERSION ${PROJECT_VERSION})
string(REGEX REPLACE "^[0-9.]+-?" "" AGENSIO_PRERELEASE ${AGENSIO_VERSION_STRING})
if(AGENSIO_PRERELEASE)
  string(REPLACE "." "" AGENSIO_PRERELEASE_TAG ${AGENSIO_PRERELEASE})
  set(CPACK_RPM_PACKAGE_RELEASE "0.1.${AGENSIO_PRERELEASE_TAG}")
else()
  set(CPACK_RPM_PACKAGE_RELEASE 1)
endif()
set(CPACK_RPM_FILE_NAME RPM-DEFAULT)
set(CPACK_RPM_PACKAGE_RELOCATABLE OFF)  # a system package: /etc and /usr/lib are not relocatable
set(CPACK_RPM_PACKAGE_LICENSE MIT)
set(CPACK_RPM_PACKAGE_GROUP "System Environment/Daemons")
set(CPACK_RPM_PACKAGE_REQUIRES "openssl-libs, zlib, shadow-utils")
set(CPACK_RPM_PRE_INSTALL_SCRIPT_FILE ${CMAKE_CURRENT_SOURCE_DIR}/packaging/rpm/pre)
set(CPACK_RPM_POST_INSTALL_SCRIPT_FILE ${CMAKE_CURRENT_SOURCE_DIR}/packaging/rpm/post)
set(CPACK_RPM_PRE_UNINSTALL_SCRIPT_FILE ${CMAKE_CURRENT_SOURCE_DIR}/packaging/rpm/preun)
set(CPACK_RPM_EXCLUDE_FROM_AUTO_FILELIST_ADDITION "/etc/agensio;/etc/logrotate.d;/usr/lib/systemd;/usr/lib/systemd/system;/var;/var/www")
set(CPACK_RPM_USER_FILELIST "%config(noreplace) %attr(0640,root,agensio) /etc/agensio/agensio.toml"
                            "%config(noreplace) /etc/agensio/sites.d/default.toml"
                            "%config(noreplace) /etc/logrotate.d/agensio")
include(CPack)

