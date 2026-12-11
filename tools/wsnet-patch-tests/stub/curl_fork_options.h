#pragma once
// Windscribe builds libcurl with its own patches (ws-vcpkg-registry), which add TLS options that a
// stock libcurl lacks. They only shape the TLS handshake, which these tests never reach, so a stock
// libcurl with these flags as no-ops is enough. Force-included by run_tests.sh.
#include <curl/curl.h>
#ifndef CURLSSLOPT_OP_LEGACY_EC_POINT_FORMATS
#define CURLSSLOPT_OP_LEGACY_EC_POINT_FORMATS 0
#endif
#ifndef CURLSSLOPT_TLSEXT_PADDING
#define CURLSSLOPT_TLSEXT_PADDING 0
#endif
#ifndef CURLSSLOPT_TLSEXT_PADDING_SUPER
#define CURLSSLOPT_TLSEXT_PADDING_SUPER 0
#endif
