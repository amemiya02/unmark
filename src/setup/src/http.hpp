#pragma once
// Minimal HTTPS GET over WinHTTP for unmark-setup.
//
//  * HTTPS only (TLS 1.2+), certificate validation always on, system proxy settings.
//  * Machine trust only: WinHTTP validates the server certificate against the trust of the
//    calling user, whose own Root store any program of that user can extend (one "install this
//    certificate" click). The elevated updater therefore also requires, on every hop, that the
//    certificate chains (local machine chain engine) to a root in the LOCAL MACHINE Root store.
//  * Redirects are followed manually (at most 5): every hop must stay on https and on an
//    allowed host (github.com, api.github.com, *.githubusercontent.com).
//  * Bounded: per-operation timeouts and a byte cap checked against Content-Length and while
//    streaming. No cookies, no credentials, User-Agent "unmark-setup/<version>" only.

#include <windows.h>
#include <wincrypt.h>

#include <cstdint>
#include <functional>
#include <span>
#include <string>
#include <string_view>

#include "unmark/core/error.hpp"

namespace unmark::setup {

// True when the root of `chain` (the last element of its last simple chain) is in `roots`,
// matched by SHA-1 thumbprint and confirmed by SHA-256 thumbprint. The last element of a
// partial chain is no root and only matches when `roots` itself holds that certificate.
[[nodiscard]] bool chain_root_in_store(PCCERT_CHAIN_CONTEXT chain, HCERTSTORE roots);

// The chain is fully valid for TLS server authentication to `host`: no trust error bits other
// than unknown/offline revocation (a forged certificate that merely names a trusted root as its
// issuer still links to that root, with a signature error) and the system SSL chain policy
// (AUTHTYPE_SERVER, host name) passes.
[[nodiscard]] Status verify_ssl_chain(PCCERT_CHAIN_CONTEXT chain, std::wstring_view host);

// Builds the chain of `server_cert` with the local machine chain engine (no user store takes
// part) for server authentication, requires verify_ssl_chain(chain, host) and a root that is in
// the local machine's Root store (Errc::access_denied otherwise).
[[nodiscard]] Status verify_machine_trusted_root(PCCERT_CONTEXT server_cert, std::wstring_view host);

struct HttpRequest {
    std::string url;
    std::string accept = "application/octet-stream";
    bool github_api = false;          // adds X-GitHub-Api-Version
    std::uint64_t max_bytes = 0;      // required
};

struct HttpResult {
    std::uint32_t status = 0;
    std::uint64_t bytes = 0;
    std::string final_url;
};

// Body chunks are handed to `sink`; a failing sink aborts the transfer. HTTP 404 fails with
// Errc::not_found, other non-200 answers with Errc::protocol, transport errors with Errc::win32.
using HttpSink = std::function<Status(std::span<const std::byte>)>;
[[nodiscard]] Result<HttpResult> http_get(const HttpRequest& request, const HttpSink& sink);

// Convenience for small documents.
[[nodiscard]] Result<std::string> http_get_text(const HttpRequest& request);

}  // namespace unmark::setup
