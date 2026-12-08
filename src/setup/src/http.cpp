#include "http.hpp"

#include <windows.h>
#include <bcrypt.h>
#include <wincrypt.h>
#include <winhttp.h>

#include <wil/resource.h>

#include <array>
#include <cwchar>
#include <format>
#include <memory>
#include <optional>
#include <vector>

#include "release.hpp"
#include "unmark/core/strings.hpp"

namespace unmark::setup {

namespace {

struct InternetHandleDeleter {
    void operator()(HINTERNET h) const noexcept {
        if (h != nullptr) ::WinHttpCloseHandle(h);
    }
};
using unique_hinternet = std::unique_ptr<void, InternetHandleDeleter>;

constexpr int k_max_redirects = 5;

std::wstring user_agent() { return L"unmark-setup/" + str::to_wide(UNMARK_VERSION_STRING); }

Result<unique_hinternet> open_session() {
    unique_hinternet s(::WinHttpOpen(user_agent().c_str(), WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY, WINHTTP_NO_PROXY_NAME,
                                     WINHTTP_NO_PROXY_BYPASS, 0));
    if (!s) {
        s.reset(::WinHttpOpen(user_agent().c_str(), WINHTTP_ACCESS_TYPE_DEFAULT_PROXY, WINHTTP_NO_PROXY_NAME,
                              WINHTTP_NO_PROXY_BYPASS, 0));
    }
    if (!s) return fail_win32("WinHttpOpen");
    DWORD protocols = WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2 | WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_3;
    if (!::WinHttpSetOption(s.get(), WINHTTP_OPTION_SECURE_PROTOCOLS, &protocols, sizeof(protocols))) {
        protocols = WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2;  // TLS 1.3 unsupported on this system
        if (!::WinHttpSetOption(s.get(), WINHTTP_OPTION_SECURE_PROTOCOLS, &protocols, sizeof(protocols))) {
            return fail_win32("WinHttpSetOption(SECURE_PROTOCOLS)");
        }
    }
    // resolve, connect, send, receive (per operation)
    if (!::WinHttpSetTimeouts(s.get(), 15000, 15000, 30000, 60000)) return fail_win32("WinHttpSetTimeouts");
    return s;
}

std::optional<std::wstring> query_header(HINTERNET request, DWORD what) {
    DWORD size = 0;
    ::WinHttpQueryHeaders(request, what, WINHTTP_HEADER_NAME_BY_INDEX, nullptr, &size, WINHTTP_NO_HEADER_INDEX);
    if (::GetLastError() != ERROR_INSUFFICIENT_BUFFER || size == 0 || size > 64 * 1024) return std::nullopt;
    std::wstring buf(size / sizeof(wchar_t) + 1, L'\0');
    if (!::WinHttpQueryHeaders(request, what, WINHTTP_HEADER_NAME_BY_INDEX, buf.data(), &size,
                               WINHTTP_NO_HEADER_INDEX)) {
        return std::nullopt;
    }
    buf.resize(size / sizeof(wchar_t));
    return buf;
}

std::optional<std::array<BYTE, 32>> sha256_thumbprint(PCCERT_CONTEXT cert) {
    std::array<BYTE, 32> hash{};
    DWORD size = static_cast<DWORD>(hash.size());
    if (!::CryptHashCertificate2(BCRYPT_SHA256_ALGORITHM, 0, nullptr, cert->pbCertEncoded, cert->cbCertEncoded,
                                 hash.data(), &size) ||
        size != hash.size()) {
        return std::nullopt;
    }
    return hash;
}

}  // namespace

bool chain_root_in_store(PCCERT_CHAIN_CONTEXT chain, HCERTSTORE roots) {
    if (chain == nullptr || roots == nullptr || chain->cChain == 0) return false;
    const CERT_SIMPLE_CHAIN* top = chain->rgpChain[chain->cChain - 1];
    if (top == nullptr || top->cElement == 0 || top->rgpElement[top->cElement - 1] == nullptr) return false;
    const PCCERT_CONTEXT root = top->rgpElement[top->cElement - 1]->pCertContext;
    if (root == nullptr) return false;
    BYTE sha1[20]{};
    DWORD sha1_size = sizeof(sha1);
    if (!::CertGetCertificateContextProperty(root, CERT_SHA1_HASH_PROP_ID, sha1, &sha1_size) || sha1_size != sizeof(sha1)) {
        return false;
    }
    const auto expected = sha256_thumbprint(root);
    if (!expected) return false;
    CRYPT_HASH_BLOB blob{sha1_size, sha1};
    PCCERT_CONTEXT found = nullptr;
    // Each call frees the previous match.
    while ((found = ::CertFindCertificateInStore(roots, X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, 0, CERT_FIND_SHA1_HASH,
                                                 &blob, found)) != nullptr) {
        if (sha256_thumbprint(found) == expected) {
            ::CertFreeCertificateContext(found);
            return true;
        }
    }
    return false;
}

Status verify_ssl_chain(PCCERT_CHAIN_CONTEXT chain, std::wstring_view host) {
    if (chain == nullptr) return fail(Errc::access_denied, "no certificate chain");
    // A chain engine links a certificate to a root by name even when the signature does not
    // verify (a forged leaf naming a real root as its issuer): the error bits must be clean.
    // Revocation is not requested, so only "revocation unknown/offline" may ever be tolerated.
    constexpr DWORD k_tolerated = CERT_TRUST_REVOCATION_STATUS_UNKNOWN | CERT_TRUST_IS_OFFLINE_REVOCATION;
    if ((chain->TrustStatus.dwErrorStatus & ~k_tolerated) != 0) {
        return fail(Errc::access_denied, std::format("the server certificate chain is not valid (trust error 0x{:08x})",
                                                     chain->TrustStatus.dwErrorStatus));
    }
    // The same SSL policy WinHTTP applies: server authentication for exactly this host name.
    std::wstring name(host);
    SSL_EXTRA_CERT_CHAIN_POLICY_PARA ssl{};
    ssl.cbSize = sizeof(ssl);
    ssl.dwAuthType = AUTHTYPE_SERVER;
    ssl.pwszServerName = name.data();
    CERT_CHAIN_POLICY_PARA policy{};
    policy.cbSize = sizeof(policy);
    policy.pvExtraPolicyPara = &ssl;
    CERT_CHAIN_POLICY_STATUS status{};
    status.cbSize = sizeof(status);
    if (!::CertVerifyCertificateChainPolicy(CERT_CHAIN_POLICY_SSL, chain, &policy, &status)) {
        return fail_win32("CertVerifyCertificateChainPolicy(SSL)");
    }
    if (status.dwError != 0) {
        return fail(Errc::access_denied,
                    std::format("the server certificate failed the SSL chain policy (0x{:08x})", status.dwError));
    }
    return {};
}

Status verify_machine_trusted_root(PCCERT_CONTEXT server_cert, std::wstring_view host) {
    if (server_cert == nullptr) return fail(Errc::access_denied, "the server presented no certificate");
    LPSTR server_auth = const_cast<LPSTR>(szOID_PKIX_KP_SERVER_AUTH);
    CERT_CHAIN_PARA para{};
    para.cbSize = sizeof(para);
    para.RequestedUsage.dwType = USAGE_MATCH_TYPE_AND;
    para.RequestedUsage.Usage.cUsageIdentifier = 1;
    para.RequestedUsage.Usage.rgpszUsageIdentifier = &server_auth;
    PCCERT_CHAIN_CONTEXT chain = nullptr;
    if (!::CertGetCertificateChain(HCCE_LOCAL_MACHINE, server_cert, nullptr, server_cert->hCertStore, &para, 0, nullptr,
                                   &chain)) {
        return fail_win32("CertGetCertificateChain");
    }
    auto free_chain = wil::scope_exit([&] { ::CertFreeCertificateChain(chain); });
    UM_TRY(verify_ssl_chain(chain, host));
    HCERTSTORE machine_roots = ::CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, 0,
                                               CERT_SYSTEM_STORE_LOCAL_MACHINE | CERT_STORE_READONLY_FLAG |
                                                   CERT_STORE_OPEN_EXISTING_FLAG,
                                               L"ROOT");
    if (machine_roots == nullptr) return fail_win32("CertOpenStore(LocalMachine\\Root)");
    auto close_roots = wil::scope_exit([&] { ::CertCloseStore(machine_roots, 0); });
    if (!chain_root_in_store(chain, machine_roots)) {
        return fail(Errc::access_denied,
                    "the server certificate does not chain to a root certificate trusted by this machine (a root that "
                    "only a user's own certificate store trusts is not accepted)");
    }
    return {};
}

Result<HttpResult> http_get(const HttpRequest& req, const HttpSink& sink) {
    if (req.max_bytes == 0) return fail(Errc::invalid_argument, "http_get: max_bytes is required");
    UM_TRY_ASSIGN(auto url, parse_https_url(req.url));
    if (!is_allowed_host(url.host)) return fail(Errc::access_denied, "host outside the allow-list: " + url.host);
    UM_TRY_ASSIGN(auto session, open_session());

    for (int hop = 0; hop <= k_max_redirects; ++hop) {
        unique_hinternet connection(
            ::WinHttpConnect(session.get(), str::to_wide(url.host).c_str(), INTERNET_DEFAULT_HTTPS_PORT, 0));
        if (!connection) return fail_win32("WinHttpConnect " + url.host);
        unique_hinternet request(::WinHttpOpenRequest(connection.get(), L"GET", str::to_wide(url.path).c_str(), nullptr,
                                                      WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES,
                                                      WINHTTP_FLAG_SECURE));
        if (!request) return fail_win32("WinHttpOpenRequest");
        // Redirects are checked here, hop by hop; no cookies, no automatic credentials.
        DWORD features = WINHTTP_DISABLE_REDIRECTS | WINHTTP_DISABLE_COOKIES | WINHTTP_DISABLE_AUTHENTICATION;
        if (!::WinHttpSetOption(request.get(), WINHTTP_OPTION_DISABLE_FEATURE, &features, sizeof(features))) {
            return fail_win32("WinHttpSetOption(DISABLE_FEATURE)");
        }
        DWORD logon = WINHTTP_AUTOLOGON_SECURITY_LEVEL_HIGH;
        ::WinHttpSetOption(request.get(), WINHTTP_OPTION_AUTOLOGON_POLICY, &logon, sizeof(logon));
        std::wstring headers = L"Accept: " + str::to_wide(req.accept) + L"\r\n";
        if (req.github_api) headers += L"X-GitHub-Api-Version: 2022-11-28\r\n";
        if (!::WinHttpSendRequest(request.get(), headers.c_str(), static_cast<DWORD>(-1L), WINHTTP_NO_REQUEST_DATA, 0, 0,
                                  0) ||
            !::WinHttpReceiveResponse(request.get(), nullptr)) {
            return fail_win32("HTTPS request to " + url.host);
        }
        // Before anything of the answer (status, Location, body) is used.
        {
            PCCERT_CONTEXT cert = nullptr;
            DWORD cert_size = sizeof(cert);
            if (!::WinHttpQueryOption(request.get(), WINHTTP_OPTION_SERVER_CERT_CONTEXT, &cert, &cert_size) ||
                cert == nullptr) {
                return fail_win32("WinHttpQueryOption(SERVER_CERT_CONTEXT) for " + url.host);
            }
            auto free_cert = wil::scope_exit([&] { ::CertFreeCertificateContext(cert); });
            if (auto st = verify_machine_trusted_root(cert, str::to_wide(url.host)); !st) {
                return fail(st.error().code, url.host + ": " + st.error().message);
            }
        }
        DWORD status = 0;
        DWORD size = sizeof(status);
        if (!::WinHttpQueryHeaders(request.get(), WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                                   WINHTTP_HEADER_NAME_BY_INDEX, &status, &size, WINHTTP_NO_HEADER_INDEX)) {
            return fail_win32("WinHttpQueryHeaders(status)");
        }
        if (status == 301 || status == 302 || status == 303 || status == 307 || status == 308) {
            const auto location = query_header(request.get(), WINHTTP_QUERY_LOCATION);
            if (!location) return fail(Errc::protocol, std::format("HTTP {} without a Location header", status));
            UM_TRY_ASSIGN(url, resolve_redirect(url, str::to_utf8(*location)));
            continue;
        }
        if (status == 404) return fail(Errc::not_found, "HTTP 404 Not Found: " + url.text());
        if (status != 200) return fail(Errc::protocol, std::format("HTTP {} from {}", status, url.host));
        if (const auto length = query_header(request.get(), WINHTTP_QUERY_CONTENT_LENGTH)) {
            const auto n = std::wcstoull(length->c_str(), nullptr, 10);
            if (n > req.max_bytes) {
                return fail(Errc::protocol, std::format("the download is too large ({} bytes, limit {})", n, req.max_bytes));
            }
        }
        HttpResult result;
        result.status = status;
        result.final_url = url.text();
        std::vector<std::byte> buf(256 * 1024);
        for (;;) {
            DWORD read = 0;
            if (!::WinHttpReadData(request.get(), buf.data(), static_cast<DWORD>(buf.size()), &read)) {
                return fail_win32("download from " + url.host);
            }
            if (read == 0) break;
            result.bytes += read;
            if (result.bytes > req.max_bytes) {
                return fail(Errc::protocol, std::format("the download exceeds the limit of {} bytes", req.max_bytes));
            }
            UM_TRY(sink(std::span<const std::byte>(buf.data(), read)));
        }
        return result;
    }
    return fail(Errc::protocol, "too many redirects");
}

Result<std::string> http_get_text(const HttpRequest& req) {
    std::string body;
    UM_TRY(http_get(req, [&](std::span<const std::byte> chunk) -> Status {
        body.append(reinterpret_cast<const char*>(chunk.data()), chunk.size());
        return {};
    }));
    return body;
}

}  // namespace unmark::setup
