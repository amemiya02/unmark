#include "unmark/core/error.hpp"

#include <windows.h>

#include <format>

#include "unmark/core/strings.hpp"

namespace unmark {

std::string_view to_string(Errc code) noexcept {
    switch (code) {
        case Errc::win32: return "win32";
        case Errc::invalid_argument: return "invalid_argument";
        case Errc::not_found: return "not_found";
        case Errc::already_exists: return "already_exists";
        case Errc::access_denied: return "access_denied";
        case Errc::unsupported: return "unsupported";
        case Errc::conflict: return "conflict";
        case Errc::precondition_failed: return "precondition_failed";
        case Errc::integrity_violation: return "integrity_violation";
        case Errc::cancelled: return "cancelled";
        case Errc::timeout: return "timeout";
        case Errc::parse_error: return "parse_error";
        case Errc::database: return "database";
        case Errc::protocol: return "protocol";
        case Errc::crypto: return "crypto";
        case Errc::requires_confirmation: return "requires_confirmation";
        case Errc::busy: return "busy";
        case Errc::internal: return "internal";
    }
    return "unknown";
}

namespace {

std::string short_location(const std::source_location& loc) {
    std::string_view file = loc.file_name();
    if (const auto pos = file.find_last_of("\\/"); pos != std::string_view::npos) {
        file = file.substr(pos + 1);
    }
    return std::format("{}:{}", file, loc.line());
}

Errc classify_hresult(std::int32_t hr) noexcept {
    switch (static_cast<HRESULT>(hr)) {
        case E_ACCESSDENIED: return Errc::access_denied;
        case E_INVALIDARG: return Errc::invalid_argument;
        case E_NOTIMPL: return Errc::unsupported;
        case E_ABORT: return Errc::cancelled;
        default: break;
    }
    if (HRESULT_FACILITY(hr) == FACILITY_WIN32) {
        switch (HRESULT_CODE(hr)) {
            case ERROR_FILE_NOT_FOUND:
            case ERROR_PATH_NOT_FOUND:
            case ERROR_SERVICE_DOES_NOT_EXIST:
            case ERROR_NOT_FOUND: return Errc::not_found;
            case ERROR_ALREADY_EXISTS:
            case ERROR_FILE_EXISTS:
            case ERROR_SERVICE_EXISTS: return Errc::already_exists;
            case ERROR_ACCESS_DENIED:
            case ERROR_PRIVILEGE_NOT_HELD: return Errc::access_denied;
            case ERROR_CANCELLED:
            case ERROR_OPERATION_ABORTED: return Errc::cancelled;
            case ERROR_TIMEOUT:
            case WAIT_TIMEOUT:
            case ERROR_SEM_TIMEOUT: return Errc::timeout;
            case ERROR_NOT_SUPPORTED:
            case ERROR_INVALID_FUNCTION: return Errc::unsupported;
            case ERROR_SHARING_VIOLATION:
            case ERROR_LOCK_VIOLATION:
            case ERROR_BUSY:
            case ERROR_PIPE_BUSY: return Errc::busy;
            case ERROR_INVALID_PARAMETER: return Errc::invalid_argument;
            default: break;
        }
    }
    return Errc::win32;
}

}  // namespace

Error Error::make(Errc code, std::string message, std::source_location loc) {
    return Error{code, 0, std::move(message), short_location(loc)};
}

Error Error::from_hresult(std::int32_t hr, std::string context, std::source_location loc) {
    return Error{classify_hresult(hr), hr, std::move(context), short_location(loc)};
}

Error Error::from_win32(std::uint32_t win32_error, std::string context, std::source_location loc) {
    return from_hresult(static_cast<std::int32_t>(HRESULT_FROM_WIN32(win32_error)), std::move(context), loc);
}

Error Error::last_win32(std::string context, std::source_location loc) {
    const DWORD err = ::GetLastError();
    return from_win32(err == ERROR_SUCCESS ? ERROR_GEN_FAILURE : err, std::move(context), loc);
}

bool Error::is_win32(std::uint32_t win32_error) const noexcept {
    return hr == static_cast<std::int32_t>(HRESULT_FROM_WIN32(win32_error));
}

std::string Error::describe() const {
    std::string out = std::format("{}: {}", to_string(code), message);
    if (hr != 0) {
        const auto sys = win32_message(static_cast<std::uint32_t>(hr));
        if (sys.empty()) {
            out += std::format(" (hr=0x{:08X})", static_cast<std::uint32_t>(hr));
        } else {
            out += std::format(" (hr=0x{:08X}: {})", static_cast<std::uint32_t>(hr), sys);
        }
    }
    if (!where.empty()) {
        out += std::format(" [{}]", where);
    }
    return out;
}

std::string win32_message(std::uint32_t code) {
    wchar_t* buffer = nullptr;
    constexpr DWORD flags =
        FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS;
    DWORD len = ::FormatMessageW(flags, nullptr, code, MAKELANGID(LANG_ENGLISH, SUBLANG_ENGLISH_US),
                                 reinterpret_cast<LPWSTR>(&buffer), 0, nullptr);
    if (len == 0) {
        len = ::FormatMessageW(flags, nullptr, code, 0, reinterpret_cast<LPWSTR>(&buffer), 0, nullptr);
    }
    if (len == 0 || buffer == nullptr) {
        return {};
    }
    std::wstring_view text(buffer, len);
    while (!text.empty() && (text.back() == L'\r' || text.back() == L'\n' || text.back() == L' ' ||
                             text.back() == L'.')) {
        text.remove_suffix(1);
    }
    std::string utf8 = str::to_utf8(text);
    ::LocalFree(buffer);
    return utf8;
}

}  // namespace unmark
