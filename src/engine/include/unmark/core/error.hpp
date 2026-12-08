#pragma once
// Error model for the whole engine: every fallible operation returns Result<T>
// (std::expected<T, Error>). Exceptions never cross module boundaries.

#include <cstdint>
#include <expected>
#include <source_location>
#include <string>
#include <string_view>
#include <utility>

namespace unmark {

enum class Errc : std::uint16_t {
    win32 = 1,              // Win32 / HRESULT failure; see Error::hr
    invalid_argument,
    not_found,
    already_exists,
    access_denied,
    unsupported,
    conflict,               // object is in a state that does not allow the operation
    precondition_failed,    // safety invariant would be violated
    integrity_violation,    // hash / checksum / authentication tag mismatch
    cancelled,
    timeout,
    parse_error,
    database,
    protocol,
    crypto,
    requires_confirmation,  // destructive action needs explicit user consent
    busy,
    internal,
};

[[nodiscard]] std::string_view to_string(Errc code) noexcept;

struct Error {
    Errc code = Errc::internal;
    std::int32_t hr = 0;   // HRESULT; 0 (S_OK) when not applicable
    std::string message;   // UTF-8, human readable
    std::string where;     // "file:line"

    [[nodiscard]] static Error make(Errc code, std::string message,
                                    std::source_location loc = std::source_location::current());
    [[nodiscard]] static Error from_hresult(std::int32_t hr, std::string context,
                                            std::source_location loc = std::source_location::current());
    [[nodiscard]] static Error from_win32(std::uint32_t win32_error, std::string context,
                                          std::source_location loc = std::source_location::current());
    // Captures GetLastError() immediately.
    [[nodiscard]] static Error last_win32(std::string context,
                                          std::source_location loc = std::source_location::current());

    // "<code>: <message> (hr=0x80070005: Access is denied.) [file:line]"
    [[nodiscard]] std::string describe() const;

    [[nodiscard]] bool is_win32(std::uint32_t win32_error) const noexcept;
};

template <class T>
using Result = std::expected<T, Error>;
using Status = std::expected<void, Error>;

[[nodiscard]] inline std::unexpected<Error> fail(Errc code, std::string message,
                                                 std::source_location loc = std::source_location::current()) {
    return std::unexpected(Error::make(code, std::move(message), loc));
}
[[nodiscard]] inline std::unexpected<Error> fail_win32(std::string context,
                                                       std::source_location loc = std::source_location::current()) {
    return std::unexpected(Error::last_win32(std::move(context), loc));
}
[[nodiscard]] inline std::unexpected<Error> fail_win32(std::uint32_t win32_error, std::string context,
                                                       std::source_location loc = std::source_location::current()) {
    return std::unexpected(Error::from_win32(win32_error, std::move(context), loc));
}
[[nodiscard]] inline std::unexpected<Error> fail_hr(std::int32_t hr, std::string context,
                                                    std::source_location loc = std::source_location::current()) {
    return std::unexpected(Error::from_hresult(hr, std::move(context), loc));
}

// Human readable text for a Win32 error code (FormatMessageW, en-US preferred), UTF-8.
[[nodiscard]] std::string win32_message(std::uint32_t win32_error);

}  // namespace unmark

#define UM_CONCAT_IMPL_(a, b) a##b
#define UM_CONCAT_(a, b) UM_CONCAT_IMPL_(a, b)

// Propagates the error of a Result/Status expression (like Rust's `?`).
#define UM_TRY(...)                                                          \
    do {                                                                     \
        if (auto&& um_try_r_ = (__VA_ARGS__); !um_try_r_) [[unlikely]] {     \
            return ::std::unexpected(::std::move(um_try_r_).error());        \
        }                                                                    \
    } while (false)

// `UM_TRY_ASSIGN(auto x, expr);` or `UM_TRY_ASSIGN(x, expr);`
#define UM_TRY_ASSIGN(lhs, ...) UM_TRY_ASSIGN_IMPL_(UM_CONCAT_(um_try_v_, __COUNTER__), lhs, __VA_ARGS__)
#define UM_TRY_ASSIGN_IMPL_(tmp, lhs, ...)                                   \
    auto tmp = (__VA_ARGS__);                                                \
    if (!tmp) [[unlikely]] {                                                 \
        return ::std::unexpected(::std::move(tmp).error());                  \
    }                                                                        \
    lhs = ::std::move(*tmp)
