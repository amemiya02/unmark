#include "unmark/core/uuid.hpp"

#include <array>
#include <cstddef>
#include <stdexcept>

#include "unmark/crypto/hash.hpp"

namespace unmark {

std::string new_uuid() {
    std::array<std::byte, 16> b{};
    if (!crypto::random_bytes(b)) {
        // The system RNG failing is unrecoverable; never fall back to a weak generator.
        throw std::runtime_error("BCryptGenRandom failed");
    }
    b[6] = (b[6] & std::byte{0x0F}) | std::byte{0x40};  // version 4
    b[8] = (b[8] & std::byte{0x3F}) | std::byte{0x80};  // RFC 4122 variant

    static constexpr char digits[] = "0123456789abcdef";
    std::string out;
    out.reserve(36);
    for (std::size_t i = 0; i < b.size(); ++i) {
        if (i == 4 || i == 6 || i == 8 || i == 10) {
            out.push_back('-');
        }
        const auto v = static_cast<unsigned>(b[i]);
        out.push_back(digits[v >> 4]);
        out.push_back(digits[v & 0x0F]);
    }
    return out;
}

bool is_uuid(std::string_view s) noexcept {
    if (s.size() != 36) {
        return false;
    }
    for (std::size_t i = 0; i < s.size(); ++i) {
        const char c = s[i];
        if (i == 8 || i == 13 || i == 18 || i == 23) {
            if (c != '-') {
                return false;
            }
        } else if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'))) {
            return false;
        }
    }
    return true;
}

}  // namespace unmark
