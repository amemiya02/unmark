#pragma once
// Tiny reflection helper: bidirectional enum <-> stable wire/database names.

#include <array>
#include <optional>
#include <string_view>
#include <utility>

namespace unmark {

// Specialize with:  static constexpr std::array<std::pair<E, std::string_view>, N> entries{...};
template <class E>
struct EnumNames;

template <class E>
[[nodiscard]] constexpr std::string_view enum_name(E value) noexcept {
    for (const auto& [v, name] : EnumNames<E>::entries) {
        if (v == value) {
            return name;
        }
    }
    return "unknown";
}

template <class E>
[[nodiscard]] constexpr std::optional<E> enum_parse(std::string_view name) noexcept {
    for (const auto& [v, n] : EnumNames<E>::entries) {
        if (n == name) {
            return v;
        }
    }
    return std::nullopt;
}

}  // namespace unmark
