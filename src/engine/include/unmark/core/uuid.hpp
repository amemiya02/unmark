#pragma once

#include <string>
#include <string_view>

namespace unmark {

// Random (version 4) UUID in lowercase canonical form "xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx".
[[nodiscard]] std::string new_uuid();
[[nodiscard]] bool is_uuid(std::string_view s) noexcept;

}  // namespace unmark
