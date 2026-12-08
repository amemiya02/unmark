#include "unmark/ipc/framing.hpp"

#include <format>

namespace unmark::ipc {

Result<std::string> encode_frame(std::string_view payload, std::size_t max_frame) {
    if (payload.empty()) {
        return fail(Errc::protocol, "empty frames are not allowed");
    }
    if (payload.size() > max_frame) {
        return fail(Errc::protocol, std::format("frame of {} bytes exceeds the {} byte limit", payload.size(), max_frame));
    }
    const auto n = static_cast<std::uint32_t>(payload.size());
    std::string out;
    out.reserve(k_frame_header_size + payload.size());
    out.push_back(static_cast<char>(n & 0xFF));
    out.push_back(static_cast<char>((n >> 8) & 0xFF));
    out.push_back(static_cast<char>((n >> 16) & 0xFF));
    out.push_back(static_cast<char>((n >> 24) & 0xFF));
    out.append(payload);
    return out;
}

Status FrameDecoder::feed(std::span<const std::byte> bytes, std::vector<std::string>& out) {
    if (poisoned_) {
        return fail(Errc::protocol, "frame decoder is in a failed state");
    }
    buffer_.append(reinterpret_cast<const char*>(bytes.data()), bytes.size());

    std::size_t pos = 0;
    while (buffer_.size() - pos >= k_frame_header_size) {
        const auto* h = reinterpret_cast<const unsigned char*>(buffer_.data() + pos);
        const std::uint32_t len = static_cast<std::uint32_t>(h[0]) | (static_cast<std::uint32_t>(h[1]) << 8) |
                                  (static_cast<std::uint32_t>(h[2]) << 16) | (static_cast<std::uint32_t>(h[3]) << 24);
        if (len == 0 || len > max_frame_) {
            poisoned_ = true;
            buffer_.clear();
            return fail(Errc::protocol, std::format("invalid frame length {} (limit {})", len, max_frame_));
        }
        if (buffer_.size() - pos - k_frame_header_size < len) {
            break;  // incomplete frame
        }
        out.emplace_back(buffer_.substr(pos + k_frame_header_size, len));
        pos += k_frame_header_size + len;
    }
    if (pos != 0) {
        buffer_.erase(0, pos);
    }
    return {};
}

}  // namespace unmark::ipc
