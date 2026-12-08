#pragma once
// Length-prefixed framing for the named pipe transport:
//   frame := uint32 little-endian payload length || payload (UTF-8 JSON, no BOM)
// Zero-length frames and frames above the configured limit are protocol violations; the
// connection must be dropped because the stream can no longer be resynchronized.

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "unmark/core/error.hpp"

namespace unmark::ipc {

inline constexpr std::size_t k_frame_header_size = 4;
inline constexpr std::size_t k_default_max_frame = 8u * 1024u * 1024u;  // 8 MiB

[[nodiscard]] Result<std::string> encode_frame(std::string_view payload,
                                               std::size_t max_frame = k_default_max_frame);

class FrameDecoder {
public:
    explicit FrameDecoder(std::size_t max_frame = k_default_max_frame) noexcept : max_frame_(max_frame) {}

    // Appends bytes and moves every completed payload into `out`. On error the decoder is
    // poisoned and every subsequent call fails.
    [[nodiscard]] Status feed(std::span<const std::byte> bytes, std::vector<std::string>& out);
    [[nodiscard]] Status feed(std::string_view bytes, std::vector<std::string>& out) {
        return feed(std::as_bytes(std::span<const char>(bytes.data(), bytes.size())), out);
    }

    // Changes the limit for frames not yet started (e.g. raise it once a peer is authenticated).
    void set_max_frame(std::size_t max_frame) noexcept { max_frame_ = max_frame; }

    [[nodiscard]] std::size_t buffered() const noexcept { return buffer_.size(); }
    [[nodiscard]] bool poisoned() const noexcept { return poisoned_; }

private:
    std::size_t max_frame_;
    std::string buffer_;
    bool poisoned_ = false;
};

}  // namespace unmark::ipc
