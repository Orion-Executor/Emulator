#pragma once

#include <cstddef>
#include <cstdint>

namespace raknet_tap {

enum class Direction : uint8_t {
    Send = 0,
    Recv = 1,
};

inline constexpr uint32_t RECENT_CAP = 128;
inline constexpr uint32_t APP_ID_COUNT = 256;

struct Event {
    uint64_t tick_ms = 0;
    uint32_t seq = 0;
    uint32_t datagram_size = 0;
    uint32_t datagram_seq = 0;
    uint16_t frame_index = 0;
    uint16_t app_len = 0;
    uint8_t direction = 0;
    uint8_t flags = 0;
    uint8_t reliability = 0;
    uint8_t app_id = 0;
    uint8_t split = 0;
    uint8_t reserved[3]{};
};
static_assert(sizeof(Event) == 32);

struct Stats {
    uint64_t send_datagrams = 0;
    uint64_t recv_datagrams = 0;
    uint64_t send_bytes = 0;
    uint64_t recv_bytes = 0;
    uint64_t ack_datagrams = 0;
    uint64_t nak_datagrams = 0;
    uint64_t data_datagrams = 0;
    uint64_t other_datagrams = 0;
    uint64_t malformed_datagrams = 0;
    uint64_t frames = 0;
    uint64_t split_frames = 0;
    uint64_t app_packets = 0;
    uint64_t overlapped_completed = 0;
    uint64_t overlapped_skipped = 0;
    uint64_t pending_overflows = 0;
    uint64_t reliability[8]{};
    uint64_t app_counts[APP_ID_COUNT]{};
    uint32_t top_app_id = 0xFFFFFFFFu;
    uint64_t top_app_count = 0;
};

struct Summary {
    uint64_t send_datagrams = 0;
    uint64_t recv_datagrams = 0;
    uint64_t send_bytes = 0;
    uint64_t recv_bytes = 0;
    uint64_t ack_datagrams = 0;
    uint64_t data_datagrams = 0;
    uint64_t frames = 0;
    uint64_t app_packets = 0;
    uint32_t top_app_id = 0xFFFFFFFFu;
    uint64_t top_app_count = 0;
};

// Passive observer for one UDP datagram. Never touches the buffer or returns
// any value; parsing is bounded to the supplied length.
void on_datagram(Direction dir, const void* data, size_t len);

void note_overlapped_completed();
void note_overlapped_skipped();
void note_pending_overflow();

Stats stats();
// Copies up to cap recent app-packet events, oldest first, newest cap kept.
uint32_t recent(Event* out, uint32_t cap);
// Copies app-id histogram slots [0, min(cap, 256)); returns slots written.
uint32_t app_histogram(uint32_t* out, uint32_t cap);
// True once after the first parsed app packet; used for a watchdog trace line.
bool take_watchdog_summary(Summary& out);
// Test cleanup only.
void reset();

} // namespace raknet_tap
