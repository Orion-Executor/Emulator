#include "raknet_tap.hpp"
#include "win.hpp"

#include <algorithm>
#include <atomic>
#include <cstring>

namespace raknet_tap {

namespace {

std::atomic<uint64_t> g_send_datagrams{0};
std::atomic<uint64_t> g_recv_datagrams{0};
std::atomic<uint64_t> g_send_bytes{0};
std::atomic<uint64_t> g_recv_bytes{0};
std::atomic<uint64_t> g_ack_datagrams{0};
std::atomic<uint64_t> g_nak_datagrams{0};
std::atomic<uint64_t> g_data_datagrams{0};
std::atomic<uint64_t> g_other_datagrams{0};
std::atomic<uint64_t> g_malformed_datagrams{0};
std::atomic<uint64_t> g_frames{0};
std::atomic<uint64_t> g_split_frames{0};
std::atomic<uint64_t> g_app_packets{0};
std::atomic<uint64_t> g_overlapped_completed{0};
std::atomic<uint64_t> g_overlapped_skipped{0};
std::atomic<uint64_t> g_pending_overflows{0};
std::atomic<uint64_t> g_reliability[8]{};
std::atomic<uint64_t> g_app_counts[APP_ID_COUNT]{};

Event g_ring[RECENT_CAP]{};
std::atomic<uint64_t> g_ring_seq{0};
std::atomic<bool> g_summary_pending{false};
std::atomic<bool> g_summary_sent{false};

void push_event(const Event& ev) {
    uint64_t s = g_ring_seq.load(std::memory_order_acquire);
    for (;;) {
        if ((s & 1u) != 0) {
            YieldProcessor();
            s = g_ring_seq.load(std::memory_order_acquire);
            continue;
        }
        if (g_ring_seq.compare_exchange_weak(s, s + 1, std::memory_order_acq_rel, std::memory_order_acquire)) break;
    }
    Event copy = ev;
    copy.seq = static_cast<uint32_t>(s >> 1);
    g_ring[(s >> 1) % RECENT_CAP] = copy;
    g_ring_seq.store(s + 2, std::memory_order_release);
}

void parse_data(uint8_t flags, uint32_t dg_seq, uint32_t dg_size, const uint8_t* p, size_t len, Direction dir) {
    size_t off = 4;
    uint32_t frame_index = 0;
    bool malformed = false;
    while (off < len) {
        if (len - off < 3) {
            malformed = true;
            break;
        }
        const uint8_t rel_byte = p[off];
        const uint8_t reliability = static_cast<uint8_t>((rel_byte >> 5) & 7u);
        const bool split = (rel_byte & 0x10u) != 0;
        const uint32_t bit_len = (static_cast<uint32_t>(p[off + 1]) << 8) | static_cast<uint32_t>(p[off + 2]);
        const uint64_t body_len = (static_cast<uint64_t>(bit_len) + 7u) / 8u;

        size_t header_len = 3;
        const bool reliable = reliability == 2 || reliability == 3 || reliability == 4 || reliability == 6 ||
                              reliability == 7;
        const bool ordered = reliability == 1 || reliability == 3 || reliability == 4 || reliability == 7;
        if (reliable) header_len += 3;
        if (ordered) header_len += 4;
        if (split) header_len += 10;
        if (header_len > len - off || body_len > len - off - header_len) {
            malformed = true;
            break;
        }

        g_frames.fetch_add(1, std::memory_order_relaxed);
        g_reliability[reliability].fetch_add(1, std::memory_order_relaxed);

        if (split) {
            g_split_frames.fetch_add(1, std::memory_order_relaxed);
        } else if (body_len > 0) {
            const uint8_t* body = p + off + header_len;
            uint8_t app_id = body[0];
            uint32_t app_len = static_cast<uint32_t>(body_len);
            if (app_id == 0x1B && body_len >= 10) {
                app_id = body[9];
                app_len = static_cast<uint32_t>(body_len - 9);
            }
            g_app_packets.fetch_add(1, std::memory_order_relaxed);
            g_app_counts[app_id].fetch_add(1, std::memory_order_relaxed);

            Event ev{};
            ev.tick_ms = GetTickCount64();
            ev.datagram_size = dg_size;
            ev.datagram_seq = dg_seq;
            ev.frame_index = static_cast<uint16_t>(std::min<uint32_t>(frame_index, 0xFFFFu));
            ev.app_len = static_cast<uint16_t>(std::min<uint32_t>(app_len, 0xFFFFu));
            ev.direction = static_cast<uint8_t>(dir);
            ev.flags = flags;
            ev.reliability = reliability;
            ev.app_id = app_id;
            ev.split = split ? 1u : 0u;
            push_event(ev);
            if (!g_summary_sent.load(std::memory_order_relaxed)) {
                g_summary_pending.store(true, std::memory_order_release);
            }
        }
        ++frame_index;
        off += header_len + static_cast<size_t>(body_len);
    }
    if (malformed) g_malformed_datagrams.fetch_add(1, std::memory_order_relaxed);
}

} // namespace

void on_datagram(Direction dir, const void* data, size_t len) {
    const auto* p = static_cast<const uint8_t*>(data);
    if (!p || len == 0) return;
    if (dir == Direction::Send) {
        g_send_datagrams.fetch_add(1, std::memory_order_relaxed);
        g_send_bytes.fetch_add(len, std::memory_order_relaxed);
    } else {
        g_recv_datagrams.fetch_add(1, std::memory_order_relaxed);
        g_recv_bytes.fetch_add(len, std::memory_order_relaxed);
    }
    const uint8_t flags = p[0];
    if ((flags & 0x80u) == 0) {
        g_other_datagrams.fetch_add(1, std::memory_order_relaxed);
        return;
    }
    if ((flags & 0x40u) != 0) {
        g_ack_datagrams.fetch_add(1, std::memory_order_relaxed);
        return;
    }
    if ((flags & 0x20u) != 0) {
        g_nak_datagrams.fetch_add(1, std::memory_order_relaxed);
        return;
    }
    if (len < 4) {
        g_malformed_datagrams.fetch_add(1, std::memory_order_relaxed);
        return;
    }
    g_data_datagrams.fetch_add(1, std::memory_order_relaxed);
    const uint32_t dg_seq = static_cast<uint32_t>(p[1]) | (static_cast<uint32_t>(p[2]) << 8) |
                            (static_cast<uint32_t>(p[3]) << 16);
    parse_data(flags, dg_seq, static_cast<uint32_t>(std::min<size_t>(len, 0xFFFFFFFFu)), p, len, dir);
}

void note_overlapped_completed() {
    g_overlapped_completed.fetch_add(1, std::memory_order_relaxed);
}

void note_overlapped_skipped() {
    g_overlapped_skipped.fetch_add(1, std::memory_order_relaxed);
}

void note_pending_overflow() {
    g_pending_overflows.fetch_add(1, std::memory_order_relaxed);
}

Stats stats() {
    Stats s{};
    s.send_datagrams = g_send_datagrams.load(std::memory_order_relaxed);
    s.recv_datagrams = g_recv_datagrams.load(std::memory_order_relaxed);
    s.send_bytes = g_send_bytes.load(std::memory_order_relaxed);
    s.recv_bytes = g_recv_bytes.load(std::memory_order_relaxed);
    s.ack_datagrams = g_ack_datagrams.load(std::memory_order_relaxed);
    s.nak_datagrams = g_nak_datagrams.load(std::memory_order_relaxed);
    s.data_datagrams = g_data_datagrams.load(std::memory_order_relaxed);
    s.other_datagrams = g_other_datagrams.load(std::memory_order_relaxed);
    s.malformed_datagrams = g_malformed_datagrams.load(std::memory_order_relaxed);
    s.frames = g_frames.load(std::memory_order_relaxed);
    s.split_frames = g_split_frames.load(std::memory_order_relaxed);
    s.app_packets = g_app_packets.load(std::memory_order_relaxed);
    s.overlapped_completed = g_overlapped_completed.load(std::memory_order_relaxed);
    s.overlapped_skipped = g_overlapped_skipped.load(std::memory_order_relaxed);
    s.pending_overflows = g_pending_overflows.load(std::memory_order_relaxed);
    for (uint32_t i = 0; i < 8; ++i) s.reliability[i] = g_reliability[i].load(std::memory_order_relaxed);
    uint64_t top = 0;
    uint32_t top_id = 0xFFFFFFFFu;
    for (uint32_t i = 0; i < APP_ID_COUNT; ++i) {
        const uint64_t c = g_app_counts[i].load(std::memory_order_relaxed);
        s.app_counts[i] = c;
        if (c > top) {
            top = c;
            top_id = i;
        }
    }
    s.top_app_id = top == 0 ? 0xFFFFFFFFu : top_id;
    s.top_app_count = top;
    return s;
}

uint32_t recent(Event* out, uint32_t cap) {
    if (!out || cap == 0) return 0;
    if (cap > RECENT_CAP) cap = RECENT_CAP;
    Event local[RECENT_CAP]{};
    uint64_t total = 0;
    for (;;) {
        const uint64_t s1 = g_ring_seq.load(std::memory_order_acquire);
        if ((s1 & 1u) != 0) {
            YieldProcessor();
            continue;
        }
        total = s1 >> 1;
        std::memcpy(local, g_ring, sizeof(local));
        std::atomic_thread_fence(std::memory_order_acquire);
        const uint64_t s2 = g_ring_seq.load(std::memory_order_acquire);
        if (s1 == s2) break;
    }
    uint32_t count = static_cast<uint32_t>(std::min<uint64_t>(total, RECENT_CAP));
    if (count > cap) count = cap;
    const uint64_t start = total - count;
    for (uint32_t i = 0; i < count; ++i) out[i] = local[(start + i) % RECENT_CAP];
    return count;
}

uint32_t app_histogram(uint32_t* out, uint32_t cap) {
    if (!out || cap == 0) return 0;
    const uint32_t n = std::min<uint32_t>(cap, APP_ID_COUNT);
    for (uint32_t i = 0; i < n; ++i) {
        const uint64_t c = g_app_counts[i].load(std::memory_order_relaxed);
        out[i] = c > 0xFFFFFFFFu ? 0xFFFFFFFFu : static_cast<uint32_t>(c);
    }
    return n;
}

bool take_watchdog_summary(Summary& out) {
    if (!g_summary_pending.exchange(false, std::memory_order_acq_rel)) return false;
    g_summary_sent.store(true, std::memory_order_release);
    out.send_datagrams = g_send_datagrams.load(std::memory_order_relaxed);
    out.recv_datagrams = g_recv_datagrams.load(std::memory_order_relaxed);
    out.send_bytes = g_send_bytes.load(std::memory_order_relaxed);
    out.recv_bytes = g_recv_bytes.load(std::memory_order_relaxed);
    out.ack_datagrams = g_ack_datagrams.load(std::memory_order_relaxed);
    out.data_datagrams = g_data_datagrams.load(std::memory_order_relaxed);
    out.frames = g_frames.load(std::memory_order_relaxed);
    out.app_packets = g_app_packets.load(std::memory_order_relaxed);
    uint64_t top = 0;
    uint32_t top_id = 0xFFFFFFFFu;
    for (uint32_t i = 0; i < APP_ID_COUNT; ++i) {
        const uint64_t c = g_app_counts[i].load(std::memory_order_relaxed);
        if (c > top) {
            top = c;
            top_id = i;
        }
    }
    out.top_app_id = top == 0 ? 0xFFFFFFFFu : top_id;
    out.top_app_count = top;
    return true;
}

void reset() {
    g_send_datagrams.store(0, std::memory_order_release);
    g_recv_datagrams.store(0, std::memory_order_release);
    g_send_bytes.store(0, std::memory_order_release);
    g_recv_bytes.store(0, std::memory_order_release);
    g_ack_datagrams.store(0, std::memory_order_release);
    g_nak_datagrams.store(0, std::memory_order_release);
    g_data_datagrams.store(0, std::memory_order_release);
    g_other_datagrams.store(0, std::memory_order_release);
    g_malformed_datagrams.store(0, std::memory_order_release);
    g_frames.store(0, std::memory_order_release);
    g_split_frames.store(0, std::memory_order_release);
    g_app_packets.store(0, std::memory_order_release);
    g_overlapped_completed.store(0, std::memory_order_release);
    g_overlapped_skipped.store(0, std::memory_order_release);
    g_pending_overflows.store(0, std::memory_order_release);
    for (uint32_t i = 0; i < 8; ++i) g_reliability[i].store(0, std::memory_order_release);
    for (uint32_t i = 0; i < APP_ID_COUNT; ++i) g_app_counts[i].store(0, std::memory_order_release);
    g_ring_seq.store(0, std::memory_order_release);
    g_summary_pending.store(false, std::memory_order_release);
    g_summary_sent.store(false, std::memory_order_release);
    std::memset(g_ring, 0, sizeof(g_ring));
}

} // namespace raknet_tap
