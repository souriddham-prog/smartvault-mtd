#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <iomanip>
#include <iostream>
#include <stdexcept>
#include <string_view>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#else
#include <sys/mman.h>
#include <unistd.h>
#endif

namespace {
constexpr std::size_t SECRET_BYTES = 32;
constexpr std::size_t TRIALS = 1000;
constexpr std::size_t PAGE = 4096;
constexpr std::string_view PREFIX = "SV400_SECRET_";
std::atomic<std::uint64_t> sink{0};

void barrier_wipe(void* p, std::size_t n) noexcept {
#ifdef _WIN32
    ::SecureZeroMemory(p, n);
#else
    auto* v = static_cast<volatile std::uint8_t*>(p);
    for (std::size_t i = 0; i < n; ++i) v[i] = 0;
    std::atomic_signal_fence(std::memory_order_seq_cst);
#endif
}

bool lock_pages(void* p, std::size_t n) noexcept {
#ifdef _WIN32
    return ::VirtualLock(p, n) != 0;
#else
    return ::mlock(p, n) == 0;
#endif
}

void unlock_pages(void* p, std::size_t n) noexcept {
#ifdef _WIN32
    (void)::VirtualUnlock(p, n);
#else
    (void)::munlock(p, n);
#endif
}

void* alloc_page() {
#ifdef _WIN32
    void* p = ::VirtualAlloc(nullptr, PAGE, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (!p) throw std::runtime_error("VirtualAlloc failed");
    return p;
#else
    void* p = nullptr;
    if (::posix_memalign(&p, PAGE, PAGE) != 0) throw std::runtime_error("posix_memalign failed");
    return p;
#endif
}

void free_page(void* p) noexcept {
#ifdef _WIN32
    ::VirtualFree(p, 0, MEM_RELEASE);
#else
    ::free(p);
#endif
}

void fill_secret(std::uint8_t* dst, std::uint64_t idx) {
    char prefix[16]{};
    std::snprintf(prefix, sizeof(prefix), "SV400_SECRET_");
    std::memcpy(dst, prefix, PREFIX.size());
    std::uint64_t x = idx;
    for (std::size_t i = 0; i < 18; ++i) { dst[PREFIX.size() + 17 - i] = static_cast<std::uint8_t>('0' + x % 10); x /= 10; }
    for (std::size_t i = PREFIX.size() + 18; i < SECRET_BYTES; ++i) dst[i] = static_cast<std::uint8_t>('A' + ((idx + i) % 26));
    std::uint64_t checksum = 0;
    for (std::size_t i = 0; i < SECRET_BYTES; ++i) checksum = (checksum * 131u) ^ dst[i];
    sink.fetch_xor(checksum, std::memory_order_relaxed);
    barrier_wipe(prefix, sizeof(prefix));
}

std::size_t scan_residual(std::uint8_t** pages, std::size_t count) {
    std::size_t matches = 0;
    for (std::size_t i = 0; i < count; ++i) {
        for (std::size_t j = 0; j + PREFIX.size() <= PAGE; ++j) {
            if (std::memcmp(pages[i] + j, PREFIX.data(), PREFIX.size()) == 0) { ++matches; j += PREFIX.size() - 1; }
        }
    }
    return matches;
}
}

int main() {
    try {
        std::uint8_t* pages[TRIALS];
        for (std::size_t i = 0; i < TRIALS; ++i) {
            pages[i] = static_cast<std::uint8_t*>(alloc_page());
        }
        std::size_t locked = 0;
        for (std::size_t i = 0; i < TRIALS; ++i) {
            if (lock_pages(pages[i], PAGE)) ++locked;
        }
        const auto b0 = std::chrono::steady_clock::now();
        for (std::size_t i = 0; i < TRIALS; ++i) { fill_secret(pages[i], i); std::atomic_signal_fence(std::memory_order_seq_cst); }
        const auto b1 = std::chrono::steady_clock::now();
        const std::size_t baseline = scan_residual(pages, TRIALS);
        (void)b0; (void)b1; (void)baseline;
        const auto h0 = std::chrono::steady_clock::now();
        for (std::size_t i = 0; i < TRIALS; ++i) { fill_secret(pages[i], i); barrier_wipe(pages[i], SECRET_BYTES); unlock_pages(pages[i], PAGE); }
        const auto h1 = std::chrono::steady_clock::now();
        const std::size_t residual = scan_residual(pages, TRIALS);
        const double hardNs = std::chrono::duration<double, std::nano>(h1 - h0).count() / TRIALS;
        for (std::size_t i = 0; i < TRIALS; ++i) free_page(pages[i]);
        if (residual != 0) { std::cerr << "FAIL: locked pages retained " << residual << " marker matches\n"; return 2; }
        std::cout << "## Page-Aligned Memory Scrubber Probe (v4.0.0)\n\nEach trial buffer is allocated on its own 4 KiB page-aligned boundary; VirtualLock/mlock is applied and released per page so no OS page is shared across sibling buffers.\n\n| Buffer method | Trials | Distinct locked pages | Residual matches | Latency (ns/op) |\n|---|---:|---:|---:|---:|\n| Per-page lock/wipe/unlock | " << TRIALS << " | " << locked << "/" << TRIALS << " | " << residual << " (PASS) | " << std::fixed << std::setprecision(1) << hardNs << " |\n\nChecksum sink: " << sink.load() << ".\n";
        return 0;
    } catch (const std::exception& e) { std::cerr << "FAIL: " << e.what() << '\n'; return 1; }
}