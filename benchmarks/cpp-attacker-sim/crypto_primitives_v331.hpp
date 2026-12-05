#pragma once

#include <algorithm>
#include <array>
#include <atomic>
#include <bit>
#include <cstdint>
#include <cstring>
#include <random>
#include <span>
#include <stdexcept>
#include <vector>

namespace smartvault::v331 {

// --- Compiler-barrier secure wipe utility ---

inline void secure_wipe_bytes(void* ptr, std::size_t len) noexcept {
    if (ptr == nullptr || len == 0) {
        return;
    }
    volatile auto* p = static_cast<volatile std::uint8_t*>(ptr);
    for (std::size_t i = 0; i < len; ++i) {
        p[i] = 0;
    }
    std::atomic_signal_fence(std::memory_order_seq_cst);
}

// --- FIPS 180-4 SHA-256 ---

class Sha256 {
public:
    Sha256() noexcept { reset(); }

    void reset() noexcept {
        state_ = {
            0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
            0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u
        };
        total_bits_ = 0;
        buf_len_ = 0;
    }

    void update(std::span<const std::uint8_t> data) noexcept {
        std::size_t offset = 0;
        if (buf_len_ > 0) {
            std::size_t take = std::min<std::size_t>(64 - buf_len_, data.size());
            std::memcpy(buf_.data() + buf_len_, data.data(), take);
            buf_len_ += take;
            offset += take;
            total_bits_ += static_cast<std::uint64_t>(take) * 8ULL;
            if (buf_len_ == 64) {
                compress_block(buf_.data());
                buf_len_ = 0;
            }
        }
        while (offset + 64 <= data.size()) {
            compress_block(data.data() + offset);
            total_bits_ += 512ULL;
            offset += 64;
        }
        if (offset < data.size()) {
            std::size_t rem = data.size() - offset;
            std::memcpy(buf_.data(), data.data() + offset, rem);
            buf_len_ = rem;
            total_bits_ += static_cast<std::uint64_t>(rem) * 8ULL;
        }
    }

    std::array<std::uint8_t, 32> finalize() noexcept {
        buf_[buf_len_++] = 0x80u;
        if (buf_len_ > 56) {
            while (buf_len_ < 64) {
                buf_[buf_len_++] = 0x00u;
            }
            compress_block(buf_.data());
            buf_len_ = 0;
        }
        while (buf_len_ < 56) {
            buf_[buf_len_++] = 0x00u;
        }
        for (int i = 7; i >= 0; --i) {
            buf_[buf_len_++] = static_cast<std::uint8_t>((total_bits_ >> (i * 8)) & 0xFFu);
        }
        compress_block(buf_.data());

        std::array<std::uint8_t, 32> out{};
        for (std::size_t i = 0; i < 8; ++i) {
            out[i * 4] = static_cast<std::uint8_t>((state_[i] >> 24) & 0xFFu);
            out[i * 4 + 1] = static_cast<std::uint8_t>((state_[i] >> 16) & 0xFFu);
            out[i * 4 + 2] = static_cast<std::uint8_t>((state_[i] >> 8) & 0xFFu);
            out[i * 4 + 3] = static_cast<std::uint8_t>(state_[i] & 0xFFu);
        }
        reset();
        return out;
    }

private:
    static constexpr std::array<std::uint32_t, 64> K = {
        0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
        0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
        0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
        0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
        0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
        0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
        0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
        0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
    };

    std::array<std::uint32_t, 8> state_{};
    std::array<std::uint8_t, 64> buf_{};
    std::uint64_t total_bits_ = 0;
    std::size_t buf_len_ = 0;

    void compress_block(const std::uint8_t* block) noexcept {
        std::array<std::uint32_t, 64> w{};
        for (std::size_t i = 0; i < 16; ++i) {
            w[i] = (static_cast<std::uint32_t>(block[i * 4]) << 24)
                 | (static_cast<std::uint32_t>(block[i * 4 + 1]) << 16)
                 | (static_cast<std::uint32_t>(block[i * 4 + 2]) << 8)
                 | static_cast<std::uint32_t>(block[i * 4 + 3]);
        }
        for (std::size_t i = 16; i < 64; ++i) {
            const std::uint32_t s0 = std::rotr(w[i - 15], 7) ^ std::rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
            const std::uint32_t s1 = std::rotr(w[i - 2], 17) ^ std::rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }
        std::uint32_t a = state_[0], b = state_[1], c = state_[2], d = state_[3];
        std::uint32_t e = state_[4], f = state_[5], g = state_[6], h = state_[7];
        for (std::size_t i = 0; i < 64; ++i) {
            const std::uint32_t S1 = std::rotr(e, 6) ^ std::rotr(e, 11) ^ std::rotr(e, 25);
            const std::uint32_t ch = (e & f) ^ ((~e) & g);
            const std::uint32_t temp1 = h + S1 + ch + K[i] + w[i];
            const std::uint32_t S0 = std::rotr(a, 2) ^ std::rotr(a, 13) ^ std::rotr(a, 22);
            const std::uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            const std::uint32_t temp2 = S0 + maj;
            h = g;
            g = f;
            f = e;
            e = d + temp1;
            d = c;
            c = b;
            b = a;
            a = temp1 + temp2;
        }
        state_[0] += a; state_[1] += b; state_[2] += c; state_[3] += d;
        state_[4] += e; state_[5] += f; state_[6] += g; state_[7] += h;
    }
};

inline std::array<std::uint8_t, 32> sha256(std::span<const std::uint8_t> data) noexcept {
    Sha256 h;
    h.update(data);
    return h.finalize();
}

// --- RFC 2104 HMAC-SHA256 ---

inline std::array<std::uint8_t, 32> hmac_sha256(
    std::span<const std::uint8_t> key,
    std::span<const std::uint8_t> message
) noexcept {
    std::array<std::uint8_t, 64> key_block{};
    if (key.size() > 64) {
        auto hashed = sha256(key);
        std::memcpy(key_block.data(), hashed.data(), 32);
    } else if (!key.empty()) {
        std::memcpy(key_block.data(), key.data(), key.size());
    }

    std::array<std::uint8_t, 64> ipad{};
    std::array<std::uint8_t, 64> opad{};
    for (std::size_t i = 0; i < 64; ++i) {
        ipad[i] = static_cast<std::uint8_t>(key_block[i] ^ 0x36u);
        opad[i] = static_cast<std::uint8_t>(key_block[i] ^ 0x5cu);
    }

    Sha256 inner;
    inner.update(ipad);
    inner.update(message);
    auto inner_digest = inner.finalize();

    Sha256 outer;
    outer.update(opad);
    outer.update(inner_digest);
    auto result = outer.finalize();

    secure_wipe_bytes(key_block.data(), key_block.size());
    secure_wipe_bytes(ipad.data(), ipad.size());
    secure_wipe_bytes(opad.data(), opad.size());
    secure_wipe_bytes(inner_digest.data(), inner_digest.size());
    return result;
}

// --- FIPS 202 SHA3-256 (Keccak-f[1600], rate = 136 bytes) ---

class Sha3_256 {
public:
    static constexpr std::size_t RATE_BYTES = 136;

    Sha3_256() noexcept { reset(); }

    void reset() noexcept {
        state_.fill(0);
        buf_.fill(0);
        buf_len_ = 0;
    }

    void update(std::span<const std::uint8_t> data) noexcept {
        std::size_t offset = 0;
        if (buf_len_ > 0) {
            std::size_t take = std::min<std::size_t>(RATE_BYTES - buf_len_, data.size());
            std::memcpy(buf_.data() + buf_len_, data.data(), take);
            buf_len_ += take;
            offset += take;
            if (buf_len_ == RATE_BYTES) {
                absorb_block(buf_.data());
                buf_len_ = 0;
            }
        }
        while (offset + RATE_BYTES <= data.size()) {
            absorb_block(data.data() + offset);
            offset += RATE_BYTES;
        }
        if (offset < data.size()) {
            std::size_t rem = data.size() - offset;
            std::memcpy(buf_.data(), data.data() + offset, rem);
            buf_len_ = rem;
        }
    }

    std::array<std::uint8_t, 32> finalize() noexcept {
        std::memset(buf_.data() + buf_len_, 0, RATE_BYTES - buf_len_);
        buf_[buf_len_] ^= 0x06u;
        buf_[RATE_BYTES - 1] ^= 0x80u;
        absorb_block(buf_.data());

        std::array<std::uint8_t, 32> out{};
        for (std::size_t i = 0; i < 4; ++i) {
            std::uint64_t lane = state_[i];
            for (std::size_t b = 0; b < 8; ++b) {
                out[i * 8 + b] = static_cast<std::uint8_t>((lane >> (b * 8)) & 0xFFu);
            }
        }
        reset();
        return out;
    }

private:
    static constexpr std::array<std::uint64_t, 24> RC = {
        0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL, 0x8000000080008000ULL,
        0x000000000000808bULL, 0x0000000080000001ULL, 0x8000000080008081ULL, 0x8000000000008009ULL,
        0x000000000000008aULL, 0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000aULL,
        0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL, 0x8000000000008003ULL,
        0x8000000000008002ULL, 0x8000000000000080ULL, 0x000000000000800aULL, 0x800000008000000aULL,
        0x8000000080008081ULL, 0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL
    };

    static constexpr std::array<unsigned, 24> RHO_OFFSETS = {
        1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14,
        27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44
    };

    static constexpr std::array<std::size_t, 24> PI_LANE = {
        10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4,
        15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1
    };

    std::array<std::uint64_t, 25> state_{};
    std::array<std::uint8_t, RATE_BYTES> buf_{};
    std::size_t buf_len_ = 0;

    void absorb_block(const std::uint8_t* block) noexcept {
        for (std::size_t i = 0; i < RATE_BYTES / 8; ++i) {
            std::uint64_t lane = 0;
            for (std::size_t b = 0; b < 8; ++b) {
                lane |= static_cast<std::uint64_t>(block[i * 8 + b]) << (b * 8);
            }
            state_[i] ^= lane;
        }
        keccak_f1600();
    }

    void keccak_f1600() noexcept {
        std::array<std::uint64_t, 5> c{};
        std::array<std::uint64_t, 5> d{};
        for (std::size_t round = 0; round < 24; ++round) {
            // Theta
            for (std::size_t x = 0; x < 5; ++x) {
                c[x] = state_[x] ^ state_[x + 5] ^ state_[x + 10] ^ state_[x + 15] ^ state_[x + 20];
            }
            for (std::size_t x = 0; x < 5; ++x) {
                d[x] = c[(x + 4) % 5] ^ std::rotl(c[(x + 1) % 5], 1);
                for (std::size_t y = 0; y < 25; y += 5) {
                    state_[y + x] ^= d[x];
                }
            }
            // Rho + Pi
            std::uint64_t current = state_[1];
            for (std::size_t i = 0; i < 24; ++i) {
                const std::size_t j = PI_LANE[i];
                const std::uint64_t next = state_[j];
                state_[j] = std::rotl(current, RHO_OFFSETS[i]);
                current = next;
            }
            // Chi
            for (std::size_t y = 0; y < 25; y += 5) {
                const std::array<std::uint64_t, 5> row = {
                    state_[y], state_[y + 1], state_[y + 2], state_[y + 3], state_[y + 4]
                };
                for (std::size_t x = 0; x < 5; ++x) {
                    state_[y + x] = row[x] ^ ((~row[(x + 1) % 5]) & row[(x + 2) % 5]);
                }
            }
            // Iota
            state_[0] ^= RC[round];
        }
    }
};

inline std::array<std::uint8_t, 32> sha3_256(std::span<const std::uint8_t> data) noexcept {
    Sha3_256 h;
    h.update(data);
    return h.finalize();
}

// --- FIPS 197 AES-256 + AES-256-CTR (Big-Endian 128-bit Counter) ---

class Aes256Ctr {
public:
    explicit Aes256Ctr(std::span<const std::uint8_t, 32> key) noexcept {
        expand_key(key);
    }

    ~Aes256Ctr() noexcept {
        secure_wipe_bytes(round_keys_.data(), round_keys_.size() * sizeof(std::uint32_t));
    }

    void process(
        std::span<const std::uint8_t, 16> iv,
        std::span<const std::uint8_t> input,
        std::span<std::uint8_t> output
    ) const noexcept {
        std::array<std::uint8_t, 16> counter{};
        std::memcpy(counter.data(), iv.data(), 16);
        std::array<std::uint8_t, 16> keystream{};

        std::size_t offset = 0;
        while (offset < input.size()) {
            encrypt_block(counter.data(), keystream.data());
            const std::size_t chunk = std::min<std::size_t>(16, input.size() - offset);
            for (std::size_t i = 0; i < chunk; ++i) {
                output[offset + i] = static_cast<std::uint8_t>(input[offset + i] ^ keystream[i]);
            }
            increment_be128(counter);
            offset += chunk;
        }
        secure_wipe_bytes(counter.data(), counter.size());
        secure_wipe_bytes(keystream.data(), keystream.size());
    }

private:
    static constexpr std::array<std::uint8_t, 256> SBOX = {
        0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
        0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
        0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
        0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
        0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
        0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
        0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
        0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
        0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
        0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
        0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
        0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
        0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
        0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
        0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
        0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16
    };

    static constexpr std::array<std::uint8_t, 10> RCON = {
        0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36
    };

    std::array<std::uint32_t, 60> round_keys_{};

    static std::uint32_t sub_word(std::uint32_t w) noexcept {
        return (static_cast<std::uint32_t>(SBOX[(w >> 24) & 0xFFu]) << 24)
             | (static_cast<std::uint32_t>(SBOX[(w >> 16) & 0xFFu]) << 16)
             | (static_cast<std::uint32_t>(SBOX[(w >> 8) & 0xFFu]) << 8)
             | static_cast<std::uint32_t>(SBOX[w & 0xFFu]);
    }

    static std::uint8_t xtime(std::uint8_t x) noexcept {
        return static_cast<std::uint8_t>((x << 1) ^ ((x & 0x80u) ? 0x1bu : 0x00u));
    }

    static void increment_be128(std::array<std::uint8_t, 16>& ctr) noexcept {
        for (int i = 15; i >= 0; --i) {
            if (++ctr[static_cast<std::size_t>(i)] != 0) {
                break;
            }
        }
    }

    void expand_key(std::span<const std::uint8_t, 32> key) noexcept {
        for (std::size_t i = 0; i < 8; ++i) {
            round_keys_[i] = (static_cast<std::uint32_t>(key[i * 4]) << 24)
                           | (static_cast<std::uint32_t>(key[i * 4 + 1]) << 16)
                           | (static_cast<std::uint32_t>(key[i * 4 + 2]) << 8)
                           | static_cast<std::uint32_t>(key[i * 4 + 3]);
        }
        for (std::size_t i = 8; i < 60; ++i) {
            std::uint32_t temp = round_keys_[i - 1];
            if (i % 8 == 0) {
                temp = sub_word(std::rotl(temp, 8))
                     ^ (static_cast<std::uint32_t>(RCON[(i / 8) - 1]) << 24);
            } else if (i % 8 == 4) {
                temp = sub_word(temp);
            }
            round_keys_[i] = round_keys_[i - 8] ^ temp;
        }
    }

    void add_round_key(std::array<std::uint8_t, 16>& s, std::size_t round) const noexcept {
        for (std::size_t c = 0; c < 4; ++c) {
            const std::uint32_t rk = round_keys_[round * 4 + c];
            s[c * 4 + 0] ^= static_cast<std::uint8_t>((rk >> 24) & 0xFFu);
            s[c * 4 + 1] ^= static_cast<std::uint8_t>((rk >> 16) & 0xFFu);
            s[c * 4 + 2] ^= static_cast<std::uint8_t>((rk >> 8) & 0xFFu);
            s[c * 4 + 3] ^= static_cast<std::uint8_t>(rk & 0xFFu);
        }
    }

    void encrypt_block(const std::uint8_t* in, std::uint8_t* out) const noexcept {
        std::array<std::uint8_t, 16> s{};
        std::memcpy(s.data(), in, 16);
        add_round_key(s, 0);

        for (std::size_t r = 1; r <= 14; ++r) {
            // SubBytes
            for (std::uint8_t& b : s) {
                b = SBOX[b];
            }
            // ShiftRows (column-major layout: s[col * 4 + row])
            std::uint8_t t = s[1];
            s[1] = s[5]; s[5] = s[9]; s[9] = s[13]; s[13] = t;
            std::swap(s[2], s[10]);
            std::swap(s[6], s[14]);
            t = s[15];
            s[15] = s[11]; s[11] = s[7]; s[7] = s[3]; s[3] = t;

            // MixColumns for rounds 1..13
            if (r < 14) {
                for (std::size_t c = 0; c < 4; ++c) {
                    const std::size_t i = c * 4;
                    const std::uint8_t a0 = s[i], a1 = s[i + 1], a2 = s[i + 2], a3 = s[i + 3];
                    const std::uint8_t tmp = static_cast<std::uint8_t>(a0 ^ a1 ^ a2 ^ a3);
                    s[i + 0] ^= static_cast<std::uint8_t>(tmp ^ xtime(static_cast<std::uint8_t>(a0 ^ a1)));
                    s[i + 1] ^= static_cast<std::uint8_t>(tmp ^ xtime(static_cast<std::uint8_t>(a1 ^ a2)));
                    s[i + 2] ^= static_cast<std::uint8_t>(tmp ^ xtime(static_cast<std::uint8_t>(a2 ^ a3)));
                    s[i + 3] ^= static_cast<std::uint8_t>(tmp ^ xtime(static_cast<std::uint8_t>(a3 ^ a0)));
                }
            }
            add_round_key(s, r);
        }
        std::memcpy(out, s.data(), 16);
        secure_wipe_bytes(s.data(), s.size());
    }
};

// --- GF(2^8) Shamir (2, 3) Arithmetic (AES poly 0x11B: x^8 + x^4 + x^3 + x + 1) ---

constexpr std::uint8_t gf_mul(std::uint8_t a, std::uint8_t b) noexcept {
    std::uint16_t aa = a;
    std::uint8_t bb = b;
    std::uint8_t prod = 0;
    for (int i = 0; i < 8; ++i) {
        if (bb & 1u) {
            prod = static_cast<std::uint8_t>(prod ^ aa);
        }
        const bool hi = (aa & 0x80u) != 0;
        aa = static_cast<std::uint16_t>((aa << 1u) & 0xFFu);
        if (hi) {
            aa ^= 0x1Bu; // 0x11B reduced modulo 0x100
        }
        bb >>= 1u;
    }
    return prod;
}

inline std::uint8_t gf_inv(std::uint8_t a) {
    if (a == 0) {
        throw std::invalid_argument("Zero has no multiplicative inverse in GF(2^8)");
    }
    std::uint8_t res = 1;
    std::uint8_t base = a;
    std::uint8_t exp = 254;
    while (exp > 0) {
        if (exp & 1u) {
            res = gf_mul(res, base);
        }
        base = gf_mul(base, base);
        exp >>= 1u;
    }
    return res;
}

inline void shamir_split(
    std::span<const std::uint8_t, 32> secret,
    std::array<std::uint8_t, 32>& y1,
    std::array<std::uint8_t, 32>& y2,
    std::array<std::uint8_t, 32>& y3,
    std::mt19937_64& rng
) noexcept {
    std::array<std::uint8_t, 32> a1{};
    for (std::size_t i = 0; i < 32; i += 8) {
        const std::uint64_t r = rng();
        std::memcpy(a1.data() + i, &r, 8);
    }
    for (std::size_t j = 0; j < 32; ++j) {
        y1[j] = static_cast<std::uint8_t>(secret[j] ^ gf_mul(a1[j], 1));
        y2[j] = static_cast<std::uint8_t>(secret[j] ^ gf_mul(a1[j], 2));
        y3[j] = static_cast<std::uint8_t>(secret[j] ^ gf_mul(a1[j], 3));
    }
    secure_wipe_bytes(a1.data(), a1.size());
}

inline void shamir_reconstruct(
    std::uint8_t x1,
    std::span<const std::uint8_t, 32> y1,
    std::uint8_t x2,
    std::span<const std::uint8_t, 32> y2,
    std::array<std::uint8_t, 32>& out_secret
) {
    const std::uint8_t denom_inv = gf_inv(static_cast<std::uint8_t>(x1 ^ x2));
    const std::uint8_t l1 = gf_mul(x2, denom_inv);
    const std::uint8_t l2 = gf_mul(x1, denom_inv);
    for (std::size_t j = 0; j < 32; ++j) {
        out_secret[j] = static_cast<std::uint8_t>(gf_mul(y1[j], l1) ^ gf_mul(y2[j], l2));
    }
}

} // namespace smartvault::v331

namespace smartvault::v331 {

inline std::vector<std::uint8_t> hkdf_sha256(
    std::span<const std::uint8_t> ikm,
    std::span<const std::uint8_t> salt,
    std::span<const std::uint8_t> info,
    std::size_t length
) {
    if (length > 255u * 32u) throw std::invalid_argument("HKDF output too long");
    std::array<std::uint8_t, 32> zero_salt{};
    const auto prk = hmac_sha256(salt.empty() ? std::span<const std::uint8_t>(zero_salt) : salt, ikm);
    std::vector<std::uint8_t> out;
    out.reserve(length);
    std::array<std::uint8_t, 32> previous{};
    std::size_t previous_len = 0;
    for (std::uint16_t i = 1; out.size() < length; ++i) {
        std::vector<std::uint8_t> input;
        input.reserve(previous_len + info.size() + 1);
        input.insert(input.end(), previous.begin(), previous.begin() + static_cast<std::ptrdiff_t>(previous_len));
        input.insert(input.end(), info.begin(), info.end());
        input.push_back(static_cast<std::uint8_t>(i));
        previous = hmac_sha256(prk, input);
        previous_len = previous.size();
        const std::size_t take = std::min(length - out.size(), previous.size());
        out.insert(out.end(), previous.begin(), previous.begin() + static_cast<std::ptrdiff_t>(take));
        secure_wipe_bytes(input.data(), input.size());
    }
    secure_wipe_bytes(previous.data(), previous.size());
    return out;
}

inline void verify_v331_vectors() {
    auto hex = [](std::span<const std::uint8_t> v) {
        static constexpr char h[] = "0123456789abcdef";
        std::string s; s.reserve(v.size() * 2);
        for (auto b : v) { s.push_back(h[b >> 4]); s.push_back(h[b & 15]); }
        return s;
    };
    const std::string abc = "abc";
    const auto span = std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(abc.data()), abc.size());
    if (hex(sha256(span)) != "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad") throw std::runtime_error("SHA-256 vector failed");
    if (hex(sha3_256(span)) != "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532") throw std::runtime_error("SHA3-256 vector failed");
    std::array<std::uint8_t, 20> key{}; key.fill(0x0b);
    const std::string hi = "Hi There";
    const auto hmac = hmac_sha256(key, std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(hi.data()), hi.size()));
    if (hex(hmac) != "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7") throw std::runtime_error("RFC 4231 HMAC-SHA256 test case 1 failed");
    const std::array<std::uint8_t,32> aes_key={0x60,0x3d,0xeb,0x10,0x15,0xca,0x71,0xbe,0x2b,0x73,0xae,0xf0,0x85,0x7d,0x77,0x81,0x1f,0x35,0x2c,0x07,0x3b,0x61,0x08,0xd7,0x2d,0x98,0x10,0xa3,0x09,0x14,0xdf,0xf4};
    const std::array<std::uint8_t,16> iv={0xf0,0xf1,0xf2,0xf3,0xf4,0xf5,0xf6,0xf7,0xf8,0xf9,0xfa,0xfb,0xfc,0xfd,0xfe,0xff};
    const std::array<std::uint8_t,16> pt={0x6b,0xc1,0xbe,0xe2,0x2e,0x40,0x9f,0x96,0xe9,0x3d,0x7e,0x11,0x73,0x93,0x17,0x2a};
    std::array<std::uint8_t,16> ct{}; Aes256Ctr aes(aes_key); aes.process(iv,pt,ct);
    if (hex(ct) != "601ec313775789a5b7a7f504bbf3d228") throw std::runtime_error("NIST AES-256-CTR vector failed");

    // RFC 5869, Appendix A.1: HKDF-SHA256 Test Case 1.
    std::array<std::uint8_t,22> ikm{}; ikm.fill(0x0b);
    std::array<std::uint8_t,13> hkdf_salt{};
    std::array<std::uint8_t,10> hkdf_info{};
    for (std::size_t i=0;i<hkdf_salt.size();++i) hkdf_salt[i]=static_cast<std::uint8_t>(i);
    for (std::size_t i=0;i<hkdf_info.size();++i) hkdf_info[i]=static_cast<std::uint8_t>(0xf0u+i);
    const auto prk=hmac_sha256(hkdf_salt,ikm);
    if(hex(prk)!="077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5")
        throw std::runtime_error("RFC 5869 HKDF Test Case 1 PRK failed");
    auto okm=hkdf_sha256(ikm,hkdf_salt,hkdf_info,42);
    if(hex(okm)!="3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865")
        throw std::runtime_error("RFC 5869 HKDF Test Case 1 OKM failed");

    // Deterministic Shamir (2,3) vector over GF(2^8), polynomial f(x)=secret+a*x.
    std::array<std::uint8_t,32> secret{}, coefficient{}, share1{}, share2{}, share3{};
    for(std::size_t i=0;i<secret.size();++i){secret[i]=static_cast<std::uint8_t>(i);coefficient[i]=static_cast<std::uint8_t>(0xa5u^i);}
    for(std::size_t i=0;i<secret.size();++i){
        share1[i]=static_cast<std::uint8_t>(secret[i]^gf_mul(coefficient[i],1));
        share2[i]=static_cast<std::uint8_t>(secret[i]^gf_mul(coefficient[i],2));
        share3[i]=static_cast<std::uint8_t>(secret[i]^gf_mul(coefficient[i],3));
    }
    std::array<std::uint8_t,32> r12{},r13{},r23{};
    shamir_reconstruct(1,share1,2,share2,r12);
    shamir_reconstruct(1,share1,3,share3,r13);
    shamir_reconstruct(2,share2,3,share3,r23);
    if(r12!=secret||r13!=secret||r23!=secret) throw std::runtime_error("Shamir (2,3) pair reconstruction vector failed");
    auto corrupted=share2;corrupted[7]^=0x01;
    std::array<std::uint8_t,32> bad{};shamir_reconstruct(1,share1,2,corrupted,bad);
    if(bad==secret) throw std::runtime_error("Shamir one-byte corruption check failed");
    secure_wipe_bytes(ikm.data(),ikm.size());secure_wipe_bytes(okm.data(),okm.size());
    secure_wipe_bytes(secret.data(),secret.size());secure_wipe_bytes(coefficient.data(),coefficient.size());
}

} // namespace smartvault::v331

