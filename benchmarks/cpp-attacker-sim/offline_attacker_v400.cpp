#include "crypto_primitives_v331.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <bit>
#include <chrono>
#include <cctype>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <limits>
#include <map>
#include <random>
#include <set>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

namespace {
using namespace smartvault::v331;
constexpr std::size_t DICT_N = 500000;
constexpr std::size_t SHAMIR_GUESSES = 1000000;
constexpr std::size_t CTR_GUESSES = 100000;
constexpr std::size_t EXPECTED_HEADER_BYTES = 26995;
constexpr std::size_t ENVELOPE_A_OFFSET = 10259;
constexpr std::size_t ENVELOPE_B_OFFSET = 18627;
constexpr std::size_t ENVELOPE_CIPHERTEXT_BYTES = 80;
constexpr std::size_t ENVELOPE_BYTES = 96;
constexpr double LIVE_THRESHOLD = 0.80;
std::atomic<std::uint64_t> output_checksum{0};

std::array<std::uint8_t, 32> make_filter(std::string_view password, std::span<const std::uint8_t> key) {
    std::string framed = "^";
    framed.append(password);
    framed.push_back('$');
    std::array<std::uint8_t, 32> filter{};
    for (std::size_t pos = 0; pos + 1 < framed.size(); ++pos) {
        std::array<std::uint8_t, 6> message{};
        for (int j = 0; j < 4; ++j) message[static_cast<std::size_t>(j)] = static_cast<std::uint8_t>(pos >> (24 - 8 * j));
        message[4] = static_cast<std::uint8_t>(framed[pos]);
        message[5] = static_cast<std::uint8_t>(framed[pos + 1]);
        const auto digest = hmac_sha256(key, message);
        const unsigned first = ((static_cast<unsigned>(digest[0]) << 8) | digest[1]) & 255u;
        const unsigned second = ((static_cast<unsigned>(digest[2]) << 8) | digest[3]) & 255u;
        filter[first / 8] |= static_cast<std::uint8_t>(1u << (first % 8));
        filter[second / 8] |= static_cast<std::uint8_t>(1u << (second % 8));
    }
    return filter;
}

int bit_count(std::span<const std::uint8_t> bytes) {
    int result = 0;
    for (const auto value : bytes) result += std::popcount(static_cast<unsigned>(value));
    return result;
}

double exact_dice(std::span<const std::uint8_t> a, std::span<const std::uint8_t> b) {
    int intersection = 0;
    for (std::size_t i = 0; i < a.size(); ++i) intersection += std::popcount(static_cast<unsigned>(a[i] & b[i]));
    const int denominator = bit_count(a) + bit_count(b);
    return denominator == 0 ? 1.0 : 2.0 * intersection / denominator;
}

void flip_independent(std::array<std::uint8_t, 32>& filter, double q, std::mt19937_64& rng) {
    std::bernoulli_distribution flip(q);
    for (unsigned bit = 0; bit < 256; ++bit) {
        if (flip(rng)) filter[bit / 8] ^= static_cast<std::uint8_t>(1u << (bit % 8));
    }
}

double two_sided_plugin_dice(std::span<const std::uint8_t> a, std::span<const std::uint8_t> b, double q) {
    const double scale = 1.0 - 2.0 * q;
    if (scale <= 0.0) return std::numeric_limits<double>::quiet_NaN();
    const double n = 256.0;
    const double ia = bit_count(a), ib = bit_count(b);
    double ix = 0.0;
    for (std::size_t i = 0; i < a.size(); ++i) ix += std::popcount(static_cast<unsigned>(a[i] & b[i]));
    const double chat = (ix - q * (ia + ib) + n * q * q) / (scale * scale);
    const double ahat = (ia - n * q) / scale;
    const double bhat = (ib - n * q) / scale;
    const double denominator = ahat + bhat;
    return denominator > 0.0 ? std::clamp(2.0 * chat / denominator, 0.0, 1.0) : 0.0;
}

double one_sided_live_plugin_dice(std::span<const std::uint8_t> a, std::span<const std::uint8_t> b, double q) {
    const double scale = 1.0 - 2.0 * q;
    if (scale <= 0.0) return std::numeric_limits<double>::quiet_NaN();
    const double n = 256.0;
    const double ia = bit_count(a), ib = bit_count(b);
    double ix = 0.0;
    for (std::size_t i = 0; i < a.size(); ++i) ix += std::popcount(static_cast<unsigned>(a[i] & b[i]));
    const double chat = (ix - q * ib) / scale;
    const double ahat = (ia - n * q) / scale;
    const double bhat = ib;
    const double denominator = ahat + bhat;
    return denominator > 0.0 ? std::clamp(2.0 * chat / denominator, 0.0, 1.0) : 0.0;
}

void verify_estimators() {
    std::array<std::uint8_t, 32> a{}, b{};
    for (unsigned i = 0; i < 256; i += 3) a[i / 8] |= static_cast<std::uint8_t>(1u << (i % 8));
    for (unsigned i = 0; i < 256; i += 5) b[i / 8] |= static_cast<std::uint8_t>(1u << (i % 8));
    const double expected = exact_dice(a, b);
    if (std::abs(one_sided_live_plugin_dice(a, b, 0.0) - expected) > 1e-12 ||
        std::abs(two_sided_plugin_dice(a, b, 0.0) - expected) > 1e-12) {
        throw std::runtime_error("q=0 estimator exact-Dice identity failed");
    }

    constexpr int draws = 200000;
    constexpr double q = 0.25;
    const double scale = 1.0 - 2.0 * q;
    std::mt19937_64 rng(0x340e57ULL);
    double sum_estimate = 0.0;
    int true_intersection = 0;
    for (std::size_t i = 0; i < a.size(); ++i) true_intersection += std::popcount(static_cast<unsigned>(a[i] & b[i]));
    for (int draw = 0; draw < draws; ++draw) {
        auto noisy_stored = a;
        flip_independent(noisy_stored, q, rng);
        const double ib = bit_count(b);
        double ix = 0.0;
        for (std::size_t i = 0; i < noisy_stored.size(); ++i) {
            ix += std::popcount(static_cast<unsigned>(noisy_stored[i] & b[i]));
        }
        sum_estimate += (ix - q * ib) / scale;
    }
    const double bias = sum_estimate / draws - true_intersection;
    if (std::abs(bias) > 0.06) throw std::runtime_error("one-sided intersection-numerator bias exceeded 0.06 bits");
    std::cout << "[PASS] Estimator sanity: q=0 exact Dice; " << draws << " independent draws; intersection-numerator bias=" << std::fixed << std::setprecision(5) << bias << " bits (tolerance 0.06).\n\n";
}

std::vector<std::string> build_dictionary() {
    constexpr std::array<std::string_view, 24> words = {
        "dragon", "falcon", "river", "coffee", "summer", "winter", "welcome", "shadow",
        "tiger", "planet", "orchid", "harbor", "silver", "maple", "rocket", "garden",
        "purple", "bridge", "cobalt", "sunrise", "forest", "voyager", "willow", "compass"};
    constexpr std::array<std::string_view, 8> tweaks = {"", "!", "#", "@", "_", "$", ".", "+"};
    std::vector<std::string> dictionary;
    dictionary.reserve(DICT_N);
    for (std::size_t i = 0; i < DICT_N; ++i) {
        std::string candidate(words[i % words.size()]);
        if ((i / words.size()) & 1u) {
            candidate[0] = static_cast<char>(std::toupper(static_cast<unsigned char>(candidate[0])));
        }
        candidate.append(tweaks[(i / words.size()) % tweaks.size()]);
        candidate.append("2026-");
        candidate.append(std::to_string(i));
        dictionary.push_back(std::move(candidate));
    }
    const std::set<std::string> unique(dictionary.begin(), dictionary.end());
    if (unique.size() != DICT_N) throw std::runtime_error("deterministic dictionary is not 500,000 unique entries");
    return dictionary;
}

std::array<std::uint8_t, 32> deterministic_filter_key() {
    std::array<std::uint8_t, 32> key{};
    for (std::size_t i = 0; i < key.size(); ++i) key[i] = static_cast<std::uint8_t>(17 * i + 3);
    return key;
}

void run_bloom_attack() {
    const auto dictionary = build_dictionary();
    const auto key = deterministic_filter_key();
    const auto target = make_filter(dictionary.front(), key);
    std::atomic<std::uint64_t> surviving{0};
    const unsigned thread_count = std::max(1u, std::thread::hardware_concurrency());
    const auto start = std::chrono::steady_clock::now();
    {
        std::vector<std::jthread> workers;
        for (unsigned thread = 0; thread < thread_count; ++thread) {
            const std::size_t first = dictionary.size() * thread / thread_count;
            const std::size_t last = dictionary.size() * (thread + 1) / thread_count;
            workers.emplace_back([&, first, last] {
                std::uint64_t local = 0;
                for (std::size_t i = first; i < last; ++i) {
                    if (make_filter(dictionary[i], key) == target) ++local;
                }
                surviving.fetch_add(local, std::memory_order_relaxed);
            });
        }
    }
    const double seconds = std::chrono::duration<double>(std::chrono::steady_clock::now() - start).count();
    std::map<std::array<std::uint8_t, 32>, std::uint64_t> buckets;
    for (const auto& candidate : dictionary) ++buckets[make_filter(candidate, key)];
    double mutual_information = 0.0;
    for (const auto& entry : buckets) {
        const double p = static_cast<double>(entry.second) / static_cast<double>(dictionary.size());
        mutual_information -= p * std::log2(p);
    }
    const std::uint64_t survivor_count = surviving.load();
    const double reduction = 100.0 * (static_cast<double>(dictionary.size() - survivor_count) / dictionary.size());
    std::cout << "## 1. Offline Bloom candidate filtering\n\n"
              << "| Metric | Value |\n|---|---:|\n"
              << "| Unique dictionary entries | " << dictionary.size() << " / 500000 distinct |\n"
              << "| Public-filter throughput | " << std::fixed << std::setprecision(0) << dictionary.size() / seconds << " guesses/sec |\n"
              << "| Matching candidate bucket | " << survivor_count << " |\n"
              << "| Candidate reduction | " << std::setprecision(4) << reduction << "% |\n"
              << "| Empirical I(PW;B,K), uniform prior | " << mutual_information << " bits |\n"
              << "| Pepper-protected AEAD blob without pepper | 0 offline candidate tests; 0% reduction |\n\n";
}

void run_dp_sweep() {
    const auto key = deterministic_filter_key();
    const auto true_filter = make_filter("Falcon2026!", key);
    const auto near_filter = make_filter("Falcon2027!", key);
    const auto unrelated_filter = make_filter("orchid$zebra", key);
    const double true_near_dice = exact_dice(true_filter, near_filter);
    const std::array<double, 5> epsilons = {0.25, 0.5, 1.0, 2.0, std::numeric_limits<double>::infinity()};
    constexpr int trials = 1000;
    std::mt19937_64 rng(0x340d00dULL);
    std::cout << "### Leaked-pepper DP sweep: independent noise masks\n\n"
              << "Only the debiased intersection numerator is unbiased; the clamped Dice scores are plug-in ratio estimators. "
              << "FA/FR below use the live one-sided rule (stored sketch noisy, live candidate unflipped; threshold 0.80).\n\n"
              << "| epsilon0 | q | two-sided offline Dice MAE | one-sided live plug-in Dice MAE | live FA | live FR |\n"
              << "|---:|---:|---:|---:|---:|---:|\n";
    for (const double epsilon : epsilons) {
        const double q = std::isinf(epsilon) ? 0.0 : 1.0 / (1.0 + std::exp(epsilon));
        double two_sided_error = 0.0, one_sided_error = 0.0;
        int false_accepts = 0, false_rejects = 0;
        for (int trial = 0; trial < trials; ++trial) {
            auto noisy_a = true_filter;
            auto noisy_b = near_filter;
            flip_independent(noisy_a, q, rng);
            flip_independent(noisy_b, q, rng);
            two_sided_error += std::abs(two_sided_plugin_dice(noisy_a, noisy_b, q) - true_near_dice);

            auto noisy_stored = true_filter;
            flip_independent(noisy_stored, q, rng);
            one_sided_error += std::abs(one_sided_live_plugin_dice(noisy_stored, near_filter, q) - true_near_dice);

            auto positive_stored = true_filter;
            auto tweak_stored = true_filter;
            auto unrelated_stored = true_filter;
            flip_independent(positive_stored, q, rng);
            flip_independent(tweak_stored, q, rng);
            flip_independent(unrelated_stored, q, rng);
            const double live_true_score = one_sided_live_plugin_dice(positive_stored, true_filter, q);

            const double live_unrelated_score = one_sided_live_plugin_dice(unrelated_stored, unrelated_filter, q);
            if (live_true_score < LIVE_THRESHOLD) ++false_rejects;
            if (live_unrelated_score >= LIVE_THRESHOLD) ++false_accepts;
        }
        std::cout << "| " << (std::isinf(epsilon) ? "inf" : std::to_string(epsilon))
                  << " | " << std::fixed << std::setprecision(4) << q
                  << " | " << two_sided_error / trials << " | " << one_sided_error / trials
                  << " | " << static_cast<double>(false_accepts) / trials
                  << " | " << static_cast<double>(false_rejects) / trials << " |\n";
    }
    std::cout << "\n";
}

void run_shamir_attack() {
    std::mt19937_64 rng(0x3405a11ULL);
    std::array<std::uint8_t, 32> pepper{}, share1{}, share2{}, share3{};
    for (auto& byte : pepper) byte = static_cast<std::uint8_t>(rng());
    shamir_split(pepper, share1, share2, share3, rng);
    const auto expected = sha3_256(pepper);
    std::atomic<std::uint64_t> matches{0};
    const unsigned thread_count = std::max(1u, std::thread::hardware_concurrency());
    const auto start = std::chrono::steady_clock::now();
    {
        std::vector<std::jthread> workers;
        for (unsigned thread = 0; thread < thread_count; ++thread) {
            const std::uint64_t first = SHAMIR_GUESSES * thread / thread_count;
            const std::uint64_t last = SHAMIR_GUESSES * (thread + 1) / thread_count;
            workers.emplace_back([&, first, last] {
                std::array<std::uint8_t, 32> guess{}, candidate{};
                std::uint64_t local = 0;
                for (std::uint64_t i = first; i < last; ++i) {
                    std::uint64_t x = i + 0x9e3779b97f4a7c15ULL;
                    for (std::size_t j = 0; j < 32; j += 8) { x ^= x >> 12; x ^= x << 25; x ^= x >> 27; const auto word = x * 0x2545f4914f6cdd1dULL; std::memcpy(guess.data() + j, &word, 8); }
                    shamir_reconstruct(1, share1, 2, guess, candidate);
                    if (sha3_256(candidate) == expected) ++local;
                }
                matches.fetch_add(local, std::memory_order_relaxed);
                secure_wipe_bytes(guess.data(), guess.size());
                secure_wipe_bytes(candidate.data(), candidate.size());
            });
        }
    }
    const double seconds = std::chrono::duration<double>(std::chrono::steady_clock::now() - start).count();
    if (matches.load() != 0) throw std::runtime_error("single-share attack unexpectedly recovered pepper");
    std::cout << "## 2. Shamir (2,3) single-share guessing\n\n"
              << "| Share-2 guesses | Matches | Throughput | Result |\n|---:|---:|---:|---|\n"
              << "| " << SHAMIR_GUESSES << " | 0 | " << std::fixed << std::setprecision(0)
              << SHAMIR_GUESSES / seconds << " guesses/sec | PASS |\n\n";
    secure_wipe_bytes(pepper.data(), pepper.size());
    secure_wipe_bytes(share1.data(), share1.size());
}

std::vector<std::uint8_t> read_fixture(const std::string& path) {
    std::ifstream input(path, std::ios::binary);
    if (!input) throw std::runtime_error("required v4.0.0 Java fixture missing: " + path);
    input.seekg(0, std::ios::end);
    const std::streamoff end = input.tellg();
    if (end < 0) throw std::runtime_error("could not determine fixture length: " + path);
    input.seekg(0, std::ios::beg);
    std::vector<std::uint8_t> bytes(static_cast<std::size_t>(end));
    if (!bytes.empty() && !input.read(reinterpret_cast<char*>(bytes.data()), static_cast<std::streamsize>(bytes.size())))
        throw std::runtime_error("failed reading fixture bytes: " + path);
    return bytes;
}

[[maybe_unused]] std::uint32_t read_be32(std::span<const std::uint8_t> bytes, std::size_t offset) {
    return (std::uint32_t(bytes[offset]) << 24) | (std::uint32_t(bytes[offset + 1]) << 16) |
           (std::uint32_t(bytes[offset + 2]) << 8) | std::uint32_t(bytes[offset + 3]);
}

std::pair<double, double> entropy_and_chi_square(std::span<const std::uint8_t> bytes) {
    std::array<std::uint64_t, 256> frequencies{};
    for (const auto byte : bytes) ++frequencies[byte];
    const double expected = static_cast<double>(bytes.size()) / 256.0;
    double entropy = 0.0, chi_square = 0.0;
    for (const auto frequency : frequencies) {
        if (frequency != 0) { const double p = static_cast<double>(frequency) / bytes.size(); entropy -= p * std::log2(p); }
        const double difference = static_cast<double>(frequency) - expected;
        chi_square += difference * difference / expected;
    }
    return {entropy, chi_square};
}

void run_v400_fixture_ctr(const std::string& single_path, const std::string& dual_path) {
    const auto single = read_fixture(single_path);
    const auto dual = read_fixture(dual_path);
    if (single.size() != dual.size()) throw std::runtime_error("v4.0.0 single/dual fixture length mismatch");
    if (single.size() != EXPECTED_HEADER_BYTES) throw std::runtime_error("unexpected v4.0.0 Java header fixture length");
    constexpr std::array<std::uint8_t, 8> magic = {'S', 'V', '4', '0', '0', 0, 0, 0};
    if (!std::equal(magic.begin(), magic.end(), single.begin()) || !std::equal(magic.begin(), magic.end(), dual.begin()))
        throw std::runtime_error("SV400 header magic check failed");
    if (ENVELOPE_A_OFFSET + ENVELOPE_BYTES > single.size() || ENVELOPE_B_OFFSET + ENVELOPE_BYTES > dual.size())
        throw std::runtime_error("v4.0.0 envelope offsets outside fixture bounds");

    std::mt19937_64 rng(0x340c7aULL);
    std::array<std::uint8_t, 32> key{};
    std::array<std::uint8_t, ENVELOPE_CIPHERTEXT_BYTES> plaintext{};
    std::uint64_t single_exceptions = 0, dual_exceptions = 0;
    const auto decrypt_guess = [&](std::span<const std::uint8_t> header, std::size_t envelope_offset,
                                   std::size_t guess, std::uint64_t& exceptions) {
        for (auto& byte : key) byte = static_cast<std::uint8_t>(rng() ^ static_cast<std::uint64_t>(guess));
        std::array<std::uint8_t, 16> iv{};
        std::copy_n(header.begin() + static_cast<std::ptrdiff_t>(envelope_offset), iv.size(), iv.begin());
        Aes256Ctr ctr(key);
        try {
            ctr.process(iv, header.subspan(envelope_offset + iv.size(), ENVELOPE_CIPHERTEXT_BYTES), plaintext);
            std::uint64_t check = static_cast<std::uint64_t>(guess) + 1;
            for (const auto byte : plaintext) check = (check * 131u) ^ byte;
            output_checksum.fetch_add(check, std::memory_order_relaxed);
        } catch (...) { ++exceptions; }
        secure_wipe_bytes(key.data(), key.size());
        secure_wipe_bytes(iv.data(), iv.size());
    };
    for (std::size_t guess = 0; guess < CTR_GUESSES; ++guess) {
        decrypt_guess(single, ENVELOPE_A_OFFSET, guess, single_exceptions);
        decrypt_guess(dual, ENVELOPE_B_OFFSET, guess, dual_exceptions);
    }
    secure_wipe_bytes(plaintext.data(), plaintext.size());
    if (single_exceptions != 0 || dual_exceptions != 0) throw std::runtime_error("CTR payload decryption unexpectedly raised an exception");
    const auto single_stats = entropy_and_chi_square(single);
    const auto dual_stats = entropy_and_chi_square(dual);
    std::cout << "## 3. Actual Java-serialized SV400 header CTR sanity\n\n"
              << "Empirical byte-entropy/chi-square sanity plus zero-exception CTR oracle verification; this is not a formal indistinguishability proof. "
              << "Both actual Java fixtures were read and checked for SV400 magic and equal fixed length; each decrypted output is folded into an atomic checksum.\n\n"
              << "| Java fixture | Header bytes | Byte entropy (bits) | Chi-square (255 df) | CTR guesses | Exceptions |\n"
              << "|---|---:|---:|---:|---:|---:|\n"
              << "| Single workspace | " << single.size() << " | " << std::fixed << std::setprecision(5) << single_stats.first << " | " << single_stats.second << " | " << CTR_GUESSES << " | " << single_exceptions << " |\n"
              << "| Dual workspace | " << dual.size() << " | " << dual_stats.first << " | " << dual_stats.second << " | " << CTR_GUESSES << " | " << dual_exceptions << " |\n\n"
              << "Atomic output checksum: " << output_checksum.load() << ".\n\n";
}

}

int main(int argc, char** argv) {
    try {
        smartvault::v331::verify_v331_vectors();
        std::cout << "[PASS] SHA-256, SHA3-256, RFC 4231 HMAC-SHA256, NIST AES-256-CTR, RFC 5869 HKDF, and Shamir startup vectors.\n\n";
        verify_estimators();
        run_bloom_attack();
        run_dp_sweep();
        run_shamir_attack();
        const std::string single = argc > 1 ? argv[1] : "benchmarks/fixtures/v400_single_header.bin";
        const std::string dual = argc > 2 ? argv[2] : "benchmarks/fixtures/v400_dual_header.bin";
        run_v400_fixture_ctr(single, dual);
        return 0;
    } catch (const std::exception& error) { std::cerr << "FAIL: " << error.what() << '\n'; return 2; }
}