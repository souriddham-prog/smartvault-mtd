#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <numeric>
#include <random>
#include <string>
#include <thread>
#include <vector>

namespace fs = std::filesystem;

namespace {

// --- Compact FIPS 180-4 SHA-256 (standard C++17, zero external dependencies) ---

constexpr uint32_t SHA256_K[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
};

inline uint32_t rotr32(uint32_t x, unsigned n) {
    return (x >> n) | (x << (32 - n));
}

inline uint64_t rotr64(uint64_t x, unsigned n) {
    return (x >> n) | (x << (64 - n));
}

void sha256_compress_32b(uint32_t state[8], const uint32_t msg[8]) {
    uint32_t w[64]{};
    for (int i = 0; i < 8; ++i) w[i] = msg[i];
    w[8] = 0x80000000u;
    w[15] = 256u;
    for (int i = 16; i < 64; ++i) {
        uint32_t s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }

    uint32_t a = state[0], b = state[1], c = state[2], d = state[3];
    uint32_t e = state[4], f = state[5], g = state[6], h = state[7];

    for (int i = 0; i < 64; ++i) {
        uint32_t S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t temp1 = h + S1 + ch + SHA256_K[i] + w[i];
        uint32_t S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t temp2 = S0 + maj;
        h = g;
        g = f;
        f = e;
        e = d + temp1;
        d = c;
        c = b;
        b = a;
        a = temp1 + temp2;
    }

    state[0] += a; state[1] += b; state[2] += c; state[3] += d;
    state[4] += e; state[5] += f; state[6] += g; state[7] += h;
}

// --- Part 1: Behavioral Attack Trace Generator ---

std::string join_pipe(const std::vector<std::string>& items) {
    std::string out;
    for (size_t i = 0; i < items.size(); ++i) {
        if (i > 0) out.push_back('|');
        out += items[i];
    }
    return out;
}

char adjacent_key(char ch, std::mt19937_64& rng) {
    struct Adj { char key; const char* neighbors; };
    static const Adj table[] = {
        {'a', "qwsz"}, {'b', "vghn"}, {'c', "xdfv"}, {'d', "serfcx"}, {'e', "wrsdf"},
        {'f', "drtgvc"}, {'g', "ftyhbv"}, {'h', "gyujnb"}, {'i', "ujko"}, {'j', "huikmn"},
        {'k', "jiolm"}, {'l', "kop"}, {'m', "njk"}, {'n', "bhjm"}, {'o', "iklp"},
        {'p', "ol"}, {'q', "wa"}, {'r', "edft"}, {'s', "awedxz"}, {'t', "rfgy"},
        {'u', "yhji"}, {'v', "cfgb"}, {'w', "qase"}, {'x', "zsdc"}, {'y', "tghu"},
        {'z', "asx"}, {'1', "2q"}, {'2', "13qw"}, {'3', "24we"}, {'4', "35er"},
        {'5', "46rt"}, {'6', "57ty"}, {'7', "68yu"}, {'8', "79ui"}, {'9', "80io"},
        {'0', "9op"}
    };
    char lower = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
    for (const auto& entry : table) {
        if (entry.key == lower) {
            std::string n(entry.neighbors);
            char picked = n[rng() % n.size()];
            if (std::isupper(static_cast<unsigned char>(ch))) {
                picked = static_cast<char>(std::toupper(static_cast<unsigned char>(picked)));
            }
            return picked;
        }
    }
    return (ch == '!') ? '@' : '!';
}

std::string make_human_typo(const std::string& base, std::mt19937_64& rng) {
    std::string s = base;
    if (s.size() < 4) return s;
    uint64_t mode = rng() % 4;
    if (mode == 0) {
        // Adjacent keyboard slip
        size_t pos = rng() % s.size();
        s[pos] = adjacent_key(s[pos], rng);
    } else if (mode == 1) {
        // Character transposition
        size_t pos = rng() % (s.size() - 1);
        if (s[pos] != s[pos + 1]) {
            std::swap(s[pos], s[pos + 1]);
        } else {
            s[pos] = adjacent_key(s[pos], rng);
        }
    } else if (mode == 2) {
        // Dropped character
        size_t pos = 1 + (rng() % (s.size() - 2));
        s.erase(pos, 1);
    } else {
        // Accidental CapsLock or double-press
        if (rng() % 2 == 0) {
            for (char& c : s) {
                if (std::islower(static_cast<unsigned char>(c))) {
                    c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
                } else if (std::isupper(static_cast<unsigned char>(c))) {
                    c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
                }
            }
        } else {
            size_t pos = rng() % s.size();
            s.insert(pos, 1, s[pos]);
        }
    }
    return s;
}

void generate_attack_traces(const fs::path& tsv_path) {
    std::mt19937_64 rng(20260220ULL);

    const std::vector<std::string> human_bases = {
        "Kestrel!94z", "M0untain*Oak7", "Br1ght#Sky29", "v3lvEt_C0ff33",
        "N0rthStar%88", "Canyon&Trail5", "Qu4rtz!Loom3", "Harb0r$Mist61",
        "Pebble*F0x19", "Tundra#Leaf42", "Cedar&Wren77", "Cobalt%Moon83",
        "Spruce!Dusk14", "Glacier*Lynx9", "Amber_Vault55", "Solstice#27k"
    };

    const std::vector<std::string> probing_stems = {
        "falcon", "dragon", "shadow", "tiger", "welcome",
        "password", "admin", "sunshine", "princess", "qwerty"
    };

    const std::vector<std::string> cracker_pool = {
        "password123", "password1", "admin123", "welcome1", "qwerty123",
        "falcon123", "falcon12", "falcon1", "falcon#1", "falcon#42",
        "dragon#1", "shadow#42", "tiger@2026", "sunshine1", "princess12"
    };

    std::ofstream out(tsv_path, std::ios::binary);
    out << "trace_id\texpected_label\tguesses\n";

    int id = 1;

    // 1. 100 HUMAN_MISTYPE sequences (3-4 attempts each)
    for (int i = 0; i < 100; ++i) {
        const std::string& base = human_bases[i % human_bases.size()];
        int len = 3 + static_cast<int>(rng() % 2);
        std::vector<std::string> seq;
        for (int k = 0; k < len; ++k) {
            std::string g = make_human_typo(base, rng);
            if (!seq.empty() && g == seq.back()) {
                g = make_human_typo(g, rng);
            }
            seq.push_back(g);
        }
        out << id++ << "\tHUMAN_MISTYPE\t" << join_pipe(seq) << "\n";
    }

    // 2. 100 PROBING_PATTERN sequences (single-char / incremental suffix mutations)
    for (int i = 0; i < 100; ++i) {
        const std::string& stem = probing_stems[i % probing_stems.size()];
        int len = 3 + static_cast<int>(rng() % 2);
        std::vector<std::string> seq;
        if (i % 2 == 0) {
            // Reverse or non-monotonic digit walk (e.g., falcon9 -> falcon8 -> falcon7 -> falcon6)
            char start_digit = static_cast<char>('5' + (rng() % 5));
            for (int k = 0; k < len; ++k) {
                char d = static_cast<char>(start_digit - k);
                if (d < '0') d = '9';
                seq.push_back(stem + d);
            }
        } else {
            // Single-char symbol/digit probing at end
            const std::string suffixes = "987654!@#";
            size_t base_idx = rng() % (suffixes.size() - len);
            for (int k = 0; k < len; ++k) {
                seq.push_back(stem + suffixes[base_idx + k]);
            }
        }
        out << id++ << "\tPROBING_PATTERN\t" << join_pipe(seq) << "\n";
    }

    // 3. 100 AUTOMATED_CRACKER sequences (descending probability / dictionary jumps)
    for (int i = 0; i < 100; ++i) {
        int len = 3 + static_cast<int>(rng() % 2);
        std::vector<std::string> seq;
        if (i % 2 == 0) {
            // Probability-ordered suffix walk on same stem (avoid wrapping back to high-prob prefix)
            const std::string& stem = probing_stems[i % probing_stems.size()];
            const std::vector<std::string> ordered_suffixes = {"123", "12", "1", "#1", "#42", "@2026"};
            size_t max_start = ordered_suffixes.size() - static_cast<size_t>(len);
            size_t start = rng() % (max_start + 1);
            for (int k = 0; k < len; ++k) {
                seq.push_back(stem + ordered_suffixes[start + static_cast<size_t>(k)]);
            }
        } else {
            // Cross-wordlist descending-probability jumps without wrap-around
            size_t max_start = cracker_pool.size() - static_cast<size_t>(len);
            size_t start = rng() % (max_start + 1);
            for (int k = 0; k < len; ++k) {
                seq.push_back(cracker_pool[start + static_cast<size_t>(k)]);
            }
        }
        out << id++ << "\tAUTOMATED_CRACKER\t" << join_pipe(seq) << "\n";
    }
}

// --- Part 2: Multi-Threaded Memory-Hardness Stress Test ---

struct BenchResult {
    unsigned int threads;
    double cpu_guesses_per_sec;
    double cpu_raw_hashes_per_sec;
    double argon_guesses_per_sec;
    double peak_ram_mib;
    double slowdown_factor;
};

inline void argon_mix_block(uint64_t* dst, const uint64_t* a, const uint64_t* b) {
    // 128 x 64-bit words = 1024 bytes per Argon2 block
    for (int i = 0; i < 128; ++i) {
        uint64_t v = a[i] ^ b[i];
        uint64_t lo = (v & 0xFFFFFFFFULL) * ((v >> 32) | 1ULL);
        v = rotr64(v + 2ULL * lo, 16) ^ (v << 7);
        dst[i] = v;
    }
}

BenchResult run_memory_hardness_benchmark() {
    unsigned int hw = std::thread::hardware_concurrency();
    unsigned int threads = std::max(1u, std::min(hw == 0 ? 4u : hw, 8u));

    constexpr int CPU_ROUNDS_PER_GUESS = 1000;
    constexpr size_t BLOCK_LONGS = 128; // 1 KiB
    constexpr size_t MEM_BLOCKS = 65536; // 64 MiB per thread
    constexpr int PASSES = 3;

    // 1. Fast CPU Hashing Benchmark (1,000 SHA-256 rounds per guess, L1-resident)
    std::atomic<uint64_t> cpu_guesses{0};
    std::atomic<uint64_t> cpu_sink{0};
    {
        auto t0 = std::chrono::steady_clock::now();
        std::vector<std::thread> workers;
        for (unsigned int tid = 0; tid < threads; ++tid) {
            workers.emplace_back([&, tid]() {
                uint32_t msg[8] = {0x61626364u, tid, 1, 2, 3, 4, 5, 6};
                uint64_t local_guesses = 0;
                uint64_t local_acc = 0;
                auto deadline = t0 + std::chrono::milliseconds(1500);
                while (std::chrono::steady_clock::now() < deadline) {
                    for (int batch = 0; batch < 16; ++batch) {
                        uint32_t state[8] = {
                            0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
                            0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u
                        };
                        msg[2] = static_cast<uint32_t>(local_guesses);
                        for (int r = 0; r < CPU_ROUNDS_PER_GUESS; ++r) {
                            sha256_compress_32b(state, msg);
                            msg[0] ^= state[0];
                        }
                        local_acc ^= state[0];
                        local_guesses++;
                    }
                }
                cpu_guesses.fetch_add(local_guesses, std::memory_order_relaxed);
                cpu_sink.fetch_xor(local_acc, std::memory_order_relaxed);
            });
        }
        for (auto& w : workers) w.join();
    }
    double cpu_elapsed_sec = 1.5;
    double cpu_gps = static_cast<double>(cpu_guesses.load()) / cpu_elapsed_sec;
    double cpu_hps = cpu_gps * CPU_ROUNDS_PER_GUESS;

    // 2. 64 MiB Memory-Hard Matrix Fill Benchmark (Argon2-style random-access 64 MiB x 3 passes)
    std::atomic<uint64_t> mem_guesses{0};
    std::atomic<uint64_t> mem_sink{0};
    auto m0 = std::chrono::steady_clock::now();
    {
        std::vector<std::thread> workers;
        for (unsigned int tid = 0; tid < threads; ++tid) {
            workers.emplace_back([&, tid]() {
                std::vector<uint64_t> matrix(MEM_BLOCKS * BLOCK_LONGS, 0x9e3779b97f4a7c15ULL ^ tid);
                uint64_t local_guesses = 0;
                uint64_t local_acc = 0;
                auto deadline = m0 + std::chrono::milliseconds(2000);
                do {
                    matrix[0] ^= local_guesses + 1;
                    for (int pass = 0; pass < PASSES; ++pass) {
                        for (size_t idx = 2; idx < MEM_BLOCKS; ++idx) {
                            const uint64_t* prev = &matrix[(idx - 1) * BLOCK_LONGS];
                            uint64_t j1 = prev[0] & 0xFFFFFFFFULL;
                            uint64_t rel = ((j1 * j1) >> 32);
                            size_t ref_idx = static_cast<size_t>((rel * idx) >> 32);
                            if (ref_idx >= idx) ref_idx %= idx;
                            const uint64_t* ref = &matrix[ref_idx * BLOCK_LONGS];
                            uint64_t* curr = &matrix[idx * BLOCK_LONGS];
                            argon_mix_block(curr, prev, ref);
                        }
                    }
                    local_acc ^= matrix[(MEM_BLOCKS - 1) * BLOCK_LONGS];
                    local_guesses++;
                } while (std::chrono::steady_clock::now() < deadline);

                mem_guesses.fetch_add(local_guesses, std::memory_order_relaxed);
                mem_sink.fetch_xor(local_acc, std::memory_order_relaxed);
            });
        }
        for (auto& w : workers) w.join();
    }
    auto m1 = std::chrono::steady_clock::now();
    double mem_elapsed_sec = std::chrono::duration<double>(m1 - m0).count();
    double argon_gps = static_cast<double>(mem_guesses.load()) / mem_elapsed_sec;

    volatile uint64_t prevent_opt = cpu_sink.load() ^ mem_sink.load();
    (void)prevent_opt;

    double peak_ram = static_cast<double>(threads) * 64.0;
    double slowdown = (argon_gps > 0.0) ? (cpu_gps / argon_gps) : 0.0;
    return BenchResult{threads, cpu_gps, cpu_hps, argon_gps, peak_ram, slowdown};
}

} // namespace

int main(int argc, char** argv) {
    fs::path out_dir = fs::path("benchmarks") / "output";
    if (argc >= 3 && std::string(argv[1]) == "--out-dir") {
        out_dir = fs::path(argv[2]);
    }
    fs::create_directories(out_dir);

    fs::path tsv_path = out_dir / "attack_traces.tsv";
    generate_attack_traces(tsv_path);

    BenchResult res = run_memory_hardness_benchmark();

    std::cout << "### C++17 Attacker & Memory-Hardness Simulator\n\n";
    std::cout << "- Generated 300 attack traces (100 `HUMAN_MISTYPE`, 100 `PROBING_PATTERN`, 100 `AUTOMATED_CRACKER`) -> `"
              << tsv_path.generic_string() << "`\n";
    std::cout << "- Worker threads: **" << res.threads << "** | Peak RAM pressure: **"
              << std::fixed << std::setprecision(1) << res.peak_ram_mib << " MiB** (64 MiB/thread)\n\n";

    std::cout << "| KDF Mode | Throughput (guesses/sec) | Raw Hash Ops/sec | Peak RAM | Slowdown vs Fast CPU |\n";
    std::cout << "| :--- | ---: | ---: | ---: | ---: |\n";
    std::cout << "| Compute-Only SHA-256 (1,000 rounds/guess) | "
              << std::setprecision(2) << res.cpu_guesses_per_sec << " | "
              << std::setprecision(0) << res.cpu_raw_hashes_per_sec << " | < 0.1 MiB | 1.0x (baseline) |\n";
    std::cout << "| Memory-Hard Argon2-Style (64 MiB, t=3) | "
              << std::setprecision(2) << res.argon_guesses_per_sec << " | — | "
              << std::setprecision(1) << res.peak_ram_mib << " MiB | **"
              << std::setprecision(1) << res.slowdown_factor << "x slower** |\n";

    return 0;
}
