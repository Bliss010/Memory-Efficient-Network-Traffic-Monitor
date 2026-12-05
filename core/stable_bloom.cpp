#include "stable_bloom.h"
#include <cmath>
#include "hash.h"

static inline unsigned cellGet(const StableBloom& sb, size_t i) {
    return static_cast<unsigned>((sb.words[i >> 5] >> ((i & 31) * 2)) & 3u);
}
static inline void cellSet(StableBloom& sb, size_t i, unsigned v) {
    uint64_t& w = sb.words[i >> 5];
    const unsigned shift = static_cast<unsigned>((i & 31) * 2);
    w = (w & ~(3ull << shift)) | (static_cast<uint64_t>(v & 3u) << shift);
}
static inline uint64_t nextRandom(StableBloom& sb) {      // xorshift64*
    sb.rng ^= sb.rng >> 12; sb.rng ^= sb.rng << 25; sb.rng ^= sb.rng >> 27;
    return sb.rng * 2685821657736338717ull;
}

int sbDecrementsFor(int hashes, int maxValue, size_t cells, double target) {
    // Stable share of zero cells z = (1 / (1 + 1 / (P (1/K - 1/m))))^Max and false-positive rate (1 - z)^K.
    // Solving (1 - z)^K = target for P:
    const double z = 1.0 - std::pow(target, 1.0 / hashes);
    const double a = std::pow(z, 1.0 / maxValue);
    const double perCell = 1.0 / hashes - 1.0 / static_cast<double>(cells);
    const double p = (a / (1.0 - a)) / perCell;
    return p < 1 ? 1 : static_cast<int>(std::lround(p));
}

bool sbInit(StableBloom& sb, size_t memoryBytes, int hashes, unsigned int salt, double target) {
    if (memoryBytes < 8 || hashes < 1 || target <= 0 || target >= 1) return false;
    sb.cells = memoryBytes * 4;                 // 2 bits per cell
    sb.words.assign((sb.cells + 31) / 32, 0);
    sb.hashes = hashes;
    sb.maxValue = 3;
    sb.decrements = sbDecrementsFor(hashes, sb.maxValue, sb.cells, target);
    sb.seed1 = 0x5bd1e995u; sb.seed2 = 0x1b873593u; sb.rng = 0x9E3779B97F4A7C15ull;
    if (salt) { sb.seed1 ^= salt * 0xC2B2AE35u; sb.seed2 ^= salt * 0x27D4EB2Fu; sb.rng ^= static_cast<uint64_t>(salt) * 0x9E3779B97F4A7C15ull; }
    sb.inserted = 0;
    return true;
}

void sbInsert(StableBloom& sb, const std::string& key) {
    for (int i = 0; i < sb.decrements; i++) {   // old entries fade: P random cells lose 1
        size_t c = static_cast<size_t>(nextRandom(sb) % sb.cells);
        unsigned v = cellGet(sb, c);
        if (v) cellSet(sb, c, v - 1);
    }
    const uint32_t h1 = hashWithSeed(key, sb.seed1), h2 = hashWithSeed(key, sb.seed2) | 1u;
    for (int i = 0; i < sb.hashes; i++)
        cellSet(sb, (h1 + static_cast<uint64_t>(i) * h2) % sb.cells, static_cast<unsigned>(sb.maxValue));
    sb.inserted++;
}

bool sbContains(const StableBloom& sb, const std::string& key) {
    const uint32_t h1 = hashWithSeed(key, sb.seed1), h2 = hashWithSeed(key, sb.seed2) | 1u;
    for (int i = 0; i < sb.hashes; i++)
        if (cellGet(sb, (h1 + static_cast<uint64_t>(i) * h2) % sb.cells) == 0) return false;
    return true;
}

double sbFillRatio(const StableBloom& sb) {
    if (sb.cells == 0) return 0;
    size_t nonzero = 0;
    for (size_t i = 0; i < sb.cells; i++) nonzero += cellGet(sb, i) != 0;
    return static_cast<double>(nonzero) / sb.cells;
}

size_t sbMemoryBytes(const StableBloom& sb) { return sb.cells / 4; }
