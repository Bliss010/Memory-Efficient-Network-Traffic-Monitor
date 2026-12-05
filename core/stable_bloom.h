#ifndef STABLE_BLOOM_H
#define STABLE_BLOOM_H

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

// Stable Bloom filter (Deng and Rafiei, SIGMOD 2006): a Bloom filter that forgets old entries gradually.
// Cells are small counters (2 bits each, values 0..3, packed 32 per 64-bit word) instead of single bits.
//   insert: first decrement P randomly chosen cells by 1 (old entries fade), then set the key's K cells to Max.
//   contains: true if all K cells are above 0.
// Because P cells fade on every insert, the filter never fills up: the share of zero cells settles at a stable
// level. P is chosen from the paper's formula so that the stable false-positive rate is about 1%.
// A key just inserted is always found; an old key is found until its cells fade (false negatives are possible,
// unlike a plain Bloom filter: that is the price of forgetting).
struct StableBloom {
    std::vector<uint64_t> words;
    size_t cells = 0;
    int hashes = 4;           // K
    int maxValue = 3;         // Max (2-bit cells)
    int decrements = 0;       // P
    uint32_t seed1 = 0x5bd1e995u, seed2 = 0x1b873593u;
    uint64_t rng = 0x9E3779B97F4A7C15ull;
    size_t inserted = 0;
};

// memoryBytes of cells; salt changes the hash seeds and the random stream (0 = defaults). Returns false if too small.
bool sbInit(StableBloom& sb, size_t memoryBytes, int hashes, unsigned int salt = 0, double targetFalsePositive = 0.01);
void sbInsert(StableBloom& sb, const std::string& key);
bool sbContains(const StableBloom& sb, const std::string& key);
double sbFillRatio(const StableBloom& sb);       // share of non-zero cells
size_t sbMemoryBytes(const StableBloom& sb);
// P from Deng and Rafiei's stable-state formula for K hashes, Max, m cells and a target false-positive rate.
int sbDecrementsFor(int hashes, int maxValue, size_t cells, double targetFalsePositive);

#endif
