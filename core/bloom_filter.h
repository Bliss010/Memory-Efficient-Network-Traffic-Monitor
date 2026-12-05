#ifndef BLOOM_FILTER_H
#define BLOOM_FILTER_H

#include <cstddef>
#include <cstdint>
#include <string>

// Approach B (approximate): Bloom filter for "has this connection been seen before?".
// A row of m bits and h hash positions per key. If any position is 0, the key is
// definitely new. If all are 1, it was probably seen (it can be wrong: false positive).
struct BloomFilter {
    uint64_t* words = nullptr;  // m bits packed into 64-bit words
    size_t bits = 0;            // m
    int hashes = 0;             // h
    size_t inserted = 0;
    unsigned int seed1 = 0x12345678u, seed2 = 0x9abcdef1u;   // the two hashes of double hashing
};

// Sets up a filter that uses memoryBytes of bits and h hash functions.
// salt changes both hash seeds (for repeated experiments); salt 0 keeps the original seeds.
bool bloomInit(BloomFilter& b, size_t memoryBytes, int h, unsigned int salt = 0);
void bloomInsert(BloomFilter& b, const std::string& key);
bool bloomContains(const BloomFilter& b, const std::string& key);
void bloomClear(BloomFilter& b);
size_t bloomMemoryBytes(const BloomFilter& b);
double bloomFillRatio(const BloomFilter& b);   // fraction of bits set to 1
void bloomFree(BloomFilter& b);

#endif
