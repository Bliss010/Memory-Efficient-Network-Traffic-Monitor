#include "bloom_filter.h"
#include "hash.h"

// Double hashing: position i = (h1 + i * h2) mod m, using two seeded hashes.
static size_t position(const BloomFilter& b, unsigned int h1, unsigned int h2, int i) {
    return (static_cast<size_t>(h1) + static_cast<size_t>(i) * h2) % b.bits;
}

bool bloomInit(BloomFilter& b, size_t memoryBytes, int h) {
    if (memoryBytes < 8 || h < 1) return false;
    bloomFree(b);
    size_t words = memoryBytes / 8;
    b.words = new uint64_t[words]();
    b.bits = words * 64;
    b.hashes = h;
    b.inserted = 0;
    return true;
}

void bloomInsert(BloomFilter& b, const std::string& key) {
    unsigned int h1 = hashWithSeed(key, 0x12345678u);
    unsigned int h2 = hashWithSeed(key, 0x9abcdef1u) | 1u;
    for (int i = 0; i < b.hashes; i++) {
        size_t p = position(b, h1, h2, i);
        b.words[p / 64] |= (uint64_t{1} << (p % 64));
    }
    b.inserted++;
}

bool bloomContains(const BloomFilter& b, const std::string& key) {
    unsigned int h1 = hashWithSeed(key, 0x12345678u);
    unsigned int h2 = hashWithSeed(key, 0x9abcdef1u) | 1u;
    for (int i = 0; i < b.hashes; i++) {
        size_t p = position(b, h1, h2, i);
        if ((b.words[p / 64] & (uint64_t{1} << (p % 64))) == 0) return false;   // definitely new
    }
    return true;   // probably seen
}

void bloomClear(BloomFilter& b) {
    for (size_t i = 0; i < b.bits / 64; i++) b.words[i] = 0;
    b.inserted = 0;
}

size_t bloomMemoryBytes(const BloomFilter& b) { return b.bits / 8; }

double bloomFillRatio(const BloomFilter& b) {
    if (b.bits == 0) return 0;
    size_t ones = 0;
    for (size_t i = 0; i < b.bits / 64; i++) {
        uint64_t w = b.words[i];
        while (w) { w &= w - 1; ones++; }
    }
    return static_cast<double>(ones) / b.bits;
}

void bloomFree(BloomFilter& b) {
    delete[] b.words;
    b.words = nullptr;
    b.bits = 0;
    b.hashes = 0;
    b.inserted = 0;
}
