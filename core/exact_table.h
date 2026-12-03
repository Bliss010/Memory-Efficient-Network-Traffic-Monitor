#ifndef EXACT_TABLE_H
#define EXACT_TABLE_H

#include <cstddef>
#include <string>

// Approach A (exact): hash table with separate chaining.
// Each bucket holds a linked list of nodes (key, count). Full keys are compared,
// so two different devices are never mixed up. Memory grows with every new key.
struct ExactNode {
    std::string key;
    long count;
    ExactNode* next;
};

struct ExactTable {
    ExactNode** buckets = nullptr;
    size_t bucketCount = 0;
    size_t size = 0;        // number of distinct keys
    size_t keyBytes = 0;    // characters stored in keys (for memory reporting)
};

bool tableInit(ExactTable& t, size_t buckets);

// Adds amount to the key's count (inserting it with 0 first if new). Returns the new count.
// The table doubles its buckets when it holds more than 2 keys per bucket on average,
// so chains stay short (expected O(1) per update).
long hashUpdate(ExactTable& t, const std::string& key, long amount = 1);

// Exact count for a key, 0 if it was never added.
long hashCount(const ExactTable& t, const std::string& key);

// Connection tracking with the same table: a pair key "src|dst".
bool hashHasPair(const ExactTable& t, const std::string& pairKey);
void hashAddPair(ExactTable& t, const std::string& pairKey);

// Memory used: bucket array + one node per key + key characters.
size_t tableMemoryBytes(const ExactTable& t);

void tableClear(ExactTable& t);   // removes all keys, keeps the bucket array
void tableFree(ExactTable& t);

// Calls f(key, count) for every key.
template <class F>
void tableForEach(const ExactTable& t, F f) {
    for (size_t b = 0; b < t.bucketCount; b++)
        for (ExactNode* n = t.buckets[b]; n != nullptr; n = n->next) f(n->key, n->count);
}

#endif
