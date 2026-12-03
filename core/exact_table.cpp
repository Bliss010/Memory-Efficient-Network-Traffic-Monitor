#include "exact_table.h"
#include "hash.h"

static const unsigned int TABLE_SEED = 0x5bd1e995u;

static size_t indexFor(const std::string& key, size_t buckets) {
    return hashWithSeed(key, TABLE_SEED) % buckets;
}

bool tableInit(ExactTable& t, size_t buckets) {
    if (buckets == 0) return false;
    tableFree(t);
    t.buckets = new ExactNode*[buckets]();   // all NULL
    t.bucketCount = buckets;
    t.size = 0;
    t.keyBytes = 0;
    return true;
}

// Moves every node into a bucket array twice as large.
static void grow(ExactTable& t) {
    size_t newCount = t.bucketCount * 2;
    ExactNode** fresh = new ExactNode*[newCount]();
    for (size_t b = 0; b < t.bucketCount; b++) {
        ExactNode* n = t.buckets[b];
        while (n != nullptr) {
            ExactNode* next = n->next;
            size_t i = indexFor(n->key, newCount);
            n->next = fresh[i];
            fresh[i] = n;
            n = next;
        }
    }
    delete[] t.buckets;
    t.buckets = fresh;
    t.bucketCount = newCount;
}

Count hashUpdate(ExactTable& t, const std::string& key, Count amount) {
    if (key.empty() || t.bucketCount == 0) return 0;
    size_t i = indexFor(key, t.bucketCount);
    for (ExactNode* n = t.buckets[i]; n != nullptr; n = n->next) {
        if (n->key == key) {               // found: add to its count
            n->count += amount;
            return n->count;
        }
    }
    ExactNode* node = new ExactNode{key, amount, t.buckets[i]};   // new key at chain front
    t.buckets[i] = node;
    t.size++;
    t.keyBytes += key.size();
    if (t.size > 2 * t.bucketCount) grow(t);
    return amount;
}

Count hashCount(const ExactTable& t, const std::string& key) {
    if (t.bucketCount == 0) return 0;
    for (ExactNode* n = t.buckets[indexFor(key, t.bucketCount)]; n != nullptr; n = n->next)
        if (n->key == key) return n->count;
    return 0;
}

bool hashHasPair(const ExactTable& t, const std::string& pairKey) { return hashCount(t, pairKey) > 0; }

void hashAddPair(ExactTable& t, const std::string& pairKey) {
    if (!hashHasPair(t, pairKey)) hashUpdate(t, pairKey, 1);
}

size_t tableMemoryBytes(const ExactTable& t) {
    return t.bucketCount * sizeof(ExactNode*) + t.size * sizeof(ExactNode) + t.keyBytes;
}

bool tableRemove(ExactTable& t, const std::string& key) {
    if (t.bucketCount == 0) return false;
    ExactNode** link = &t.buckets[indexFor(key, t.bucketCount)];
    while (*link != nullptr) {
        if ((*link)->key == key) {                 // unlink the node from its chain
            ExactNode* gone = *link;
            *link = gone->next;
            t.keyBytes -= gone->key.size();
            t.size--;
            delete gone;
            return true;
        }
        link = &(*link)->next;
    }
    return false;
}

void tableClear(ExactTable& t) {
    for (size_t b = 0; b < t.bucketCount; b++) {
        ExactNode* n = t.buckets[b];
        while (n != nullptr) {
            ExactNode* next = n->next;
            delete n;
            n = next;
        }
        t.buckets[b] = nullptr;
    }
    t.size = 0;
    t.keyBytes = 0;
}

void tableFree(ExactTable& t) {
    if (t.buckets == nullptr) return;
    tableClear(t);
    delete[] t.buckets;
    t.buckets = nullptr;
    t.bucketCount = 0;
}
