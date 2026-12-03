#ifndef MIN_HEAP_H
#define MIN_HEAP_H

#include "exact_table.h"
#include "monitor_types.h"

// Approach A (exact) top-k: a bounded min-heap of size k. The smallest of the
// current top k sits at the root, so each new candidate is compared with one item.
// Fills out[] with up to k devices, highest count first (ties: smaller IP first).
// Returns how many were written. Time O(m log k) for m keys, space O(k).
int heapTopK(const ExactTable& table, int k, DeviceCount* out);

#endif
