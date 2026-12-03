#include "min_heap.h"

// a ranks lower than b (lower count, or equal count and larger IP)
static bool lower(const DeviceCount& a, const DeviceCount& b) {
    if (a.count != b.count) return a.count < b.count;
    return a.ip > b.ip;
}

static void siftUp(DeviceCount* h, int i) {
    while (i > 0) {
        int parent = (i - 1) / 2;
        if (!lower(h[i], h[parent])) break;
        DeviceCount tmp = h[i]; h[i] = h[parent]; h[parent] = tmp;
        i = parent;
    }
}

static void siftDown(DeviceCount* h, int size, int i) {
    while (true) {
        int left = 2 * i + 1, right = left + 1, smallest = i;
        if (left < size && lower(h[left], h[smallest])) smallest = left;
        if (right < size && lower(h[right], h[smallest])) smallest = right;
        if (smallest == i) break;
        DeviceCount tmp = h[i]; h[i] = h[smallest]; h[smallest] = tmp;
        i = smallest;
    }
}

int heapTopK(const ExactTable& table, int k, DeviceCount* out) {
    if (k <= 0 || table.size == 0) return 0;
    int capacity = static_cast<int>(table.size < static_cast<size_t>(k) ? table.size : k);
    DeviceCount* heap = new DeviceCount[capacity];
    int size = 0;
    tableForEach(table, [&](const std::string& key, long count) {
        DeviceCount item{key, count};
        if (size < capacity) {
            heap[size] = item;
            siftUp(heap, size);
            size++;
        } else if (lower(heap[0], item)) {     // bigger than the smallest of the top k
            heap[0] = item;
            siftDown(heap, size, 0);
        }
    });
    // Remove the minimum repeatedly, filling out[] from the back: highest first
    for (int i = size - 1; i >= 0; i--) {
        out[i] = heap[0];
        heap[0] = heap[size - 1];
        size--;
        siftDown(heap, size, 0);
    }
    delete[] heap;
    return capacity;
}
