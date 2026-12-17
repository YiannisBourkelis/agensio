/* Counts the allocations of a process for bench/rewrite/calls.sh: malloc, calloc, realloc and
 * aligned allocations (operator new comes down to them), written to the file named by
 * MALLOC_COUNT_FILE when the process ends. Loaded with LD_PRELOAD; nothing of it is in agensio. */
#define _GNU_SOURCE
#include <stdatomic.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>

extern void* __libc_malloc(size_t);
extern void* __libc_calloc(size_t, size_t);
extern void* __libc_realloc(void*, size_t);
extern void* __libc_memalign(size_t, size_t);

static atomic_ulong count;

void* malloc(size_t n) { atomic_fetch_add_explicit(&count, 1, memory_order_relaxed); return __libc_malloc(n); }
void* calloc(size_t a, size_t b) { atomic_fetch_add_explicit(&count, 1, memory_order_relaxed); return __libc_calloc(a, b); }
void* realloc(void* p, size_t n) { atomic_fetch_add_explicit(&count, 1, memory_order_relaxed); return __libc_realloc(p, n); }
void* aligned_alloc(size_t a, size_t n) { atomic_fetch_add_explicit(&count, 1, memory_order_relaxed); return __libc_memalign(a, n); }
int posix_memalign(void** out, size_t a, size_t n) {
    atomic_fetch_add_explicit(&count, 1, memory_order_relaxed);
    *out = __libc_memalign(a, n);
    return *out ? 0 : 12;
}

__attribute__((destructor)) static void report(void) {
    const char* path = getenv("MALLOC_COUNT_FILE");
    FILE* f = path ? fopen(path, "w") : NULL;
    if (f) { fprintf(f, "%lu\n", (unsigned long)atomic_load(&count)); fclose(f); }
}
