// In-memory file cache.
//
// Two layers:
//  * FileCache   - one shared store per process. Owns the bytes. Guarded by a
//                  mutex that is only taken on a miss, an insert or an eviction.
//  * LocalIndex  - one per worker thread, no locking. Maps a key to a shared_ptr
//                  of an entry living in the shared store, so hot lookups never
//                  touch a lock and memory is never duplicated.
//
// Entries are immutable after construction except for a few atomics. Eviction or
// invalidation sets `stale`; local indexes drop stale entries lazily. A worker that
// is in the middle of writing an entry keeps it alive through its shared_ptr, so
// eviction can never free a buffer that is being sent.
//
// Files above max_file_size are not loaded but still get an entry: `descriptor_only`
// entries hold the open descriptor and the prebuilt headers (nginx's open_file_cache),
// so a streamed response costs no open/fstat/realpath per request. They add nothing to
// the byte budget and are counted against max_open_files instead.
//
// A memory entry may carry the file's pre-compressed twins (name.br, name.gz) as entries
// of their own hanging off it, served in its place to a client that accepts them; they
// are never in the map and count against the byte budget with their file.
#pragma once

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

#include "file.hpp"

namespace agensio {

struct CacheEntry {
    std::vector<char> data;     // empty for descriptor_only entries
    File fd;                    // open descriptor: sendfile for large memory entries, the body for descriptor_only
    bool descriptor_only = false;  // streamed file: body is read/sent from `fd`, counted against max_open_files
    std::string file_path;  // filesystem path, for revalidation
    std::string
        headers;       // "Content-Type: ..\r\nContent-Length: ..\r\nLast-Modified: ..\r\nETag: ..\r\n\r\n" (terminated)
    std::string h2_block;  // the same headers as HPACK (static name indexes, Huffman where shorter), for HTTP/2
    std::string h3_block;  // the same as a QPACK section over the static table, for HTTP/3
    std::string etag;  // including the quotes
    std::string last_modified;  // IMF-fixdate
    std::int64_t mtime = 0;
    std::uint64_t size = 0;
    std::string content_type;  // the MIME type of the path the entry answers (a twin keeps its file's)

    // Pre-compressed twins (name.br, name.gz beside the file, served to a client whose
    // Accept-Encoding takes them; 2026-09-24, HttpArena): each is an entry of its own, bytes
    // or an open descriptor, header block, HPACK block, ETag and Last-Modified from the
    // twin's own mtime and size, that the static handler serves exactly as it serves this
    // one once chosen. Never in the map: they live and die with this entry, and a response
    // in flight holds its own reference to the one it sends.
    //
    // Published, never just stored (the memory-safety review of 2026-11-19, M13). A variant's
    // pointer is written once, by set_variant: before the entry is shared (a twin, at the fill) or
    // under the cache's lock on the copy maker's thread (a copy, FileCache::attach), and its bit is
    // then published with a release. Every reader goes through variants(), variant() or
    // share_variant(), which load the bits with an acquire and touch a pointer only once its bit is
    // set, so no thread reads a pointer another is writing, and the pointer is never written again
    // while the entry lives. A hit pays one byte's load. Until 0.1.0-alpha.152 the copy maker
    // stored the pointer with std::atomic_store while the hit path read the shared_ptr plainly: its
    // two words, the pointer and the reference count's block, could be taken a store apart, and an
    // answer then sent the copy's bytes holding no reference to them.
    static constexpr std::uint8_t kBr = 1, kGzip = 2;
    // The variants there now, as a mask of kBr and kGzip. On any thread.
    std::uint8_t variants() const noexcept { return variants_.load(std::memory_order_acquire); }
    bool has_variants() const noexcept { return variants() != 0; }
    // The variant `which` (kBr or kGzip), null while it is not there: to look at, for a caller that
    // holds this entry meanwhile. On any thread.
    const CacheEntry* variant(std::uint8_t which) const noexcept {
        return (variants() & which) != 0 ? (which == kBr ? br_ : gzip_).get() : nullptr;
    }
    // The same with a reference of its own, for the answer that sends it.
    std::shared_ptr<CacheEntry> share_variant(std::uint8_t which) const noexcept {
        if ((variants() & which) == 0) return nullptr;
        return which == kBr ? br_ : gzip_;
    }
    // Sets the variant and publishes it; false, nothing changed, when it is there already or `v` is
    // null. The caller has the entry to itself (a fill, before the insert) or holds the cache's lock.
    bool set_variant(std::uint8_t which, std::shared_ptr<CacheEntry> v) noexcept {
        if (!v || (variants_.load(std::memory_order_relaxed) & which) != 0) return false;
        (which == kBr ? br_ : gzip_) = std::move(v);
        variants_.fetch_or(which, std::memory_order_release);
        return true;
    }
    // Static text already inside `headers` and `h2_block`, repeated by the 206 and 304
    // paths: "Content-Encoding: br\r\nVary: Accept-Encoding\r\n" on a twin, the Vary line
    // alone on an entry that has twins, "Content-Encoding: gzip\r\n" alone on a file stored
    // compressed (.svgz, mime_info; D6: nothing to negotiate, so no Vary and no twin), empty otherwise.
    std::string_view coding_headers;
    std::string_view content_encoding;  // "br" / "gzip" on a twin or a file stored compressed (static text), empty otherwise
    bool vary = false;                  // Vary: Accept-Encoding (an entry with twins, and its twins)
    // A copy made by agensio at fill (docs/design-compression.md 5), in memory only, no file behind
    // it: the revalidation of the twins skips it (it lives and dies with this entry, which the
    // file's own mtime check drops), and its ETag carries the coding so it never collides with a
    // twin's. Set on the copy; `copies_asked` on the file once the maker has it queued, so a hit
    // never queues it twice.
    bool made = false;
    bool copies_asked = false;

    std::atomic<std::int64_t> last_access{0};     // seconds since epoch
    std::atomic<std::int64_t> last_validated{0};  // seconds since epoch
    std::atomic<bool> stale{false};

private:
    std::atomic<std::uint8_t> variants_{0};  // kBr | kGzip: the pointers below that are written and may be read
    std::shared_ptr<CacheEntry> br_, gzip_;  // read through the accessors above alone
};

// The scope is the location's id (`LocationConfig::id`, unique for the life of the
// process), never a pointer: a reload frees the old configuration and a new location
// can land on the same address while entries keyed by it are still cached (seen as a
// stale document root served after a reload storm, 2026-09-18).
struct CacheKey {
    std::uint64_t scope = 0;  // the location the entry was cached for
    std::string path;         // normalised request path
};

struct CacheKeyView {
    std::uint64_t scope = 0;
    std::string_view path;
};

struct CacheKeyHash {
    using is_transparent = void;
    std::size_t operator()(const CacheKeyView& k) const noexcept {
        std::size_t h = std::hash<std::string_view>{}(k.path);
        return h ^ static_cast<std::size_t>(k.scope * 0x9E3779B97F4A7C15ull);
    }
    std::size_t operator()(const CacheKey& k) const noexcept { return (*this)(CacheKeyView{k.scope, k.path}); }
};

struct CacheKeyEq {
    using is_transparent = void;
    bool operator()(const CacheKeyView& a, const CacheKeyView& b) const noexcept {
        return a.scope == b.scope && a.path == b.path;
    }
    bool operator()(const CacheKey& a, const CacheKeyView& b) const noexcept {
        return a.scope == b.scope && a.path == b.path;
    }
    bool operator()(const CacheKeyView& a, const CacheKey& b) const noexcept {
        return a.scope == b.scope && a.path == b.path;
    }
    bool operator()(const CacheKey& a, const CacheKey& b) const noexcept {
        return a.scope == b.scope && a.path == b.path;
    }
};

using EntryPtr = std::shared_ptr<CacheEntry>;

// What an entry holds against the byte budget: its bytes and its twins'.
inline std::size_t bytes_of(const CacheEntry& e) noexcept {
    const CacheEntry* br = e.variant(CacheEntry::kBr);
    const CacheEntry* gzip = e.variant(CacheEntry::kGzip);
    return e.data.size() + (br ? br->data.size() : 0) + (gzip ? gzip->data.size() : 0);
}

using CacheMap = std::unordered_map<CacheKey, EntryPtr, CacheKeyHash, CacheKeyEq>;

class FileCache {
public:
    FileCache(std::size_t max_file_size, std::size_t max_total_size, double evict_fraction,
              std::size_t max_open_files);

    std::size_t max_file_size() const noexcept { return max_file_size_; }
    std::size_t max_open_files() const noexcept { return max_open_files_; }

    // Returns the entry or nullptr.
    EntryPtr find(const CacheKeyView& key);

    // A copy attached to an entry already in the map (the copy maker's), as its `br` or `gzip`:
    // charged to the byte budget and attached under the one lock, so the budget and bytes_of never
    // disagree, evicting other entries as insert does, never the file itself. False, nothing
    // charged or attached, when the copy would not fit beside its file or the entry has been
    // evicted meanwhile. Published as CacheEntry::set_variant does: a worker that sees the copy's
    // bit sees the pointer and the copy whole. Off the request path.
    bool attach(CacheEntry& entry, EntryPtr copy, bool br);

    // Inserts entry unless an entry for the key already exists (then that one is
    // returned). Evicts least recently used entries first if needed, bytes and open
    // descriptors being separate budgets. Returns the canonical entry for the key, or
    // nullptr if the entry does not fit at all (larger than max_file_size, or a
    // descriptor_only entry with max_open_files = 0).
    EntryPtr insert(const CacheKeyView& key, EntryPtr entry);

    // Removes the entry for key if it is still `expected`. Marks it stale.
    void erase(const CacheKeyView& key, const CacheEntry* expected);

    // Drops every entry whose scope is not in `live` (sorted), marking each stale: after a reload,
    // the entries of the locations the generation that ended had and no live location carries on
    // (carry_cache_scopes in config.cpp). Until 2026-11-02 they stayed until the LRU reached them.
    // Returns how many were dropped. Off the request path.
    std::size_t retain_scopes(const std::vector<std::uint64_t>& live);

    std::size_t total_bytes() const noexcept { return total_.load(std::memory_order_relaxed); }
    std::size_t open_files() const noexcept { return open_.load(std::memory_order_relaxed); }
    std::size_t entry_count();

private:
    // `keep`: an entry never evicted (the file a copy is being charged to).
    void evict_locked(std::size_t needed_bytes, std::size_t needed_files, const CacheEntry* keep = nullptr);

    const std::size_t max_file_size_;
    const std::size_t max_total_size_;
    const double evict_fraction_;
    const std::size_t max_open_files_;
    std::mutex mutex_;
    CacheMap map_;
    std::atomic<std::size_t> total_{0};  // bytes held by memory entries
    std::atomic<std::size_t> open_{0};   // descriptor_only entries
};

class LocalIndex {
public:
    explicit LocalIndex(std::size_t max_entries = 8192) : max_entries_(max_entries) {}

    // Returns a pointer to the stored shared_ptr (no refcount traffic) or nullptr.
    // The pointer is invalidated by the next insert/erase on this index.
    const EntryPtr* find(const CacheKeyView& key) noexcept {
        auto it = map_.find(key);
        return it == map_.end() ? nullptr : &it->second;
    }
    void insert(const CacheKeyView& key, EntryPtr entry) {
        if (map_.size() >= max_entries_) map_.clear();
        map_.insert_or_assign(CacheKey{key.scope, std::string(key.path)}, std::move(entry));
    }
    void erase(const CacheKeyView& key) noexcept {
        auto it = map_.find(key);
        if (it != map_.end()) map_.erase(it);
    }
    // Drops every pointer to an entry marked stale (evicted, invalidated, or swept after a reload):
    // the index's reference is what still held its bytes. On this worker's thread, after a reload;
    // a lookup drops a stale entry on its own. Returns how many went.
    std::size_t drop_stale() noexcept {
        std::size_t dropped = 0;
        for (auto it = map_.begin(); it != map_.end();) {
            if (it->second->stale.load(std::memory_order_acquire)) {
                it = map_.erase(it);
                ++dropped;
            } else ++it;
        }
        return dropped;
    }
    std::size_t size() const noexcept { return map_.size(); }

private:
    const std::size_t max_entries_;
    CacheMap map_;
};

}  // namespace agensio
