#include "scrub.hpp"

#include "log.hpp"
#include "stealth.hpp"

#include <malloc.h>

namespace aether {
namespace {

// The telltale words, XORed with a fixed storage key so this table holds no
// plaintext: "aether", "executor", "hyperion", "byfron", "guard".
constexpr unsigned char kStorageKey = 0xA5;
constexpr std::size_t kWordCount = 5;
constexpr std::size_t kMaxWord = 8;

constexpr unsigned char kWords[kWordCount][kMaxWord + 1] = {
    {0xC4, 0xC0, 0xD1, 0xCD, 0xC0, 0xD7, 0, 0, 0},        // "aether"
    {0xC0, 0xDD, 0xC0, 0xC6, 0xD0, 0xD1, 0xCA, 0xD7, 0},  // "executor"
    {0xCD, 0xDC, 0xD5, 0xC0, 0xD7, 0xCC, 0xCA, 0xCB, 0},  // "hyperion"
    {0xC7, 0xDC, 0xC3, 0xD7, 0xCA, 0xCB, 0, 0, 0},        // "byfron"
    {0xC2, 0xD0, 0xC4, 0xD7, 0xC1, 0, 0, 0, 0},           // "guard"
};

std::size_t g_scrubbed = 0;
std::size_t g_scrubbed_wide = 0;
std::size_t g_scrubbed_heap = 0;

std::string word_text(std::size_t index) {
    if (index >= kWordCount) return {};
    std::string text;
    for (std::size_t i = 0; i <= kMaxWord && kWords[index][i] != 0; ++i) {
        text += static_cast<char>(kWords[index][i] ^ kStorageKey);
    }
    return text;
}

// The runtime XOR key the scrubbing uses: picked once per run.
unsigned char runtime_key() {
    static const unsigned char key =
        static_cast<unsigned char>(1u + stealth::random_between(0u, 255u));
    return key;
}

bool is_telltale_word(const std::string& text) {
    for (std::size_t i = 0; i < kWordCount; ++i) {
        if (word_text(i) == text) return true;
    }
    return false;
}

std::size_t scrub_range(unsigned char* base, std::size_t length, unsigned char key) {
    std::size_t scrubbed = 0;
    for (std::size_t w = 0; w < kWordCount; ++w) {
        const std::string word = word_text(w);
        if (word.size() < 3 || word.size() > length) continue;
        for (std::size_t i = 0; i + word.size() <= length; ++i) {
            if (std::memcmp(base + i, word.data(), word.size()) != 0) continue;
            // A whole literal only: a NUL right after the word, and a NUL (or the
            // section start) right before it.
            if (i + word.size() < length && base[i + word.size()] != 0) continue;
            if (i > 0 && base[i - 1] != 0) continue;
            for (std::size_t j = 0; j < word.size(); ++j) {
                base[i + j] = static_cast<unsigned char>(base[i + j]) ^ key;
            }
            ++scrubbed;
            i += word.size() - 1;
        }
    }
    return scrubbed;
}

// The wide (UTF-16LE) bytes of a word: each character followed by a zero byte.
std::vector<unsigned char> wide_pattern(const std::string& word) {
    std::vector<unsigned char> pattern;
    pattern.reserve(word.size() * 2);
    for (const char c : word) {
        pattern.push_back(static_cast<unsigned char>(c));
        pattern.push_back(0);
    }
    return pattern;
}

// Finds the wide (UTF-16LE) literals that contain a telltale word and XORs the
// whole literal (from the wide NUL before it, or the section start, to the wide
// NUL after it) in place with `key`, so a wide string scan does not find the
// word and `unscrub_wide` decodes the literal as a whole.
std::size_t scrub_wide_range(unsigned char* base, std::size_t length, unsigned char key) {
    std::size_t scrubbed = 0;
    for (std::size_t w = 0; w < kWordCount; ++w) {
        const std::string word = word_text(w);
        if (word.size() < 3) continue;
        const std::vector<unsigned char> pattern = wide_pattern(word);
        if (pattern.size() > length) continue;
        for (std::size_t i = 0; i + pattern.size() <= length; i += 2) {
            if (std::memcmp(base + i, pattern.data(), pattern.size()) != 0) continue;
            std::size_t start = i;
            while (start >= 2 && (base[start - 2] != 0 || base[start - 1] != 0)) start -= 2;
            std::size_t end = i + pattern.size();
            while (end + 1 < length && (base[end] != 0 || base[end + 1] != 0)) end += 2;
            for (std::size_t k = start; k < end; ++k) {
                base[k] = static_cast<unsigned char>(base[k]) ^ key;
            }
            ++scrubbed;
            // Continue at the wide NUL that ends the literal.
            if (end >= 2) i = end - 2;
        }
    }
    return scrubbed;
}

// The telltale words prepared for the heap walk: the narrow bytes and the wide
// (UTF-16LE) bytes in fixed arrays, so the walk allocates nothing on the heap
// it is walking.
struct HeapWords {
    char narrow[kWordCount][kMaxWord + 1] = {};
    std::size_t narrow_size[kWordCount] = {};
    unsigned char wide[kWordCount][(kMaxWord + 1) * 2] = {};
    std::size_t wide_size[kWordCount] = {};
};

void prepare_heap_words(HeapWords& words) {
    for (std::size_t w = 0; w < kWordCount; ++w) {
        const std::string text = word_text(w);
        const std::size_t size = (std::min)(text.size(), kMaxWord);
        words.narrow_size[w] = size;
        for (std::size_t i = 0; i < size; ++i) words.narrow[w][i] = text[i];
        words.wide_size[w] = size * 2;
        for (std::size_t i = 0; i < size; ++i) {
            words.wide[w][i * 2] = static_cast<unsigned char>(text[i]);
            words.wide[w][i * 2 + 1] = 0;
        }
    }
}

// Overwrites every occurrence of a telltale word in a busy heap block with
// `key`, the same runtime XOR the image scrub uses: the narrow word and its
// wide (UTF-16LE) form. `hits` counts what was scrubbed.
void scrub_heap_block(unsigned char* data, std::size_t size, const HeapWords& words,
                      unsigned char key, std::size_t& hits) {
    for (std::size_t w = 0; w < kWordCount; ++w) {
        const std::size_t length = words.narrow_size[w];
        if (length == 0 || length > size) continue;
        for (std::size_t i = 0; i + length <= size; ++i) {
            if (std::memcmp(data + i, words.narrow[w], length) != 0) continue;
            for (std::size_t j = 0; j < length; ++j) {
                data[i + j] = static_cast<unsigned char>(data[i + j]) ^ key;
            }
            ++hits;
            i += length - 1;
        }
    }
    for (std::size_t w = 0; w < kWordCount; ++w) {
        const std::size_t length = words.wide_size[w];
        if (length == 0 || length > size) continue;
        for (std::size_t i = 0; i + length <= size; ++i) {
            if (std::memcmp(data + i, words.wide[w], length) != 0) continue;
            for (std::size_t j = 0; j < length; ++j) {
                data[i + j] = static_cast<unsigned char>(data[i + j]) ^ key;
            }
            ++hits;
            i += length - 1;
        }
    }
}

}  // namespace

std::string unscrub(std::string_view text) {
    const unsigned char key = runtime_key();
    std::string decoded(text.size(), '\0');
    for (std::size_t i = 0; i < text.size(); ++i) {
        decoded[i] = static_cast<char>(static_cast<unsigned char>(text[i]) ^ key);
    }
    return is_telltale_word(decoded) ? decoded : std::string(text);
}

std::wstring unscrub_wide(std::wstring_view text) {
    const unsigned char key = runtime_key();
    std::wstring decoded(text.size(), L'\0');
    for (std::size_t i = 0; i < text.size(); ++i) {
        const unsigned int value = static_cast<unsigned int>(text[i]) & 0xFFFFu;
        const unsigned int low = (value & 0xFFu) ^ key;
        const unsigned int high = ((value >> 8) & 0xFFu) ^ key;
        decoded[i] = static_cast<wchar_t>((high << 8) | low);
    }
    // A scrubbed wide literal decodes to text that contains one of the words;
    // a literal that was not scrubbed decodes to something else.
    for (std::size_t w = 0; w < kWordCount; ++w) {
        const std::string word = word_text(w);
        if (word.empty() || word.size() > decoded.size()) continue;
        for (std::size_t i = 0; i + word.size() <= decoded.size(); ++i) {
            bool match = true;
            for (std::size_t j = 0; j < word.size(); ++j) {
                if (decoded[i + j] !=
                    static_cast<wchar_t>(static_cast<unsigned char>(word[j]))) {
                    match = false;
                    break;
                }
            }
            if (match) return decoded;
        }
    }
    return std::wstring(text);
}

std::size_t scrub_image() {
    const auto module = reinterpret_cast<unsigned char*>(GetModuleHandleW(nullptr));
    if (module == nullptr) return 0;
    const auto dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(module);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return 0;
    const auto nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(module + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return 0;

    const unsigned char key = runtime_key();
    std::size_t scrubbed = 0;
    std::size_t scrubbed_wide = 0;

    const IMAGE_SECTION_HEADER* section = IMAGE_FIRST_SECTION(nt);
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i, ++section) {
        // String literals live in readable data sections, not in code.
        if ((section->Characteristics & IMAGE_SCN_MEM_READ) == 0) continue;
        if ((section->Characteristics & IMAGE_SCN_CNT_CODE) != 0) continue;
        const std::size_t length = section->Misc.VirtualSize;
        if (length == 0) continue;
        unsigned char* base = module + section->VirtualAddress;

        DWORD old_protect = 0;
        if (!VirtualProtect(base, length, PAGE_READWRITE, &old_protect)) continue;
        scrubbed += scrub_range(base, length, key);
        scrubbed_wide += scrub_wide_range(base, length, key);
        DWORD ignored = 0;
        VirtualProtect(base, length, old_protect, &ignored);
    }

    g_scrubbed = scrubbed;
    g_scrubbed_wide = scrubbed_wide;
    return scrubbed + scrubbed_wide;
}

std::size_t scrub_heap() {
    g_scrubbed_heap = 0;
    HeapWords words;
    prepare_heap_words(words);
    const unsigned char key = runtime_key();

    // The loader's heap: the old command line, log lines, stdio and report
    // buffers live on the process heap and the C runtime's own heap.
    const HANDLE process_heap = GetProcessHeap();
    const HANDLE crt_heap = reinterpret_cast<HANDLE>(_get_heap_handle());
    const HANDLE heaps[2] = {process_heap, crt_heap};
    constexpr std::size_t kMaxHeapBytes = 64u * 1024u * 1024u;

    bool walked = false;
    std::size_t hits = 0;
    for (int i = 0; i < 2; ++i) {
        const HANDLE heap = heaps[i];
        if (heap == nullptr) continue;
        if (i == 1 && heap == heaps[0]) continue;  // the same heap twice
        if (!HeapLock(heap)) {
            LOG_WARN("heap: a loader heap could not be locked; its strings were not scrubbed");
            continue;
        }
        std::size_t scanned = 0;
        SetLastError(ERROR_SUCCESS);
        PROCESS_HEAP_ENTRY entry{};
        BOOL ok = HeapWalk(heap, &entry);
        if (ok != FALSE) walked = true;
        while (ok != FALSE && scanned < kMaxHeapBytes) {
            if ((entry.wFlags & PROCESS_HEAP_ENTRY_BUSY) != 0 && entry.lpData != nullptr &&
                entry.cbData > 0) {
                const std::size_t room = kMaxHeapBytes - scanned;
                const std::size_t take = (std::min)(static_cast<std::size_t>(entry.cbData), room);
                scrub_heap_block(static_cast<unsigned char*>(entry.lpData), take, words, key,
                                 hits);
                scanned += take;
            }
            ok = HeapWalk(heap, &entry);
        }
        if (GetLastError() == ERROR_NO_MORE_ITEMS) walked = true;
        HeapUnlock(heap);
    }
    g_scrubbed_heap = hits;
    if (!walked) {
        LOG_WARN("heap: the loader's heaps could not be walked; the heap strings were not "
                 "scrubbed");
    }
    return hits;
}

std::size_t scrubbed_heap_count() {
    return g_scrubbed_heap;
}

std::size_t scrubbed_count() {
    return g_scrubbed;
}

std::size_t scrubbed_wide_count() {
    return g_scrubbed_wide;
}

}  // namespace aether
