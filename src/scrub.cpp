#include "scrub.hpp"

#include "stealth.hpp"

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

}  // namespace

std::string unscrub(std::string_view text) {
    const unsigned char key = runtime_key();
    std::string decoded(text.size(), '\0');
    for (std::size_t i = 0; i < text.size(); ++i) {
        decoded[i] = static_cast<char>(static_cast<unsigned char>(text[i]) ^ key);
    }
    return is_telltale_word(decoded) ? decoded : std::string(text);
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
        DWORD ignored = 0;
        VirtualProtect(base, length, old_protect, &ignored);
    }

    g_scrubbed = scrubbed;
    return scrubbed;
}

std::size_t scrubbed_count() {
    return g_scrubbed;
}

}  // namespace aether
