#include "integrity.hpp"

#include "log.hpp"
#include "scan.hpp"
#include "syscall.hpp"

namespace aether {
namespace {

// The bypass written at every check site: `xor rax, rax; ret; nop`, so the
// check returns "nothing found". A placeholder like the patterns and offsets:
// adjust it to the result the guard's check reads as "clear".
constexpr std::uint8_t kBypass[] = {0x48, 0x31, 0xC0, 0xC3, 0x90};
constexpr std::size_t kBypassBytes = sizeof(kBypass);

// The anti-tamper's integrity check sites looked for in the client's module:
// the routine that validates the client's pages (the page checks) and the
// routine that validates the code patches it keeps. They are placeholders like
// the markers and the signatures: fill them in from a disassembly of the
// client version being patched.
struct CheckPattern {
    const char* check;
    const char* pattern;
};

constexpr CheckPattern kCheckSites[] = {
    {"page checks", "48 8B 05 ? ? ? ? 48 85 C0 75"},
    {"code patch checks", "CC CC CC CC 48 89 5C 24"},
};

// How many sites of one kind are patched at most.
constexpr std::size_t kSitesPerCheck = 8;

// A code region: committed, readable and executable.
bool executable_region(const Region& region) {
    if (!region.readable) return false;
    const std::uint32_t protect = region.protect & 0xFFu;
    return protect == PAGE_EXECUTE || protect == PAGE_EXECUTE_READ ||
           protect == PAGE_EXECUTE_READWRITE || protect == PAGE_EXECUTE_WRITECOPY;
}

}  // namespace

void find_integrity_sites(const Process& process, std::uintptr_t module_base,
                          std::size_t module_size, const std::string& module_name,
                          IntegrityPatch& out) {
    out = {};
    out.module = module_name;
    out.module_base = module_base;
    if (!process.valid() || module_base == 0 || module_size == 0) {
        out.detail = "the client's module is not known";
        return;
    }

    // The module has to be readable before a matched site means anything: a
    // scan that cannot read it is unknown, not clear.
    std::uint8_t header[2] = {};
    if (!process.read(module_base, header, sizeof(header))) {
        out.detail = "the client's module could not be read";
        return;
    }
    out.scanned = true;

    for (const CheckPattern& check : kCheckSites) {
        if (check.pattern == nullptr) continue;
        Pattern pattern;
        if (!parse_pattern(check.pattern, pattern)) continue;
        const auto hits =
            find_pattern(process, module_base, module_size, pattern, kSitesPerCheck);
        for (const std::uintptr_t hit : hits) {
            // Two sites sharing bytes would overwrite each other's bypass.
            bool overlaps = false;
            for (const IntegrityPatch::Site& site : out.sites) {
                const std::uintptr_t other = module_base + site.rva;
                if (hit >= other && hit < other + kBypassBytes) overlaps = true;
                if (other >= hit && other < hit + kBypassBytes) overlaps = true;
            }
            if (overlaps) continue;

            IntegrityPatch::Site site;
            site.check = check.check;
            site.pattern = check.pattern;
            site.rva = hit - module_base;
            site.address = hit;

            Region region;
            if (!process.region(hit, region)) {
                site.error = "the page could not be queried";
            } else if (!executable_region(region)) {
                site.error = "not in an executable region";
            } else if (region.base + region.size < hit + kBypassBytes) {
                site.error = "too close to the end of the region";
            } else {
                site.original.resize(kBypassBytes);
                if (!process.read(hit, site.original.data(), kBypassBytes)) {
                    site.original.clear();
                    site.error = "the site's bytes could not be read";
                }
            }
            out.sites.push_back(site);
        }
    }
    out.sites_found = out.sites.size();
}

bool patch_integrity_sites(HANDLE handle, IntegrityPatch& out) {
    out.sites_patched = 0;
    if (handle == nullptr) return false;
    for (IntegrityPatch::Site& site : out.sites) {
        if (site.patched || site.original.size() != kBypassBytes) continue;
        std::uintptr_t page = site.address;
        std::size_t page_size = kBypassBytes;
        std::uint32_t old_protect = 0;
        if (sys::protect_virtual_memory(handle, &page, &page_size, PAGE_EXECUTE_READWRITE,
                                         &old_protect) < 0) {
            site.error = "NtProtectVirtualMemory failed";
            continue;
        }
        std::size_t written = 0;
        const auto status =
            sys::write_memory(handle, site.address, kBypass, kBypassBytes, &written);
        std::uintptr_t restore_base = site.address;
        std::size_t restore_size = kBypassBytes;
        std::uint32_t restored = 0;
        if (sys::protect_virtual_memory(handle, &restore_base, &restore_size, old_protect,
                                         &restored) < 0) {
            LOG_WARN("integrity checks: could not put back the protection of a patched site");
        }
        if (status < 0 || written != kBypassBytes) {
            site.error = "NtWriteVirtualMemory failed";
            continue;
        }
        site.error.clear();
        site.protect = old_protect;
        site.patched = true;
        ++out.sites_patched;
    }
    return out.sites_patched > 0;
}

void restore_integrity_sites(HANDLE handle, IntegrityPatch& out) {
    if (handle == nullptr) return;
    for (IntegrityPatch::Site& site : out.sites) {
        if (!site.patched || site.original.size() != kBypassBytes) continue;
        std::uintptr_t page = site.address;
        std::size_t page_size = kBypassBytes;
        std::uint32_t old_protect = 0;
        if (sys::protect_virtual_memory(handle, &page, &page_size, PAGE_EXECUTE_READWRITE,
                                         &old_protect) < 0) {
            LOG_WARN("integrity checks: could not make a patched site writable to restore it");
            continue;
        }
        std::size_t written = 0;
        const auto status =
            sys::write_memory(handle, site.address, site.original.data(), kBypassBytes, &written);
        std::uintptr_t restore_base = site.address;
        std::size_t restore_size = kBypassBytes;
        std::uint32_t restored = 0;
        if (sys::protect_virtual_memory(handle, &restore_base, &restore_size, site.protect,
                                         &restored) < 0) {
            LOG_WARN("integrity checks: could not put back a site's protection");
        }
        if (status < 0 || written != kBypassBytes) {
            LOG_WARN("integrity checks: could not restore a site's bytes");
            continue;
        }
        site.patched = false;
    }
}

// Whether `bytes` are the bypass written at a check site.
bool holds_bypass(const std::uint8_t* bytes) {
    return std::memcmp(bytes, kBypass, kBypassBytes) == 0;
}

std::string integrity_reapply_summary(const IntegrityPatch& patch, std::size_t holding) {
    if (!patch.scanned) {
        const std::string why =
            patch.detail.empty() ? std::string("the client's module could not be scanned")
                                  : patch.detail;
        return "unknown (" + why + ")";
    }
    if (patch.sites_patched == 0) {
        return "not run (no check site was patched, so there is no bypass to re-apply)";
    }
    char text[160];
    std::snprintf(text, sizeof(text),
                   "%llu re-application(s) of the bypass; at the report %zu of %zu patched "
                   "site(s) still hold it",
                   static_cast<unsigned long long>(patch.reapplied), holding,
                   patch.sites_patched);
    return text;
}

std::size_t reapply_integrity_sites(const Process& process, HANDLE handle,
                                     IntegrityPatch& out) {
    if (handle == nullptr) return 0;
    std::size_t count = 0;
    for (IntegrityPatch::Site& site : out.sites) {
        if (!site.patched || site.original.size() != kBypassBytes || site.address == 0) continue;
        std::uint8_t bytes[kBypassBytes] = {};
        if (!process.read(site.address, bytes, kBypassBytes)) continue;
        if (holds_bypass(bytes)) continue;  // the site still holds the bypass

        // The original bytes are back (the client or its anti-tamper
        // re-validated them): rewrite the bypass.
        std::uintptr_t page = site.address;
        std::size_t page_size = kBypassBytes;
        std::uint32_t old_protect = 0;
        if (sys::protect_virtual_memory(handle, &page, &page_size, PAGE_EXECUTE_READWRITE,
                                         &old_protect) < 0) {
            continue;
        }
        std::size_t written = 0;
        const auto status =
            sys::write_memory(handle, site.address, kBypass, kBypassBytes, &written);
        std::uintptr_t restore_base = site.address;
        std::size_t restore_size = kBypassBytes;
        std::uint32_t restored = 0;
        if (sys::protect_virtual_memory(handle, &restore_base, &restore_size, old_protect,
                                         &restored) < 0) {
            LOG_WARN("integrity checks: could not put back the protection after re-applying the "
                     "bypass");
        }
        if (status < 0 || written != kBypassBytes) continue;
        ++count;
        ++out.reapplied;
    }
    return count;
}

std::size_t integrity_sites_holding(const Process& process, const IntegrityPatch& patch) {
    std::size_t holding = 0;
    for (const IntegrityPatch::Site& site : patch.sites) {
        if (!site.patched || site.address == 0) continue;
        std::uint8_t bytes[kBypassBytes] = {};
        if (process.read(site.address, bytes, kBypassBytes) && holds_bypass(bytes)) ++holding;
    }
    return holding;
}

bool integrity_any_restored(const Process& process, const IntegrityPatch& patch) {
    for (const IntegrityPatch::Site& site : patch.sites) {
        if (!site.patched || site.address == 0) continue;
        std::uint8_t bytes[kBypassBytes] = {};
        if (!process.read(site.address, bytes, kBypassBytes)) continue;
        if (!holds_bypass(bytes)) return true;
    }
    return false;
}

std::string integrity_summary(const IntegrityPatch& patch) {
    if (!patch.scanned) {
        const std::string why = patch.detail.empty()
                                    ? std::string("the client's module could not be scanned")
                                    : patch.detail;
        return "unknown (" + why + ")";
    }
    const std::string module =
        patch.module.empty() ? std::string("the client's module") : patch.module;
    if (patch.sites_found == 0) {
        return "no check site found in " + module +
               " (nothing patched; the checks may still flag the executor's changes)";
    }

    std::string text = std::to_string(patch.sites_found) + " site(s) found, " +
                       std::to_string(patch.sites_patched) +
                       " patched for the mapped image, the client-module stub and the patched "
                       "bytes: ";
    for (std::size_t i = 0; i < patch.sites.size(); ++i) {
        const IntegrityPatch::Site& site = patch.sites[i];
        if (i > 0) text += "; ";
        char rva[48];
        std::snprintf(rva, sizeof(rva), " at rva 0x%llX", static_cast<unsigned long long>(site.rva));
        text += site.check + rva;
        if (site.patched) {
            text += " (patched)";
        } else if (!site.error.empty()) {
            text += " (not patched: " + site.error + ")";
        } else {
            text += " (not patched)";
        }
    }
    return text;
}

}  // namespace aether
