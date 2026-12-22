#pragma once

#include "common.hpp"
#include "process.hpp"

namespace aether {

// The anti-tamper's integrity check sites found and patched in the client's
// module. The sites are the routines that validate the client's pages and the
// code patches it keeps; a found site is patched with a small bypass so the
// checks do not flag the changes the executor makes: the mapped image's pages,
// the start stub written into the client's module and these patched bytes.
// A scan that cannot run is unknown, and no site found is reported as "no site
// found", not as clear.
struct IntegrityPatch {
    struct Site {
        std::string check;       // the kind of check the placeholder pattern selects
        std::string pattern;     // the placeholder pattern that matched
        std::uintptr_t rva = 0;  // where the check site is in the client's module
        std::uintptr_t address = 0;
        bool patched = false;
        std::string error;                   // why it was not patched
        std::vector<std::uint8_t> original;  // the bytes the bypass replaced
        std::uint32_t protect = 0;            // the page's protection before the write
    };

    bool scanned = false;  // false: the module could not be scanned (not "clear")
    std::string detail;    // why the scan could not run
    std::string module;
    std::uintptr_t module_base = 0;
    std::size_t sites_found = 0;
    std::size_t sites_patched = 0;
    std::uint64_t reapplied = 0;  // how many times the bypass was rewritten
    std::vector<Site> sites;
};

// Finds the anti-tamper's integrity check sites in the client's module - the
// page checks and the code-patch validation routines - by their placeholder
// AOB patterns (like the signatures and markers). A site outside an executable
// region is counted as found but not patched, with `error` saying why.
void find_integrity_sites(const Process& process, std::uintptr_t module_base,
                          std::size_t module_size, const std::string& module_name,
                          IntegrityPatch& out);

// Patches every found site through the injection handle: the site's entry is
// overwritten with the bypass (`xor rax, rax; ret; nop`), its page is made
// writable for the write and its old protection put back. Returns true when at
// least one site was patched; `out.sites_patched` counts them.
bool patch_integrity_sites(HANDLE handle, IntegrityPatch& out);

// Puts the original bytes and protection back at every patched site.
void restore_integrity_sites(HANDLE handle, IntegrityPatch& out);

// Reads every patched site back through `process` (the read session) and
// rewrites the bypass through the injection handle at any site where the
// original bytes are back (the client or its anti-tamper re-validated them):
// the page is made writable for the rewrite and its protection put back.
// Returns how many sites were re-applied; `out.reapplied` counts them.
std::size_t reapply_integrity_sites(const Process& process, HANDLE handle,
                                     IntegrityPatch& out);

// Reads every patched site back through `process` now: returns how many still
// hold the bypass (the caller shows it in the report next to `sites_patched`).
std::size_t integrity_sites_holding(const Process& process, const IntegrityPatch& patch);

// Reads every patched site back through `process`: true when any patched site
// no longer holds the bypass (the original bytes are back, so a re-apply has
// something to rewrite).
bool integrity_any_restored(const Process& process, const IntegrityPatch& patch);

// One line for the --stealth report: how many re-applications ran and whether
// the patched sites still hold the bypass when the report is printed
// (`holding`: how many do), or that no site was patched, or "unknown (...)".
std::string integrity_reapply_summary(const IntegrityPatch& patch, std::size_t holding);

// One line for the --stealth report: how many sites were found and patched, or
// that no site was found, or "unknown (...)" when the module could not be
// scanned.
std::string integrity_summary(const IntegrityPatch& patch);

}  // namespace aether
