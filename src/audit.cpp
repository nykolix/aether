#include "audit.hpp"

#include <filesystem>

#include "log.hpp"
#include "profile.hpp"
#include "reexec.hpp"
#include "scrub.hpp"
#include "syscall.hpp"

namespace aether {
namespace {

std::string with_detail(const std::string& detail) {
    return detail.empty() ? std::string("no detail") : detail;
}

bool starts_with_ci(const std::wstring& text, const std::wstring& prefix) {
    if (text.size() < prefix.size()) return false;
    for (std::size_t i = 0; i < prefix.size(); ++i) {
        wchar_t a = text[i];
        wchar_t b = prefix[i];
        if (a >= L'A' && a <= L'Z') a = static_cast<wchar_t>(a - L'A' + L'a');
        if (b >= L'A' && b <= L'Z') b = static_cast<wchar_t>(b - L'A' + L'a');
        if (a != b) return false;
    }
    return true;
}

// Open handles to the client that Aether's own pid holds.
std::string audit_handles(const HandleCheck& check) {
    if (!check.known) {
        return "unknown (the handle enumeration could not run: " + with_detail(check.detail) + ")";
    }
    if (check.client_handles.empty()) {
        return std::string("clear (no handle to the client in the loader's pid") +
               (check.between_bursts ? ", between bursts" : "") +
               ": a handle-enumeration scan finds none)";
    }
    std::string text = "visible (" + std::to_string(check.client_handles.size()) +
                       " handle(s) to the client in the loader's pid:";
    for (const HandleCheck::ClientHandle& handle : check.client_handles) {
        char part[96];
        std::snprintf(part, sizeof(part), " 0x%llX access 0x%X%s",
                      static_cast<unsigned long long>(handle.handle), handle.access,
                      handle.open_between_bursts ? " (open between bursts)" : " (open now)");
        text += part;
    }
    text += ")";
    return text;
}

// The mapped executor image: its private executable pages and its PE header.
std::string audit_image(const AuditFacts& facts) {
    if (facts.image_base == 0 || facts.image_size == 0) {
        return "clear (no executor image was mapped: no private executable pages and no PE "
               "header)";
    }
    const std::string name = facts.image_path.empty() ? "unknown" : facts.image_path;
    char text[768];
    if (facts.headers_zeroed) {
        std::snprintf(text, sizeof(text),
                      "visible (\"%s\" at 0x%llX, 0x%llX bytes: %zu private executable "
                      "page(s), the PE header (first page) zeroed after the thread started)",
                      name.c_str(), static_cast<unsigned long long>(facts.image_base),
                      static_cast<unsigned long long>(facts.image_size),
                      facts.executable_pages);
    } else {
        std::snprintf(text, sizeof(text),
                      "visible (\"%s\" at 0x%llX, 0x%llX bytes: %zu private executable "
                      "page(s), the PE header present (not zeroed%s%s))",
                      name.c_str(), static_cast<unsigned long long>(facts.image_base),
                      static_cast<unsigned long long>(facts.image_size),
                      facts.executable_pages,
                      facts.headers_zero_error.empty() ? "" : ": ",
                      facts.headers_zero_error.empty() ? ""
                                                       : facts.headers_zero_error.c_str());
    }
    return text;
}

// The patched anti-tamper check sites and the page protection changes.
std::string audit_integrity(const AuditFacts& facts) {
    const std::uint32_t changes = sys::protection_changes();
    const bool mapped = facts.image_base != 0;
    char text[768];
    if (!mapped && facts.integrity_sites_patched == 0 && changes == 0) {
        return "clear (no check site was patched and no page protection was changed)";
    }
    if (mapped && !facts.integrity_scanned) {
        std::snprintf(text, sizeof(text),
                      "unknown (the anti-tamper's check sites could not be scanned: %s; %u "
                      "page protection change(s) were made: the mapped image's sections and "
                      "the stub page)",
                      with_detail(facts.integrity_detail).c_str(), changes);
        return text;
    }
    if (facts.integrity_sites_patched == 0) {
        std::snprintf(text, sizeof(text),
                      "visible (no check site was patched%s; %u page protection change(s): "
                      "the mapped image's sections and the stub page)",
                      mapped ? ", so the mapped image, the stub and any patched bytes are not "
                               "covered"
                             : "",
                      changes);
        return text;
    }
    std::snprintf(text, sizeof(text),
                  "visible (%zu site(s) found, %zu patched, %zu still holding the bypass, "
                  "%llu re-applied; %u page protection change(s): the image's sections, the "
                  "stub page and the patched sites)",
                  facts.integrity_sites_found, facts.integrity_sites_patched,
                  facts.integrity_holding,
                  static_cast<unsigned long long>(facts.integrity_reapplied), changes);
    return text;
}

// The telltale strings in the loader's image, file and heap.
std::string audit_strings(const SelfCheck& check) {
    if (!check.known) {
        return "unknown (the self-check could not run: " + with_detail(check.detail) + ")";
    }
    std::size_t in_image = 0;
    std::size_t in_file = 0;
    std::size_t in_heap = 0;
    for (const SelfCheck::StringHit& hit : check.string_hits) {
        if (hit.where == "image") ++in_image;
        else if (hit.where == "file") ++in_file;
        else ++in_heap;
    }
    if (!check.string_hits.empty()) {
        return "visible (" + std::to_string(check.string_hits.size()) +
               " telltale string hit(s): image " + std::to_string(in_image) + ", file " +
               std::to_string(in_file) + ", heap " + std::to_string(in_heap) + ")";
    }
    if (!check.file_scanned || !check.heap_scanned) {
        std::string text = "unknown (no hit in the parts scanned, but";
        bool first = true;
        if (!check.file_scanned) {
            text += " the executable file could not be scanned: " + with_detail(check.file_detail);
            first = false;
        }
        if (!check.heap_scanned) {
            if (!first) text += ";";
            text += " the heap could not be scanned: " + with_detail(check.heap_detail);
        }
        text += ")";
        return text;
    }
    return "clear (no telltale strings in the loader's image, file or heap)";
}

// The executor's thread: its start address and its name.
std::string audit_thread(const AuditFacts& facts) {
    if (facts.thread_start == 0) {
        return "clear (no executor thread was started: the loader stayed external or the "
               "injection failed before the thread)";
    }
    const std::string name =
        facts.thread_name.empty()
            ? std::string("not set (the executor could not name its thread)")
            : "\"" + facts.thread_name + "\"";
    char text[768];
    if (facts.thread_in_module) {
        std::snprintf(text, sizeof(text),
                      "visible (started at 0x%llX inside the client's module (%s); thread name "
                      "%s)",
                      static_cast<unsigned long long>(facts.thread_start),
                      facts.thread_module.empty() ? "name unknown" : facts.thread_module.c_str(),
                      name.c_str());
    } else {
        std::snprintf(text, sizeof(text),
                      "visible (started at 0x%llX outside the client's modules; thread name "
                      "%s)",
                      static_cast<unsigned long long>(facts.thread_start), name.c_str());
    }
    return text;
}

// The temp copy: the file the loader runs from, and whether it is a neutral
// copy in the temp folder.
std::string audit_copy() {
    const std::wstring running = running_file();
    if (running.empty()) {
        return "unknown (the loader's own file name could not be read)";
    }
    const std::string path = wide_to_utf8(running);
    if (is_telltale_file_name(running)) {
        return "visible (running from \"" + path + "\": the file name says what the loader "
               "is; no neutral copy was made)";
    }
    wchar_t temp[1024] = {};
    const DWORD length = GetTempPathW(static_cast<DWORD>(sizeof(temp) / sizeof(temp[0])), temp);
    if (length == 0 || length >= sizeof(temp) / sizeof(temp[0])) {
        return "unknown (running from \"" + path + "\", but the temp folder's path could not "
               "be read to tell whether it is a temp copy)";
    }
    const std::wstring folder(temp, length);
    if (starts_with_ci(running, folder)) {
        return "visible (the neutral-named copy \"" + path + "\" is in the temp folder: the "
               "copy stays on disk)";
    }
    return "clear (no temp copy: running from \"" + path + "\", whose file name is neutral)";
}

// The offsets profile file on disk.
std::string audit_profile(const AuditFacts& facts) {
    std::error_code error;
    const bool runtime_exists =
        std::filesystem::exists(std::filesystem::path(kDefaultProfile), error) && !error;
    error.clear();
    // The legacy name is a scrubbed wide literal (see scrub.cpp).
    const bool legacy_exists =
        std::filesystem::exists(std::filesystem::path(unscrub_wide(kLegacyProfile)), error) &&
        !error;
    if (facts.profile_loaded) {
        const std::string path = facts.profile_path.empty() ? "unknown" : facts.profile_path;
        std::string text = "visible (the profile file \"" + path + "\" was loaded";
        if (facts.profile_legacy) text += ", the legacy aether.offsets";
        text += " and supplied the offsets)";
        return text;
    }
    std::string files;
    if (runtime_exists) files += "runtime.offsets";
    if (legacy_exists) {
        if (!files.empty()) files += " and ";
        files += "aether.offsets";
    }
    if (!files.empty()) {
        return "visible (no profile was loaded, but a profile file is on disk: " + files + ")";
    }
    return "clear (no profile file was loaded and no runtime.offsets or aether.offsets is in "
           "the working directory)";
}

// The kernel helper driver's device and service.
std::string audit_driver(bool driver_active, std::string_view driver_fallback) {
    if (driver_active) {
        return "visible (the kernel helper driver read and wrote the client: device "
               "\\\\.\\RuntimeBrokerHelper, service RuntimeBrokerHelper; the service key is "
               "removed when the driver is unloaded)";
    }
    if (!driver_fallback.empty()) {
        return "unknown (--driver was given but the driver could not be used: " +
               std::string(driver_fallback) +
               "; whether its device and service were created is not known)";
    }
    return "clear (no kernel helper driver was used: no device and no service)";
}

}  // namespace

void print_audit(const AuditFacts& facts, const HandleCheck& handles,
                 const SelfCheck& self_check, bool driver_active,
                 std::string_view driver_fallback) {
    report_print("audit checklist\n");
    report_print("  open handles          : %s\n", audit_handles(handles).c_str());
    report_print("  mapped image          : %s\n", audit_image(facts).c_str());
    report_print("  check sites           : %s\n", audit_integrity(facts).c_str());
    report_print("  telltale strings      : %s\n", audit_strings(self_check).c_str());
    report_print("  executor thread       : %s\n", audit_thread(facts).c_str());
    report_print("  temp copy             : %s\n", audit_copy().c_str());
    report_print("  profile file          : %s\n", audit_profile(facts).c_str());
    report_print("  driver                : %s\n",
                 audit_driver(driver_active, driver_fallback).c_str());
}

}  // namespace aether
