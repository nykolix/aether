#include "roblox.hpp"

#include "log.hpp"
#include "scan.hpp"
#include "stealth.hpp"

namespace aether {
namespace {

// MSVC x64 std::string: union { char buffer[16]; char* pointer; }, then size and
// capacity. Short names (<= 15 bytes) live in the inline buffer.
struct MsvcStringHeader {
    char inline_buffer[16];
    std::size_t size;
    std::size_t capacity;
};

struct OffsetEntry {
    std::string_view version;
    Offsets offsets;
};

// Placeholders. Fill these in for each client version, or pass --offsets.
constexpr OffsetEntry kVersions[] = {
    {"0.640.0.6400123", {0x48, 0x50, 0x58, 0x18, 0x2F1A4C0}},
};

struct SignatureSpec {
    std::string_view field;
    const char* pattern;
    std::size_t value_at;  // where the value sits inside a match
    std::size_t size;      // 1 (disp8) or 4 (disp32)
    bool rip_relative;     // the value is a rip-relative displacement (a global)
};

// AOB signatures that yield the offsets. They are placeholders like the table:
// each matches an instruction that reads the field, and the field offset is the
// displacement inside the matched instruction. Fill them in from a disassembly
// of the client.
constexpr SignatureSpec kSignatures[] = {
    // DataModel global: mov rax, [rip+disp32]; test rax, rax; jnz
    {"datamodel", "48 8B 05 ? ? ? ? 48 85 C0 75", 3, 4, true},
    // Instance::Name: mov rax, [rcx+disp32]; test rax, rax; jz
    {"name", "48 8B 81 ? ? ? ? 48 85 C0 74", 3, 4, false},
    // Instance::Parent: mov rax, [rcx+disp32]; test rax, rax; jnz
    {"parent", "48 8B 81 ? ? ? ? 48 85 C0 75", 3, 4, false},
    // Instance::Children: mov rax, [rcx+disp32]; test rdx, rdx; jz
    {"children", "48 8B 81 ? ? ? ? 48 85 D2 74", 3, 4, false},
    // Instance::ClassName: mov rax, [rcx+disp32]; test rax, rax; ...
    {"class", "48 8B 81 ? ? ? ? 48 85 C0 48", 3, 4, false},
    // Part.Position: movss xmm0, [rcx+disp32]; ...
    {"position", "F3 0F 10 81 ? ? ? ? 0F 57 C0", 4, 4, false},
    // Part.Size: movss xmm0, [rcx+disp32]; ...
    {"size", "F3 0F 10 81 ? ? ? ? 66 0F EF", 4, 4, false},
    // Part.Color: movss xmm0, [rcx+disp32]; ...
    {"color", "F3 0F 10 81 ? ? ? ? 0F 2E 00", 4, 4, false},
    // Humanoid.Health: movss xmm0, [rcx+disp32]; ...
    {"health", "F3 0F 10 81 ? ? ? ? F3 0F 5A", 4, 4, false},
    // Humanoid.MaxHealth: movss xmm0, [rcx+disp32]; ...
    {"maxhealth", "F3 0F 10 81 ? ? ? ? F3 0F 5E", 4, 4, false},
    // Humanoid.WalkSpeed: movss xmm0, [rcx+disp32]; ...
    {"walkspeed", "F3 0F 10 81 ? ? ? ? F3 0F 59", 4, 4, false},
    // Instance:Destroy: call rel32 to the client's method (placeholders; the
    // displacement sits at the end, so the match's end is the call's end).
    {"destroy", "48 8B C8 E8 ? ? ? ?", 4, 4, true},
    // Humanoid.TakeDamage: call rel32 to the client's method (placeholders).
    {"take_damage", "F3 0F 10 4C 24 E8 ? ? ? ?", 6, 4, true},
    // Part.Anchored (one byte): movzx eax, byte ptr [rcx+disp32]; test al, al.
    {"anchored", "0F B6 81 ? ? ? ? 84 C0", 3, 1, false},
    // Humanoid.JumpPower: movss xmm0, [rcx+disp32]; comiss xmm0, xmm1.
    {"jumppower", "F3 0F 10 81 ? ? ? ? 0F 2F C1", 4, 4, false},
    // Humanoid.Jump (one byte): movzx eax, byte ptr [rcx+disp32]; movzx eax, al.
    {"jump", "0F B6 81 ? ? ? ? 0F B6 C0", 3, 1, false},
};

}  // namespace

bool offsets_for_version(std::string_view version, Offsets& out) {
    for (const auto& entry : kVersions) {
        if (entry.version == version) {
            out = entry.offsets;
            return out.complete();
        }
    }
    return false;
}

bool parse_offsets(std::string_view spec, Offsets& out) {
    out = {};
    std::size_t index = 0;
    while (index <= spec.size()) {
        const std::size_t comma = spec.find(',', index);
        const std::string_view part =
            spec.substr(index, comma == std::string_view::npos ? std::string_view::npos
                                                               : comma - index);
        const std::size_t equals = part.find('=');
        if (equals == std::string_view::npos) return false;
        const std::string_view key = part.substr(0, equals);
        const std::string_view value = part.substr(equals + 1);
        if (value.empty()) return false;

        const std::string text(value);
        char* end_of_number = nullptr;
        const std::uintptr_t number = std::strtoull(text.c_str(), &end_of_number, 0);
        if (end_of_number == text.c_str()) return false;

        if (key == "name") out.name = static_cast<std::ptrdiff_t>(number);
        else if (key == "parent") out.parent = static_cast<std::ptrdiff_t>(number);
        else if (key == "children") out.children = static_cast<std::ptrdiff_t>(number);
        else if (key == "class" || key == "class_name" || key == "classname")
            out.class_name = static_cast<std::ptrdiff_t>(number);
        else if (key == "datamodel" || key == "datamodel_global" || key == "dm")
            out.datamodel_global = number;
        else if (key == "position") out.position = static_cast<std::ptrdiff_t>(number);
        else if (key == "size") out.size = static_cast<std::ptrdiff_t>(number);
        else if (key == "color") out.color = static_cast<std::ptrdiff_t>(number);
        else if (key == "health") out.health = static_cast<std::ptrdiff_t>(number);
        else if (key == "maxhealth" || key == "max_health")
            out.max_health = static_cast<std::ptrdiff_t>(number);
        else if (key == "walkspeed" || key == "walk_speed")
            out.walkspeed = static_cast<std::ptrdiff_t>(number);
        else if (key == "anchored") out.anchored = static_cast<std::ptrdiff_t>(number);
        else if (key == "jumppower" || key == "jump_power")
            out.jump_power = static_cast<std::ptrdiff_t>(number);
        else if (key == "jump") out.jump = static_cast<std::ptrdiff_t>(number);
        else if (key == "destroy") out.destroy = number;
        else if (key == "take_damage" || key == "takedamage") out.take_damage = number;
        else return false;

        if (comma == std::string_view::npos) break;
        index = comma + 1;
    }
    return out.complete();
}

bool discover_offsets(const Process& process, std::uintptr_t module_base, std::size_t module_size,
                      Discovery& out) {
    out = {};
    if (!process.valid() || module_base == 0 || module_size == 0) return false;

    for (const auto& spec : kSignatures) {
        Discovery::Field field;
        field.name = spec.field;
        field.pattern = spec.pattern;

        Pattern pattern;
        if (!parse_pattern(spec.pattern, pattern) || spec.size == 0 || spec.size > 8 ||
            spec.value_at + spec.size > pattern.size()) {
            out.fields.push_back(field);
            continue;
        }

        const auto hits = find_pattern(process, module_base, module_size, pattern, 1);
        if (hits.empty()) {
            out.fields.push_back(field);
            continue;
        }

        // The value sits in the wildcard bytes of the match: read them out.
        const std::uintptr_t hit = hits[0];
        std::uint8_t bytes[8] = {};
        if (!process.read(hit + spec.value_at, bytes, spec.size)) {
            out.fields.push_back(field);
            continue;
        }
        std::uint64_t value = 0;
        for (std::size_t i = 0; i < spec.size; ++i) {
            value |= static_cast<std::uint64_t>(bytes[i]) << (8 * i);
        }

        std::uint64_t stored = value;
        if (spec.rip_relative) {
            // A displacement from the end of the instruction: the RVA of a
            // global in the module.
            const std::int64_t displacement = static_cast<std::int32_t>(value);
            const std::int64_t target =
                static_cast<std::int64_t>(hit + pattern.size()) + displacement;
            if (target <= static_cast<std::int64_t>(module_base) ||
                static_cast<std::uintptr_t>(target) - module_base >= module_size) {
                out.fields.push_back(field);
                continue;
            }
            stored = static_cast<std::uintptr_t>(target) - module_base;
        }

        field.matched = true;
        field.hit = hit;
        field.value = stored;

        if (spec.field == "datamodel") {
            out.offsets.datamodel_global = static_cast<std::uintptr_t>(stored);
        } else if (spec.field == "name") {
            out.offsets.name = static_cast<std::ptrdiff_t>(stored);
        } else if (spec.field == "parent") {
            out.offsets.parent = static_cast<std::ptrdiff_t>(stored);
        } else if (spec.field == "children") {
            out.offsets.children = static_cast<std::ptrdiff_t>(stored);
        } else if (spec.field == "class") {
            out.offsets.class_name = static_cast<std::ptrdiff_t>(stored);
        } else if (spec.field == "position") {
            out.offsets.position = static_cast<std::ptrdiff_t>(stored);
        } else if (spec.field == "size") {
            out.offsets.size = static_cast<std::ptrdiff_t>(stored);
        } else if (spec.field == "color") {
            out.offsets.color = static_cast<std::ptrdiff_t>(stored);
        } else if (spec.field == "health") {
            out.offsets.health = static_cast<std::ptrdiff_t>(stored);
        } else if (spec.field == "maxhealth") {
            out.offsets.max_health = static_cast<std::ptrdiff_t>(stored);
        } else if (spec.field == "walkspeed") {
            out.offsets.walkspeed = static_cast<std::ptrdiff_t>(stored);
        } else if (spec.field == "anchored") {
            out.offsets.anchored = static_cast<std::ptrdiff_t>(stored);
        } else if (spec.field == "jumppower") {
            out.offsets.jump_power = static_cast<std::ptrdiff_t>(stored);
        } else if (spec.field == "jump") {
            out.offsets.jump = static_cast<std::ptrdiff_t>(stored);
        } else if (spec.field == "destroy") {
            out.offsets.destroy = static_cast<std::uintptr_t>(stored);
        } else if (spec.field == "take_damage") {
            out.offsets.take_damage = static_cast<std::uintptr_t>(stored);
        } else {
            field.matched = false;
            out.fields.push_back(field);
            continue;
        }
        ++out.matched;
        out.fields.push_back(field);
    }
    return out.offsets.complete();
}

namespace {

std::string offset_text(std::ptrdiff_t value) {
    if (value < 0) return "?";
    char buffer[32];
    std::snprintf(buffer, sizeof(buffer), "0x%llX", static_cast<unsigned long long>(value));
    return buffer;
}

std::string rva_text(std::uintptr_t value) {
    if (value == 0) return "?";
    char buffer[32];
    std::snprintf(buffer, sizeof(buffer), "0x%llX", static_cast<unsigned long long>(value));
    return buffer;
}

}  // namespace

void print_discovery(const Discovery& discovery, std::uintptr_t module_base) {
    LOG_INFO("signature scan: %zu of %zu fields matched", discovery.matched,
             discovery.fields.size());
    for (const auto& field : discovery.fields) {
        if (field.matched) {
            std::printf("  %.*s  rva 0x%llX  value 0x%llX  \"%s\"\n",
                        static_cast<int>(field.name.size()), field.name.data(),
                        static_cast<unsigned long long>(field.hit - module_base),
                        static_cast<unsigned long long>(field.value), field.pattern);
        } else {
            std::printf("  %.*s  no match  \"%s\"\n", static_cast<int>(field.name.size()),
                        field.name.data(), field.pattern);
        }
    }
    std::printf("  offsets  name=%s parent=%s children=%s class=%s datamodel=%s "
                "position=%s size=%s color=%s health=%s maxhealth=%s walkspeed=%s "
                "anchored=%s jumppower=%s jump=%s destroy=%s take_damage=%s\n",
                offset_text(discovery.offsets.name).c_str(),
                offset_text(discovery.offsets.parent).c_str(),
                offset_text(discovery.offsets.children).c_str(),
                offset_text(discovery.offsets.class_name).c_str(),
                rva_text(discovery.offsets.datamodel_global).c_str(),
                offset_text(discovery.offsets.position).c_str(),
                offset_text(discovery.offsets.size).c_str(),
                offset_text(discovery.offsets.color).c_str(),
                offset_text(discovery.offsets.health).c_str(),
                offset_text(discovery.offsets.max_health).c_str(),
                offset_text(discovery.offsets.walkspeed).c_str(),
                offset_text(discovery.offsets.anchored).c_str(),
                offset_text(discovery.offsets.jump_power).c_str(),
                offset_text(discovery.offsets.jump).c_str(),
                rva_text(discovery.offsets.destroy).c_str(),
                rva_text(discovery.offsets.take_damage).c_str());
    std::fflush(stdout);
}

bool Game::attach(const Process& process, std::uintptr_t module_base, const Offsets& offsets,
                  std::string& error) {
    if (!offsets.complete()) {
        error = "incomplete offsets";
        return false;
    }
    process_ = &process;
    offsets_ = offsets;
    module_base_ = module_base;
    data_model_ = 0;

    std::uintptr_t data_model = 0;
    if (!process.read(module_base + offsets.datamodel_global, data_model) || data_model == 0) {
        error = "could not read a DataModel pointer at the expected address "
                "(are these offsets for this client version?)";
        return false;
    }
    data_model_ = data_model;
    std::string class_name;
    if (!class_of(data_model_, class_name) || class_name != "DataModel") {
        data_model_ = 0;
        error = "the pointer did not lead to a DataModel";
        return false;
    }
    return true;
}

bool Game::name_of(std::uintptr_t instance, std::string& out) const {
    if (!process_ || !instance) return false;
    MsvcStringHeader header{};
    if (!process_->read(instance + offsets_.name, header)) return false;
    if (header.size > 0x1000) return false;
    out.clear();
    if (header.size == 0) return true;
    if (header.capacity < sizeof(header.inline_buffer)) {
        out.assign(header.inline_buffer, header.size);
        return true;
    }
    std::uintptr_t data = 0;
    if (!process_->read(instance + offsets_.name, data) || !data) return false;
    out.resize(header.size);
    return process_->read(data, out.data(), out.size());
}

bool Game::class_of(std::uintptr_t instance, std::string& out) const {
    if (!process_ || !instance) return false;
    std::uintptr_t pointer = 0;
    if (!process_->read(instance + offsets_.class_name, pointer) || pointer == 0) return false;
    return process_->read_c_string(pointer, out);
}

bool Game::parent_of(std::uintptr_t instance, std::uintptr_t& out) const {
    out = 0;
    if (!process_ || !instance) return false;
    return process_->read(instance + offsets_.parent, out);
}

bool Game::children_of(std::uintptr_t instance, std::vector<std::uintptr_t>& out) const {
    out.clear();
    if (!process_ || !instance) return false;
    std::uintptr_t range[2] = {};
    if (!process_->read(instance + offsets_.children, range)) return false;
    if (range[0] == 0 || range[1] <= range[0]) return true;
    const std::size_t count = (range[1] - range[0]) / sizeof(std::uintptr_t);
    if (count > 0x10000) return false;

    // The child pointers are independent of each other: read them one at a
    // time in a random order instead of one linear sweep.
    std::vector<std::size_t> order(count);
    for (std::size_t i = 0; i < count; ++i) order[i] = i;
    for (std::size_t i = count; i > 1; --i) {
        const std::size_t j = stealth::random_between(0, static_cast<std::uint32_t>(i));
        std::swap(order[i - 1], order[j]);
    }

    // On a burst that reads backward, the list is walked from its last entry
    // toward its first (the random order in reverse), so the access order is
    // not always ascending either way.
    const bool backward = process_->burst_is_backward();

    out.resize(count);
    for (std::size_t step = 0; step < count; ++step) {
        const std::size_t index = backward ? order[count - 1 - step] : order[step];
        std::uintptr_t child = 0;
        if (!process_->read(range[0] + index * sizeof(std::uintptr_t), child)) {
            out.clear();
            return false;
        }
        out[index] = child;
    }
    return true;
}

bool Game::position_of(std::uintptr_t instance, float out[3]) const {
    if (!process_ || !instance || offsets_.position < 0) return false;
    return process_->read(instance + static_cast<std::uintptr_t>(offsets_.position), out,
                          3 * sizeof(float));
}

bool Game::size_of(std::uintptr_t instance, float out[3]) const {
    if (!process_ || !instance || offsets_.size < 0) return false;
    return process_->read(instance + static_cast<std::uintptr_t>(offsets_.size), out,
                          3 * sizeof(float));
}

bool Game::color_of(std::uintptr_t instance, float out[3]) const {
    if (!process_ || !instance || offsets_.color < 0) return false;
    return process_->read(instance + static_cast<std::uintptr_t>(offsets_.color), out,
                          3 * sizeof(float));
}

bool Game::health_of(std::uintptr_t instance, float& out) const {
    if (!process_ || !instance || offsets_.health < 0) return false;
    return process_->read(instance + static_cast<std::uintptr_t>(offsets_.health), out);
}

bool Game::max_health_of(std::uintptr_t instance, float& out) const {
    if (!process_ || !instance || offsets_.max_health < 0) return false;
    return process_->read(instance + static_cast<std::uintptr_t>(offsets_.max_health), out);
}

bool Game::walkspeed_of(std::uintptr_t instance, float& out) const {
    if (!process_ || !instance || offsets_.walkspeed < 0) return false;
    return process_->read(instance + static_cast<std::uintptr_t>(offsets_.walkspeed), out);
}

bool Game::anchored_of(std::uintptr_t instance, bool& out) const {
    if (!process_ || !instance || offsets_.anchored < 0) return false;
    std::uint8_t value = 0;
    if (!process_->read(instance + static_cast<std::uintptr_t>(offsets_.anchored), value)) {
        return false;
    }
    out = value != 0;
    return true;
}

bool Game::jump_power_of(std::uintptr_t instance, float& out) const {
    if (!process_ || !instance || offsets_.jump_power < 0) return false;
    return process_->read(instance + static_cast<std::uintptr_t>(offsets_.jump_power), out);
}

bool Game::jump_of(std::uintptr_t instance, bool& out) const {
    if (!process_ || !instance || offsets_.jump < 0) return false;
    std::uint8_t value = 0;
    if (!process_->read(instance + static_cast<std::uintptr_t>(offsets_.jump), value)) return false;
    out = value != 0;
    return true;
}

std::uintptr_t Game::find_first_child(std::uintptr_t instance, std::string_view name,
                                      int max_depth) const {
    struct Node {
        std::uintptr_t address;
        int depth;
    };
    std::vector<Node> frontier{{instance, 0}};
    while (!frontier.empty()) {
        std::vector<Node> next;
        for (const auto& node : frontier) {
            std::vector<std::uintptr_t> children;
            if (!children_of(node.address, children)) continue;
            for (const std::uintptr_t child : children) {
                std::string child_name;
                if (name_of(child, child_name) && child_name == name) return child;
                if (node.depth + 1 < max_depth) next.push_back({child, node.depth + 1});
            }
        }
        if (next.size() > 4096) break;  // safety valve for a bogus tree
        frontier.swap(next);
    }
    return 0;
}

std::uintptr_t Game::find_service(std::string_view name) const {
    if (!data_model_) return 0;
    return find_first_child(data_model_, name, 1);
}

std::uintptr_t Game::resolve_path(std::string_view path) const {
    if (!data_model_) return 0;
    std::uintptr_t current = data_model_;
    std::size_t start = 0;
    while (start <= path.size()) {
        const std::size_t dot = path.find('.', start);
        const std::string_view part =
            path.substr(start, dot == std::string_view::npos ? std::string_view::npos : dot - start);
        if (!part.empty()) {
            std::uintptr_t next = 0;
            std::vector<std::uintptr_t> children;
            if (!children_of(current, children)) return 0;
            for (const std::uintptr_t child : children) {
                std::string child_name;
                if (name_of(child, child_name) && child_name == part) {
                    next = child;
                    break;
                }
            }
            if (!next) return 0;
            current = next;
        }
        if (dot == std::string_view::npos) break;
        start = dot + 1;
    }
    return current;
}

bool Game::full_name(std::uintptr_t instance, std::string& out) const {
    std::vector<std::string> parts;
    std::uintptr_t current = instance;
    for (int depth = 0; depth < 64 && current != 0; ++depth) {
        if (current == data_model_) {
            parts.emplace_back("game");
            break;
        }
        std::string name;
        if (!name_of(current, name)) break;
        parts.push_back(name);
        std::uintptr_t parent = 0;
        if (!parent_of(current, parent) || parent == 0) break;
        current = parent;
    }
    if (parts.empty()) return false;
    out.clear();
    for (std::size_t i = parts.size(); i-- > 0;) {
        if (!out.empty()) out += '.';
        out += parts[i];
    }
    return true;
}

bool Game::is_descendant_of(std::uintptr_t instance, std::uintptr_t ancestor) const {
    if (!instance || !ancestor) return false;
    std::uintptr_t current = instance;
    for (int depth = 0; depth < 64 && current != 0; ++depth) {
        if (current == ancestor) return true;
        std::uintptr_t parent = 0;
        if (!parent_of(current, parent) || parent == 0) return false;
        current = parent;
    }
    return false;
}

}  // namespace aether
