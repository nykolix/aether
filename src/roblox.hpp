#pragma once

#include "common.hpp"
#include "process.hpp"

namespace aether {

// Layout of one Roblox client version. All instance offsets are relative to an
// instance pointer; `datamodel_global` is an RVA from the module base of a global
// that holds a pointer to the DataModel. These numbers change with every client
// update and have to be refreshed with reverse engineering - see README.
struct Offsets {
    std::ptrdiff_t name = -1;         // MSVC std::string (SSO buffer / pointer, size, capacity)
    std::ptrdiff_t parent = -1;       // pointer to the parent instance
    std::ptrdiff_t children = -1;     // std::vector<Instance*> (begin pointer, then end pointer)
    std::ptrdiff_t class_name = -1;   // const char* to the class name
    std::uintptr_t datamodel_global = 0;

    // Property offsets: each property is one small lazy read. -1 means unknown.
    std::ptrdiff_t position = -1;    // Part.Position (Vector3: three floats)
    std::ptrdiff_t size = -1;        // Part.Size (Vector3: three floats)
    std::ptrdiff_t color = -1;       // Part.Color (Color3: three floats)
    std::ptrdiff_t health = -1;      // Humanoid.Health (one float)
    std::ptrdiff_t max_health = -1;  // Humanoid.MaxHealth (one float)
    std::ptrdiff_t walkspeed = -1;   // Humanoid.WalkSpeed (one float)

    // Anchored and jump controls: one byte (a boolean), one float and one byte.
    std::ptrdiff_t anchored = -1;    // Part.Anchored (one byte)
    std::ptrdiff_t jump_power = -1;  // Humanoid.JumpPower (one float)
    std::ptrdiff_t jump = -1;        // Humanoid.Jump (one byte)

    // Method RVAs from the module base, found by the signature scan (0 when no
    // signature matched): a native call with the instance as its first argument.
    std::uintptr_t destroy = 0;      // the client's Instance:Destroy
    std::uintptr_t take_damage = 0;  // the client's Humanoid:TakeDamage

    bool complete() const {
        return name >= 0 && parent >= 0 && children >= 0 && class_name >= 0 &&
               datamodel_global != 0;
    }
};

bool offsets_for_version(std::string_view version, Offsets& out);

// Parses "name=0x48,parent=0x50,children=0x58,class=0x18,datamodel=0x2F1A4C0".
bool parse_offsets(std::string_view spec, Offsets& out);

// Signature-based offset discovery. Each AOB signature matches an instruction
// that reads a field of the client; the field offset is read out of the matched
// instruction, and the DataModel global is the RVA a rip-relative displacement
// points at. The signatures live in roblox.cpp.
struct Discovery {
    struct Field {
        std::string_view name;
        const char* pattern = nullptr;
        bool matched = false;
        std::uintptr_t hit = 0;   // absolute address of the match
        std::uint64_t value = 0;  // offset or RVA read out of the match
    };

    Offsets offsets{};
    std::vector<Field> fields;
    std::size_t matched = 0;

    bool complete() const { return offsets.complete(); }
};

// Scans the module with the AOB signatures and fills `out`. Returns true when
// every field (all offsets) was found.
bool discover_offsets(const Process& process, std::uintptr_t module_base, std::size_t module_size,
                      Discovery& out);

// --discover: prints each signature, what it matched and the offsets it found.
void print_discovery(const Discovery& discovery, std::uintptr_t module_base);

// Read-only view of the game: the DataModel and the instance tree.
class Game {
public:
    bool attach(const Process& process, std::uintptr_t module_base, const Offsets& offsets,
                std::string& error);

    std::uintptr_t data_model() const { return data_model_; }

    bool name_of(std::uintptr_t instance, std::string& out) const;
    bool class_of(std::uintptr_t instance, std::string& out) const;
    bool parent_of(std::uintptr_t instance, std::uintptr_t& out) const;
    bool children_of(std::uintptr_t instance, std::vector<std::uintptr_t>& out) const;

    // Properties: read lazily, one small read each, through the session.
    bool position_of(std::uintptr_t instance, float out[3]) const;
    bool size_of(std::uintptr_t instance, float out[3]) const;
    bool color_of(std::uintptr_t instance, float out[3]) const;
    bool health_of(std::uintptr_t instance, float& out) const;
    bool max_health_of(std::uintptr_t instance, float& out) const;
    bool walkspeed_of(std::uintptr_t instance, float& out) const;
    bool anchored_of(std::uintptr_t instance, bool& out) const;
    bool jump_power_of(std::uintptr_t instance, float& out) const;
    bool jump_of(std::uintptr_t instance, bool& out) const;

    std::uintptr_t find_first_child(std::uintptr_t instance, std::string_view name,
                                    int max_depth = 1) const;
    std::uintptr_t find_service(std::string_view name) const;
    std::uintptr_t resolve_path(std::string_view path) const;
    bool full_name(std::uintptr_t instance, std::string& out) const;
    bool is_descendant_of(std::uintptr_t instance, std::uintptr_t ancestor) const;

    const Process& process() const { return *process_; }
    // The offsets this game was attached with.
    const Offsets& offsets() const { return offsets_; }
    // The client module's base (the method RVAs are from it).
    std::uintptr_t module_base() const { return module_base_; }

private:
    const Process* process_ = nullptr;
    Offsets offsets_{};
    std::uintptr_t module_base_ = 0;
    std::uintptr_t data_model_ = 0;
};

}  // namespace aether
