// The in-client executor image: built as aether-exec.dll and manual-mapped into
// the client by Aether (src/payload.cpp). It carries the Luau VM plus a small
// bootstrap: it starts one Luau state (kept between scripts), runs each script
// Aether writes into the shared mailbox (by request id) in a coroutine so
// task.wait yields, and writes the prints or the error back with the same id.
//
// The Lua API inside the client is the write side: instance proxies hold an
// instance address in the client and read and write its fields straight out of
// the client's own memory, from this thread inside the client (never through
// Aether's external handle). Setting Part.Position, Part.Size, Part.Color or
// Humanoid.WalkSpeed and Instance.new are the writes; each one is counted in
// the mailbox's `writes`, and the thread's id is written to `thread_id`.
//
// The executor thread starts at this image's entry point (_DllMainCRTStartup),
// which calls DllMain with rcx = the mailbox address Aether passed as the
// thread argument; DllMain recognises the mailbox by its magic.

#include "exec_mailbox.h"

#include <windows.h>

#include <lua.h>
#include <luacode.h>
#include <lualib.h>

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string_view>

namespace {

AETHER_EXEC_MAILBOX* g_mailbox = nullptr;
lua_State* g_state = nullptr;
ULONGLONG g_wake_ms = 0;

// The loop slots: each running loop has its own coroutine, its wake time and
// its slot in the mailbox (request id, prints, write count, loop state and
// error).
constexpr int kLoopSlots = static_cast<int>(AETHER_EXEC_LOOP_SLOTS);
lua_State* g_slot_co[kLoopSlots] = {};
int g_slot_ref[kLoopSlots] = {};
ULONGLONG g_slot_wake[kLoopSlots] = {};
ULONGLONG g_slot_resumed_at[kLoopSlots] = {};
bool g_slot_running[kLoopSlots] = {};

// Where the currently running script's prints, error and state go: the
// mailbox's script request (slot -1) or the loop slot being resumed.
int g_active_slot = -1;
char* g_output = nullptr;
std::size_t g_output_room = 0;
std::uint32_t* g_output_length = nullptr;
char* g_error = nullptr;
std::size_t g_error_room = 0;
std::uint32_t* g_request_state = nullptr;

void use_mailbox_target() {
    if (g_mailbox == nullptr) return;
    g_active_slot = -1;
    g_output = g_mailbox->output;
    g_output_room = sizeof(g_mailbox->output);
    g_output_length = &g_mailbox->output_length;
    g_error = g_mailbox->error;
    g_error_room = sizeof(g_mailbox->error);
    g_request_state = &g_mailbox->request_state;
}

void use_slot_target(int slot) {
    if (g_mailbox == nullptr) return;
    AETHER_EXEC_LOOP_SLOT& s = g_mailbox->loops[slot];
    g_active_slot = slot;
    g_output = s.output;
    g_output_room = sizeof(s.output);
    g_output_length = &s.output_length;
    g_error = s.error;
    g_error_room = sizeof(s.error);
    g_request_state = &s.request_state;
}

// The metatable's name: a neutral "Instance" (a telltale name would be a
// string left in the client's memory).
constexpr const char* kInstanceMeta = "Instance";
constexpr std::size_t kMaxNameBytes = 256;
constexpr std::size_t kMaxClassNameBytes = 128;
constexpr std::size_t kMaxChildren = 0x10000;

// A block for one instance created by Instance.new, in the client's own memory:
// the instance fields first, then its class name string. The layout is a
// placeholder like the offsets: the engine is not told about the object.
constexpr std::size_t kCreatedInstanceBytes = 0x100;
constexpr std::size_t kCreatedClassNameOffset = 0x80;

// --- in-client memory access --------------------------------------------------
//
// The addresses are in this process's own address space (the executor runs
// inside the client), so a read or a write is a plain copy guarded against a bad
// address. The copy is its own function so __try has no objects to unwind.

bool safe_copy(void* destination, const void* source, std::size_t size) {
    __try {
        std::memcpy(destination, source, size);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
    return true;
}

bool safe_read(std::uintptr_t address, void* out, std::size_t size) {
    if (address == 0 || out == nullptr || size == 0) return false;
    return safe_copy(out, reinterpret_cast<const void*>(address), size);
}

bool safe_write(std::uintptr_t address, const void* data, std::size_t size) {
    if (address == 0 || data == nullptr || size == 0) return false;
    return safe_copy(reinterpret_cast<void*>(address), data, size);
}

const AETHER_EXEC_API& api() { return g_mailbox->api; }

void note_write() {
    if (g_mailbox == nullptr) return;
    ++g_mailbox->writes;
    // A loop's writes are counted in its slot as well.
    if (g_active_slot >= 0 && g_active_slot < kLoopSlots) {
        ++g_mailbox->loops[g_active_slot].writes;
    }
}

void note_call() {
    if (g_mailbox != nullptr) ++g_mailbox->calls;
}

// --- the thread's name --------------------------------------------------------

// The executor thread names itself a neutral Windows-looking name, so a thread
// listing shows a named thread instead of an unnamed one. ThreadNameInformation
// is a placeholder class value, like the other signatures: confirm it for the
// client's Windows version.
constexpr ULONG kThreadNameInformation = 38;
constexpr wchar_t kThreadName[] = L"RuntimeBroker";

struct ThreadNameString {  // UNICODE_STRING, x64
    USHORT Length;
    USHORT MaximumLength;
    PWSTR Buffer;
};

// ntdll's base, from the PEB loader list in memory order ([0] the process's
// own image, [1] ntdll).
std::uintptr_t peb_module(int index) {
    const auto peb = static_cast<std::uintptr_t>(__readgsqword(0x60));
    if (peb == 0) return 0;
    const auto ldr = *reinterpret_cast<std::uintptr_t*>(peb + 0x18);
    if (ldr == 0) return 0;
    auto entry = *reinterpret_cast<std::uintptr_t*>(ldr + 0x20);  // InMemoryOrderModuleList
    const auto head = ldr + 0x20;
    for (int i = 0; i < 64 && entry != 0 && entry != head; ++i) {
        // LDR_DATA_TABLE_ENTRY.DllBase is 0x20 bytes past InMemoryOrderLinks.
        const auto base = *reinterpret_cast<std::uintptr_t*>(entry + 0x20);
        if (i == index) return base;
        entry = *reinterpret_cast<std::uintptr_t*>(entry);
    }
    return 0;
}

// An export of `module` by name, found by walking its export directory (no
// GetProcAddress, like the loader's own lookups).
void* export_by_name(std::uintptr_t module, const char* name) {
    if (module == 0 || name == nullptr) return nullptr;
    const auto base = reinterpret_cast<const std::uint8_t*>(module);
    const auto dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return nullptr;
    const auto nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return nullptr;
    const auto& directory = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (directory.VirtualAddress == 0 || directory.Size == 0) return nullptr;
    const auto exports =
        reinterpret_cast<const IMAGE_EXPORT_DIRECTORY*>(base + directory.VirtualAddress);
    const auto names = reinterpret_cast<const DWORD*>(base + exports->AddressOfNames);
    const auto functions = reinterpret_cast<const DWORD*>(base + exports->AddressOfFunctions);
    const auto ordinals = reinterpret_cast<const WORD*>(base + exports->AddressOfNameOrdinals);
    for (DWORD i = 0; i < exports->NumberOfNames; ++i) {
        const auto* candidate = reinterpret_cast<const char*>(base + names[i]);
        if (std::strcmp(candidate, name) == 0) {
            return const_cast<std::uint8_t*>(base) + functions[ordinals[i]];
        }
    }
    return nullptr;
}

// Sets this thread's own name through NtSetInformationThread with
// ThreadNameInformation. `out` gets the ASCII name for Aether's report, or
// stays empty when the name could not be set (Aether logs that and the run
// goes on).
void set_thread_name(char* out, std::size_t room) {
    if (out == nullptr || room == 0) return;
    out[0] = '\0';
    const std::uintptr_t ntdll = peb_module(1);
    if (ntdll == 0) return;
    using NtSetInformationThreadFn = LONG(NTAPI*)(HANDLE, ULONG, PVOID, ULONG);
    const auto set_information = reinterpret_cast<NtSetInformationThreadFn>(
        export_by_name(ntdll, "NtSetInformationThread"));
    if (set_information == nullptr) return;
    ThreadNameString text{};
    text.Buffer = const_cast<wchar_t*>(kThreadName);
    text.Length = static_cast<USHORT>((sizeof(kThreadName) / sizeof(kThreadName[0]) - 1) *
                                       sizeof(wchar_t));
    text.MaximumLength = static_cast<USHORT>(text.Length + sizeof(wchar_t));
    if (set_information(GetCurrentThread(), kThreadNameInformation, &text,
                        static_cast<ULONG>(sizeof(text))) < 0) {
        return;
    }
    std::size_t length = 0;
    while (length + 1 < room && kThreadName[length] != L'\0') {
        out[length] = static_cast<char>(kThreadName[length]);
        ++length;
    }
    out[length] = '\0';
}

// --- instance fields ----------------------------------------------------------

// MSVC x64 std::string: union { char buffer[16]; char* pointer; }, then size and
// capacity. Short names (<= 15 bytes) live in the inline buffer.
struct MsvcString {
    char inline_buffer[16];
    std::size_t size;
    std::size_t capacity;
};

// The instance's class name: a pointer at the class offset to a C string.
bool instance_class(std::uintptr_t instance, char* out, std::size_t room) {
    if (room == 0) return false;
    out[0] = '\0';
    if (instance == 0 || api().class_name < 0) return false;
    std::uintptr_t pointer = 0;
    if (!safe_read(instance + static_cast<std::uintptr_t>(api().class_name), &pointer,
                   sizeof(pointer)) ||
        pointer == 0) {
        return false;
    }
    std::size_t length = 0;
    while (length + 1 < room) {
        char c = '\0';
        if (!safe_read(pointer + length, &c, sizeof(c)) || c == '\0') break;
        out[length++] = c;
    }
    out[length] = '\0';
    return length > 0;
}

// The instance's name (MSVC std::string at the name offset).
bool instance_name(std::uintptr_t instance, char* out, std::size_t room) {
    if (room == 0) return false;
    out[0] = '\0';
    if (instance == 0 || api().name < 0) return false;
    MsvcString header{};
    if (!safe_read(instance + static_cast<std::uintptr_t>(api().name), &header,
                   sizeof(header))) {
        return false;
    }
    if (header.size > 0x1000) return false;
    const std::size_t take = header.size < room - 1 ? header.size : room - 1;
    if (take == 0) return true;
    if (header.capacity < sizeof(header.inline_buffer)) {
        const std::size_t inlined = take < sizeof(header.inline_buffer) - 1
                                        ? take
                                        : sizeof(header.inline_buffer) - 1;
        std::memcpy(out, header.inline_buffer, inlined);
        out[inlined] = '\0';
        return true;
    }
    std::uintptr_t data = 0;
    if (!safe_read(instance + static_cast<std::uintptr_t>(api().name), &data, sizeof(data)) ||
        data == 0) {
        return false;
    }
    if (!safe_read(data, out, take)) return false;
    out[take] = '\0';
    return true;
}

bool instance_parent(std::uintptr_t instance, std::uintptr_t& out) {
    out = 0;
    if (instance == 0 || api().parent < 0) return false;
    return safe_read(instance + static_cast<std::uintptr_t>(api().parent), &out, sizeof(out));
}

// The instance's children, into `children[0..room)`; returns how many.
std::size_t instance_children(std::uintptr_t instance, std::uintptr_t* children, std::size_t room) {
    if (instance == 0 || api().children < 0 || children == nullptr) return 0;
    std::uintptr_t range[2] = {};
    if (!safe_read(instance + static_cast<std::uintptr_t>(api().children), range, sizeof(range))) {
        return 0;
    }
    if (range[0] == 0 || range[1] <= range[0]) return 0;
    std::size_t count = (range[1] - range[0]) / sizeof(std::uintptr_t);
    if (count > kMaxChildren) count = kMaxChildren;
    if (count > room) count = room;
    std::size_t found = 0;
    for (std::size_t i = 0; i < count; ++i) {
        std::uintptr_t child = 0;
        if (!safe_read(range[0] + i * sizeof(std::uintptr_t), &child, sizeof(child))) break;
        if (child != 0) children[found++] = child;
    }
    return found;
}

bool read_vector(std::uintptr_t instance, std::int64_t offset, float out[3]) {
    if (instance == 0 || offset < 0) return false;
    return safe_read(instance + static_cast<std::uintptr_t>(offset), out, 3 * sizeof(float));
}

bool read_float(std::uintptr_t instance, std::int64_t offset, float& out) {
    if (instance == 0 || offset < 0) return false;
    return safe_read(instance + static_cast<std::uintptr_t>(offset), &out, sizeof(out));
}

// Finds a child of `instance` by name; `max_depth` 1 looks only at the direct
// children.
std::uintptr_t find_child(std::uintptr_t instance, const char* wanted, int max_depth) {
    if (instance == 0 || wanted == nullptr || max_depth <= 0) return 0;
    static std::uintptr_t queue[4096];
    static int depths[4096];
    static std::uintptr_t children[1024];
    std::size_t head = 0;
    std::size_t tail = 0;
    queue[tail] = instance;
    depths[tail] = 0;
    ++tail;
    while (head < tail) {
        const std::uintptr_t current = queue[head];
        const int depth = depths[head];
        ++head;
        const std::size_t count = instance_children(current, children, 1024);
        for (std::size_t i = 0; i < count; ++i) {
            char name[kMaxNameBytes];
            if (instance_name(children[i], name, sizeof(name)) && std::strcmp(name, wanted) == 0) {
                return children[i];
            }
            if (depth + 1 < max_depth && tail < 4096) {
                queue[tail] = children[i];
                depths[tail] = depth + 1;
                ++tail;
            }
        }
    }
    return 0;
}

// --- writing into the client --------------------------------------------------

// Appends `child` to `parent`'s child list: in place when the vector has room
// left, otherwise a fresh buffer is allocated in the client and the vector is
// pointed at it.
void append_child(std::uintptr_t parent, std::uintptr_t child) {
    if (parent == 0 || child == 0 || api().children < 0) return;
    std::uintptr_t range[3] = {};
    const std::uintptr_t offset = static_cast<std::uintptr_t>(api().children);
    if (!safe_read(parent + offset, range, sizeof(range))) return;
    if (range[1] < range[0]) return;
    if (range[0] != 0 && range[2] >= range[1] + sizeof(std::uintptr_t)) {
        if (safe_write(range[1], &child, sizeof(child))) {
            range[1] += sizeof(std::uintptr_t);
            safe_write(parent + offset + sizeof(std::uintptr_t), &range[1], sizeof(range[1]));
        }
        return;
    }
    const std::size_t count =
        range[0] != 0 ? (range[1] - range[0]) / sizeof(std::uintptr_t) : 0;
    const std::size_t capacity = count * 2 + 4;
    void* buffer = VirtualAlloc(nullptr, capacity * sizeof(std::uintptr_t),
                                MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (buffer == nullptr) return;
    if (count > 0 && !safe_read(range[0], buffer, count * sizeof(std::uintptr_t))) return;
    auto* entries = static_cast<std::uintptr_t*>(buffer);
    entries[count] = child;
    std::uintptr_t grown[3] = {};
    grown[0] = reinterpret_cast<std::uintptr_t>(buffer);
    grown[1] = grown[0] + (count + 1) * sizeof(std::uintptr_t);
    grown[2] = grown[0] + capacity * sizeof(std::uintptr_t);
    safe_write(parent + offset, grown, sizeof(grown));
}

// --- the Lua instance API -----------------------------------------------------

struct InstanceRef {
    std::uintptr_t address;
};

void push_instance(lua_State* L, std::uintptr_t address) {
    auto* ref = static_cast<InstanceRef*>(lua_newuserdata(L, sizeof(InstanceRef)));
    ref->address = address;
    luaL_getmetatable(L, kInstanceMeta);
    lua_setmetatable(L, -2);
}

InstanceRef* check_instance(lua_State* L, int index) {
    if (lua_type(L, index) != LUA_TUSERDATA) return nullptr;
    if (!lua_getmetatable(L, index)) return nullptr;
    luaL_getmetatable(L, kInstanceMeta);
    const bool match = lua_rawequal(L, -1, -2) != 0;
    lua_pop(L, 2);
    if (!match) return nullptr;
    return static_cast<InstanceRef*>(lua_touserdata(L, index));
}

void push_vector(lua_State* L, const float values[3]) {
    lua_createtable(L, 0, 3);
    lua_pushnumber(L, static_cast<double>(values[0]));
    lua_setfield(L, -2, "X");
    lua_pushnumber(L, static_cast<double>(values[1]));
    lua_setfield(L, -2, "Y");
    lua_pushnumber(L, static_cast<double>(values[2]));
    lua_setfield(L, -2, "Z");
}

int x_index(lua_State* L) {
    InstanceRef* ref = check_instance(L, 1);
    const char* key = lua_tostring(L, 2);
    if (ref == nullptr || key == nullptr) {
        lua_pushnil(L);
        return 1;
    }
    const std::string_view name(key);

    if (name == "Name") {
        char text[kMaxNameBytes];
        if (instance_name(ref->address, text, sizeof(text))) lua_pushstring(L, text);
        else lua_pushnil(L);
        return 1;
    }
    if (name == "ClassName") {
        char text[kMaxClassNameBytes];
        if (instance_class(ref->address, text, sizeof(text))) lua_pushstring(L, text);
        else lua_pushnil(L);
        return 1;
    }
    if (name == "Parent") {
        std::uintptr_t parent = 0;
        if (instance_parent(ref->address, parent) && parent != 0) push_instance(L, parent);
        else lua_pushnil(L);
        return 1;
    }
    if (name == "Address") {
        lua_pushnumber(L, static_cast<double>(ref->address));
        return 1;
    }
    if (name == "Position" || name == "Size" || name == "Color") {
        const std::int64_t offset = name == "Position"   ? api().position
                                    : name == "Size"     ? api().size
                                                         : api().color;
        float values[3] = {};
        if (read_vector(ref->address, offset, values)) push_vector(L, values);
        else lua_pushnil(L);
        return 1;
    }
    if (name == "Health" || name == "MaxHealth" || name == "WalkSpeed" ||
        name == "JumpPower") {
        const std::int64_t offset = name == "Health"      ? api().health
                                    : name == "MaxHealth" ? api().max_health
                                    : name == "WalkSpeed" ? api().walkspeed
                                                          : api().jump_power;
        float value = 0.0f;
        if (read_float(ref->address, offset, value)) lua_pushnumber(L, static_cast<double>(value));
        else lua_pushnil(L);
        return 1;
    }
    if (name == "Anchored" || name == "Jump") {
        const std::int64_t offset = name == "Anchored" ? api().anchored : api().jump;
        std::uint8_t value = 0;
        if (offset >= 0 &&
            safe_read(ref->address + static_cast<std::uintptr_t>(offset), &value,
                      sizeof(value))) {
            lua_pushboolean(L, value != 0 ? 1 : 0);
        } else {
            lua_pushnil(L);
        }
        return 1;
    }

    // Methods live in the table kept as this metamethod's upvalue.
    lua_getfield(L, lua_upvalueindex(1), key);
    return 1;
}

// Reads three numbers from a table value (X, Y, Z or 1, 2, 3).
bool vector_from_lua(lua_State* L, int index, float out[3]) {
    if (lua_type(L, index) != LUA_TTABLE) return false;
    const char* names[3] = {"X", "Y", "Z"};
    for (int i = 0; i < 3; ++i) {
        lua_getfield(L, index, names[i]);
        if (lua_type(L, -1) != LUA_TNUMBER) {
            lua_pop(L, 1);
            lua_rawgeti(L, index, i + 1);
            if (lua_type(L, -1) != LUA_TNUMBER) {
                lua_pop(L, 1);
                return false;
            }
        }
        out[i] = static_cast<float>(lua_tonumber(L, -1));
        lua_pop(L, 1);
    }
    return true;
}

// Assigning Part.Position, Part.Size, Part.Color, Part.Anchored,
// Humanoid.WalkSpeed, Humanoid.JumpPower or Humanoid.Jump writes straight
// into the client's memory from this thread inside the client.
int x_newindex(lua_State* L) {
    InstanceRef* ref = check_instance(L, 1);
    const char* key = lua_tostring(L, 2);
    if (ref == nullptr || key == nullptr) return 0;
    const std::string_view name(key);

    if (name == "Position" || name == "Size" || name == "Color") {
        const std::int64_t offset = name == "Position"   ? api().position
                                    : name == "Size"     ? api().size
                                                         : api().color;
        if (offset < 0) {
            luaL_error(L, "%s: the property offset is not known", key);
            return 0;
        }
        float values[3] = {};
        if (!vector_from_lua(L, 3, values)) {
            luaL_error(L, "%s needs a table with X, Y and Z numbers", key);
            return 0;
        }
        if (!safe_write(ref->address + static_cast<std::uintptr_t>(offset), values,
                        sizeof(values))) {
            luaL_error(L, "%s: the write failed", key);
            return 0;
        }
        note_write();
        return 0;
    }
    if (name == "WalkSpeed") {
        if (api().walkspeed < 0) {
            luaL_error(L, "WalkSpeed: the property offset is not known");
            return 0;
        }
        if (lua_type(L, 3) != LUA_TNUMBER) {
            luaL_error(L, "WalkSpeed needs a number");
            return 0;
        }
        const float value = static_cast<float>(lua_tonumber(L, 3));
        if (!safe_write(ref->address + static_cast<std::uintptr_t>(api().walkspeed), &value,
                        sizeof(value))) {
            luaL_error(L, "WalkSpeed: the write failed");
            return 0;
        }
        note_write();
        return 0;
    }
    if (name == "Anchored" || name == "Jump") {
        const std::int64_t offset = name == "Anchored" ? api().anchored : api().jump;
        if (offset < 0) {
            luaL_error(L, "%s: the property offset is not known", key);
            return 0;
        }
        if (lua_type(L, 3) != LUA_TBOOLEAN) {
            luaL_error(L, "%s needs a boolean", key);
            return 0;
        }
        const std::uint8_t value = lua_toboolean(L, 3) != 0 ? 1 : 0;
        if (!safe_write(ref->address + static_cast<std::uintptr_t>(offset), &value,
                        sizeof(value))) {
            luaL_error(L, "%s: the write failed", key);
            return 0;
        }
        note_write();
        return 0;
    }
    if (name == "JumpPower") {
        if (api().jump_power < 0) {
            luaL_error(L, "JumpPower: the property offset is not known");
            return 0;
        }
        if (lua_type(L, 3) != LUA_TNUMBER) {
            luaL_error(L, "JumpPower needs a number");
            return 0;
        }
        const float value = static_cast<float>(lua_tonumber(L, 3));
        if (!safe_write(ref->address + static_cast<std::uintptr_t>(api().jump_power), &value,
                        sizeof(value))) {
            luaL_error(L, "JumpPower: the write failed");
            return 0;
        }
        note_write();
        return 0;
    }
    luaL_error(L,
               "%s is not writable by the in-client API (Part.Position, Part.Size, "
               "Part.Color, Part.Anchored, Humanoid.WalkSpeed, Humanoid.JumpPower, "
               "Humanoid.Jump)",
               key);
    return 0;
}

// Calls a client method on this thread inside the client: the instance is the
// first argument (rcx), with no other argument (Destroy) or one number
// (TakeDamage, passed as a double). The method addresses and calling
// conventions are placeholders like the offsets.
bool call_method0(std::uintptr_t function, std::uintptr_t instance) {
    if (function == 0 || instance == 0) return false;
    __try {
        reinterpret_cast<void(__fastcall*)(void*)>(function)(reinterpret_cast<void*>(instance));
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
    return true;
}

bool call_method1(std::uintptr_t function, std::uintptr_t instance, double argument) {
    if (function == 0 || instance == 0) return false;
    __try {
        reinterpret_cast<void(__fastcall*)(void*, double)>(function)(
            reinterpret_cast<void*>(instance), argument);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
    return true;
}

// part:Destroy(): a method whose offset is unknown raises a clear Lua error
// instead of guessing.
int x_destroy(lua_State* L) {
    InstanceRef* ref = check_instance(L, 1);
    if (ref == nullptr) {
        luaL_error(L, "Destroy needs an instance");
        return 0;
    }
    if (api().destroy == 0) {
        luaL_error(L, "Destroy: the method offset is not known (no signature matched)");
        return 0;
    }
    if (!call_method0(static_cast<std::uintptr_t>(api().destroy), ref->address)) {
        luaL_error(L, "Destroy: the client method failed");
        return 0;
    }
    note_call();
    return 0;
}

// humanoid:TakeDamage(n): the number goes as the second argument after the
// instance.
int x_take_damage(lua_State* L) {
    InstanceRef* ref = check_instance(L, 1);
    if (ref == nullptr) {
        luaL_error(L, "TakeDamage needs an instance");
        return 0;
    }
    if (api().take_damage == 0) {
        luaL_error(L, "TakeDamage: the method offset is not known (no signature matches)");
        return 0;
    }
    if (lua_type(L, 2) != LUA_TNUMBER) {
        luaL_error(L, "TakeDamage needs a number");
        return 0;
    }
    const double damage = lua_tonumber(L, 2);
    if (!call_method1(static_cast<std::uintptr_t>(api().take_damage), ref->address, damage)) {
        luaL_error(L, "TakeDamage: the client method failed");
        return 0;
    }
    note_call();
    return 0;
}

int x_get_children(lua_State* L) {
    InstanceRef* ref = check_instance(L, 1);
    lua_createtable(L, 0, 0);
    if (ref == nullptr) return 1;
    static std::uintptr_t children[4096];
    const std::size_t count = instance_children(ref->address, children, 4096);
    for (std::size_t i = 0; i < count; ++i) {
        push_instance(L, children[i]);
        lua_rawseti(L, -2, static_cast<int>(i + 1));
    }
    return 1;
}

int x_find_first_child(lua_State* L) {
    InstanceRef* ref = check_instance(L, 1);
    std::size_t length = 0;
    const char* name = luaL_checklstring(L, 2, &length);
    const bool recursive = lua_toboolean(L, 3) != 0;
    const std::uintptr_t found =
        ref != nullptr ? find_child(ref->address, name, recursive ? 8 : 1) : 0;
    if (found != 0) push_instance(L, found);
    else lua_pushnil(L);
    return 1;
}

int x_wait_for_child(lua_State* L) {
    InstanceRef* ref = check_instance(L, 1);
    std::size_t length = 0;
    const char* name = luaL_checklstring(L, 2, &length);
    const double timeout = luaL_optnumber(L, 3, -1.0);
    const ULONGLONG started = GetTickCount64();
    while (true) {
        const std::uintptr_t found =
            ref != nullptr ? find_child(ref->address, name, 1) : 0;
        if (found != 0) {
            push_instance(L, found);
            return 1;
        }
        if (timeout >= 0.0 && static_cast<double>(GetTickCount64() - started) / 1000.0 >= timeout) {
            break;
        }
        if (g_mailbox->stop != 0) break;  // Aether is stopping the executor
        Sleep(25);
    }
    lua_pushnil(L);
    return 1;
}

int x_is_a(lua_State* L) {
    InstanceRef* ref = check_instance(L, 1);
    std::size_t length = 0;
    const char* wanted = luaL_checklstring(L, 2, &length);
    char class_name[kMaxClassNameBytes];
    const bool known =
        ref != nullptr && instance_class(ref->address, class_name, sizeof(class_name));
    const bool match = known && (std::strcmp(class_name, wanted) == 0 ||
                                 std::strcmp(wanted, "Instance") == 0);
    lua_pushboolean(L, match ? 1 : 0);
    return 1;
}

int x_get_full_name(lua_State* L) {
    InstanceRef* ref = check_instance(L, 1);
    if (ref == nullptr) {
        lua_pushnil(L);
        return 1;
    }
    // Walk up the parents, one name at a time, then join them with dots.
    constexpr int kMaxParts = 16;
    constexpr std::size_t kPartBytes = 64;
    constexpr std::size_t kTextBytes = 1024;
    char parts[kMaxParts][kPartBytes];
    int count = 0;
    std::uintptr_t current = ref->address;
    while (count < kMaxParts && current != 0) {
        if (current == api().datamodel) {
            std::strcpy(parts[count], "game");
            ++count;
            break;
        }
        if (!instance_name(current, parts[count], kPartBytes)) break;
        ++count;
        std::uintptr_t parent = 0;
        if (!instance_parent(current, parent) || parent == 0) break;
        current = parent;
    }
    char text[kTextBytes];
    text[0] = '\0';
    std::size_t used = 0;
    for (int i = count; i-- > 0;) {
        const std::size_t length = std::strlen(parts[i]);
        const std::size_t need = length + (used > 0 ? 1 : 0);
        if (used + need + 1 > sizeof(text)) break;
        if (used > 0) text[used++] = '.';
        std::memcpy(text + used, parts[i], length);
        used += length;
        text[used] = '\0';
    }
    if (text[0] == '\0') lua_pushnil(L);
    else lua_pushstring(L, text);
    return 1;
}

int x_get_service(lua_State* L) {
    std::size_t length = 0;
    const char* name = luaL_checklstring(L, 2, &length);
    const std::uintptr_t data_model = static_cast<std::uintptr_t>(api().datamodel);
    const std::uintptr_t found = find_child(data_model, name, 1);
    if (found != 0) push_instance(L, found);
    else lua_pushnil(L);
    return 1;
}

int x_tostring(lua_State* L) {
    InstanceRef* ref = check_instance(L, 1);
    if (ref == nullptr) {
        lua_pushstring(L, "Instance");
        return 1;
    }
    char name[kMaxNameBytes];
    char class_name[kMaxClassNameBytes];
    name[0] = '\0';
    class_name[0] = '\0';
    instance_name(ref->address, name, sizeof(name));
    instance_class(ref->address, class_name, sizeof(class_name));
    char text[kMaxNameBytes + kMaxClassNameBytes + 8];
    if (name[0] != '\0') {
        std::snprintf(text, sizeof(text), "%s (%s)", name, class_name);
    } else {
        std::snprintf(text, sizeof(text), "%s", class_name);
    }
    lua_pushstring(L, text);
    return 1;
}

int x_equal(lua_State* L) {
    InstanceRef* a = check_instance(L, 1);
    InstanceRef* b = check_instance(L, 2);
    lua_pushboolean(L, (a != nullptr && b != nullptr && a->address == b->address) ? 1 : 0);
    return 1;
}

// Instance.new(className, parent): creates an instance in the client's own
// memory from this thread inside the client (a placeholder object: its fields
// are the ones Aether's offsets point at, not the engine's constructor).
int x_instance_new(lua_State* L) {
    std::size_t length = 0;
    const char* class_name = luaL_checklstring(L, 1, &length);
    if (api().class_name < 0 || api().name < 0 || api().parent < 0 || api().children < 0) {
        luaL_error(L, "Instance.new: the write API's offsets are not known");
        return 0;
    }
    std::uintptr_t parent = 0;
    InstanceRef* parent_ref = lua_gettop(L) >= 2 ? check_instance(L, 2) : nullptr;
    if (parent_ref != nullptr) parent = parent_ref->address;

    void* block = VirtualAlloc(nullptr, kCreatedInstanceBytes, MEM_COMMIT | MEM_RESERVE,
                               PAGE_READWRITE);
    if (block == nullptr) {
        luaL_error(L, "Instance.new: VirtualAlloc failed in the client");
        return 0;
    }
    const std::uintptr_t instance = reinterpret_cast<std::uintptr_t>(block);

    // The class name string inside the block, pointed at by the class offset.
    const std::size_t take =
        length < kCreatedClassNameOffset - 1 ? length : kCreatedClassNameOffset - 1;
    char* stored = static_cast<char*>(block) + kCreatedClassNameOffset;
    std::memcpy(stored, class_name, take);
    stored[take] = '\0';
    const std::uintptr_t stored_address = instance + kCreatedClassNameOffset;
    safe_write(instance + static_cast<std::uintptr_t>(api().class_name), &stored_address,
               sizeof(stored_address));

    // The name: the class name in the std::string's inline buffer when it fits
    // (15 bytes or less).
    if (take <= 15) {
        MsvcString header{};
        std::memcpy(header.inline_buffer, class_name, take);
        header.size = take;
        header.capacity = 15;
        safe_write(instance + static_cast<std::uintptr_t>(api().name), &header, sizeof(header));
    }

    // The parent: its pointer, and an entry in the parent's child list.
    if (parent != 0) {
        safe_write(instance + static_cast<std::uintptr_t>(api().parent), &parent,
                   sizeof(parent));
        append_child(parent, instance);
    }

    note_write();
    push_instance(L, instance);
    return 1;
}

// --- the rest of the API ------------------------------------------------------

void append_output(const char* text, std::size_t length) {
    if (g_mailbox == nullptr || g_output == nullptr || text == nullptr || length == 0) return;
    const std::size_t room = g_output_room - 1 - *g_output_length;
    if (room == 0) return;
    const std::size_t take = length < room ? length : room;
    std::memcpy(g_output + *g_output_length, text, take);
    *g_output_length += static_cast<std::uint32_t>(take);
    g_output[*g_output_length] = '\0';
}

void append_text(const char* text) {
    if (text != nullptr) append_output(text, std::strlen(text));
}

void copy_error(const char* text) {
    if (g_mailbox == nullptr || g_error == nullptr || text == nullptr) return;
    const std::size_t length = std::strlen(text);
    const std::size_t limit = g_error_room - 1;
    const std::size_t take = length < limit ? length : limit;
    std::memcpy(g_error, text, take);
    g_error[take] = '\0';
}

// The script (or the executor) failed: the answer carries the error.
void fail_request(const char* text) {
    if (g_mailbox == nullptr) return;
    if (g_request_state != nullptr) *g_request_state = AETHER_EXEC_STATE_FAILED;
    copy_error(text != nullptr ? text : "the script failed");
}

int executor_print(lua_State* L) {
    const int count = lua_gettop(L);
    for (int i = 1; i <= count; ++i) {
        if (i > 1) append_text(" ");
        std::size_t length = 0;
        const char* text = luaL_tolstring(L, i, &length);
        if (text != nullptr) append_output(text, length);
        lua_pop(L, 1);
    }
    append_text("\n");
    return 0;
}

// task.wait(seconds) / wait(seconds): yields; the loop below resumes the
// coroutine after the wait and passes back the time that passed. A loop's wait
// sets that slot's wake time; a script request's sets the request's wake time.
int executor_wait(lua_State* L) {
    const double seconds = luaL_optnumber(L, 1, 0.0);
    ULONGLONG wait_ms = seconds > 0.0 ? static_cast<ULONGLONG>(seconds * 1000.0) : 0;
    if (wait_ms > 60000) wait_ms = 60000;
    const ULONGLONG wake = GetTickCount64() + wait_ms;
    if (g_active_slot >= 0 && g_active_slot < kLoopSlots) g_slot_wake[g_active_slot] = wake;
    else g_wake_ms = wake;
    return lua_yield(L, 0);
}

void set_root(lua_State* L, const char* global, std::uint64_t address) {
    if (address == 0) {
        lua_pushnil(L);
        lua_setglobal(L, global);
        return;
    }
    push_instance(L, static_cast<std::uintptr_t>(address));
    lua_setglobal(L, global);
}

// The roots can change between scripts: the globals are set from the API block
// Aether wrote with the request.
void refresh_roots() {
    if (g_state == nullptr || g_mailbox == nullptr) return;
    set_root(g_state, "game", g_mailbox->api.datamodel);
    set_root(g_state, "workspace", g_mailbox->api.workspace);
}

void register_instance_type(lua_State* L) {
    luaL_newmetatable(L, kInstanceMeta);

    lua_createtable(L, 0, 8);
    lua_pushcclosure(L, x_get_children, nullptr, 0);
    lua_setfield(L, -2, "GetChildren");
    lua_pushcclosure(L, x_find_first_child, nullptr, 0);
    lua_setfield(L, -2, "FindFirstChild");
    lua_pushcclosure(L, x_wait_for_child, nullptr, 0);
    lua_setfield(L, -2, "WaitForChild");
    lua_pushcclosure(L, x_get_full_name, nullptr, 0);
    lua_setfield(L, -2, "GetFullName");
    lua_pushcclosure(L, x_is_a, nullptr, 0);
    lua_setfield(L, -2, "IsA");
    lua_pushcclosure(L, x_get_service, nullptr, 0);
    lua_setfield(L, -2, "GetService");
    lua_pushcclosure(L, x_destroy, nullptr, 0);
    lua_setfield(L, -2, "Destroy");
    lua_pushcclosure(L, x_take_damage, nullptr, 0);
    lua_setfield(L, -2, "TakeDamage");

    lua_pushcclosure(L, x_index, nullptr, 1);  // upvalue: the methods table
    lua_setfield(L, -2, "__index");
    lua_pushcclosure(L, x_newindex, nullptr, 0);
    lua_setfield(L, -2, "__newindex");
    lua_pushcclosure(L, x_tostring, nullptr, 0);
    lua_setfield(L, -2, "__tostring");
    lua_pushcclosure(L, x_equal, nullptr, 0);
    lua_setfield(L, -2, "__eq");

    lua_pop(L, 1);
}

void setup_state() {
    g_state = luaL_newstate();
    if (g_state == nullptr) return;
    luaL_openlibs(g_state);
    lua_pushcclosure(g_state, executor_print, "print", 0);
    lua_setglobal(g_state, "print");
    lua_createtable(g_state, 0, 1);
    lua_pushcclosure(g_state, executor_wait, "wait", 0);
    lua_setfield(g_state, -2, "wait");
    lua_setglobal(g_state, "task");
    lua_pushcclosure(g_state, executor_wait, "wait", 0);
    lua_setglobal(g_state, "wait");

    // The instance API: the write side (Part.Position, Part.Size, Part.Color,
    // Humanoid.WalkSpeed and Instance.new) and the reads to reach an instance.
    register_instance_type(g_state);
    lua_createtable(g_state, 0, 1);
    lua_pushcclosure(g_state, x_instance_new, nullptr, 0);
    lua_setfield(g_state, -2, "new");
    lua_setglobal(g_state, "Instance");
    refresh_roots();
}

void run_script() {
    use_mailbox_target();
    g_mailbox->output_length = 0;
    g_mailbox->output[0] = '\0';
    g_mailbox->error[0] = '\0';
    g_mailbox->request_state = AETHER_EXEC_STATE_RUNNING;

    if (g_state == nullptr) {
        fail_request("the Luau state is not up");
        return;
    }
    std::size_t script_length = g_mailbox->script_length;
    if (script_length >= sizeof(g_mailbox->script)) {
        script_length = sizeof(g_mailbox->script) - 1;
    }
    if (script_length == 0) {
        fail_request("the script is empty");
        return;
    }

    lua_CompileOptions options{};
    std::size_t bytecode_size = 0;
    char* bytecode = luau_compile(g_mailbox->script, script_length, &options, &bytecode_size);
    if (bytecode == nullptr) {
        fail_request("out of memory while compiling the script");
        return;
    }
    const int load_status = luau_load(g_state, "=script", bytecode, bytecode_size, 0);
    std::free(bytecode);
    if (load_status != 0) {
        const char* message = lua_tostring(g_state, -1);
        fail_request(message != nullptr ? message : "the script could not be loaded");
        lua_pop(g_state, 1);
        return;
    }

    // The write API's offsets and roots came with this request: the globals are
    // set before the script runs.
    refresh_roots();

    // Move the loaded function into a fresh coroutine and run it there, so
    // task.wait can yield.
    lua_State* co = lua_newthread(g_state);
    lua_pushvalue(g_state, -2);
    lua_xmove(g_state, co, 1);
    lua_remove(g_state, -2);  // leaves [co] on the state's stack

    int status = lua_resume(co, nullptr, 0);
    while (status == LUA_YIELD && g_mailbox->stop == 0) {
        const ULONGLONG yielded_at = GetTickCount64();
        while (g_mailbox->stop == 0 && GetTickCount64() < g_wake_ms) Sleep(10);
        const double elapsed = static_cast<double>(GetTickCount64() - yielded_at) / 1000.0;
        lua_pushnumber(co, elapsed);
        status = lua_resume(co, nullptr, 1);
    }

    if (status == LUA_OK) {
        lua_pop(g_state, 1);  // the coroutine
        g_mailbox->request_state = AETHER_EXEC_STATE_DONE;
        return;
    }
    if (status == LUA_YIELD) {
        fail_request("stopped while the script was waiting");
        lua_pop(g_state, 1);
        return;
    }
    const char* message = lua_tostring(co, -1);
    fail_request(message != nullptr ? message : "the script failed");
    lua_pop(g_state, 1);
}

// Ends one loop slot: its state is done, or failed with the error (Aether
// reports it once), its active flag is cleared and its coroutine is released.
void finish_slot(int slot, int status) {
    if (slot < 0 || slot >= kLoopSlots || !g_slot_running[slot]) return;
    AETHER_EXEC_LOOP_SLOT& s = g_mailbox->loops[slot];
    if (status == LUA_OK) {
        s.request_state = AETHER_EXEC_STATE_DONE;
    } else {
        s.request_state = AETHER_EXEC_STATE_FAILED;
        const char* message = lua_tostring(g_slot_co[slot], -1);
        copy_error(message != nullptr ? message : "the loop failed");
    }
    s.active = 0;
    if (g_slot_ref[slot] != 0) lua_unref(g_state, g_slot_ref[slot]);
    g_slot_ref[slot] = 0;
    g_slot_co[slot] = nullptr;
    g_slot_running[slot] = false;
    use_mailbox_target();
}

// Resumes one loop's coroutine after its wait (task.wait yields it): the time
// that passed goes back to the yield. A stop flag in the slot ends the loop
// (its state is done) without resuming it.
void resume_slot(int slot, bool first) {
    if (slot < 0 || slot >= kLoopSlots || !g_slot_running[slot] ||
        g_slot_co[slot] == nullptr) {
        return;
    }
    AETHER_EXEC_LOOP_SLOT& s = g_mailbox->loops[slot];
    if (s.stop != 0) {
        finish_slot(slot, LUA_OK);
        return;
    }
    const ULONGLONG now = GetTickCount64();
    int nargs = 0;
    if (!first) {
        lua_pushnumber(g_slot_co[slot], static_cast<double>(now - g_slot_resumed_at[slot]) / 1000.0);
        nargs = 1;
    }
    g_slot_resumed_at[slot] = now;
    use_slot_target(slot);
    const int status = lua_resume(g_slot_co[slot], nullptr, nargs);
    if (status == LUA_YIELD) {
        if (g_slot_wake[slot] <= now) g_slot_wake[slot] = now + 5;  // yielded without a duration
        use_mailbox_target();
        return;
    }
    finish_slot(slot, status);
}

// Starts the loop in slot `slot`: the script in the shared script area is
// compiled and loaded into a coroutine of its own (kept and resumed whenever
// its task.wait ends), and the slot is marked active so Aether knows the
// script was taken and can send the next loop's script.
void start_slot(std::uint32_t slot) {
    if (slot >= AETHER_EXEC_LOOP_SLOTS) return;
    AETHER_EXEC_LOOP_SLOT& s = g_mailbox->loops[slot];
    s.output_length = 0;
    s.output[0] = '\0';
    s.error[0] = '\0';
    s.writes = 0;
    s.request_state = AETHER_EXEC_STATE_RUNNING;
    use_slot_target(static_cast<int>(slot));
    if (g_state == nullptr) {
        fail_request("the Luau state is not up");
        return;
    }
    std::size_t script_length = g_mailbox->script_length;
    if (script_length >= sizeof(g_mailbox->script)) {
        script_length = sizeof(g_mailbox->script) - 1;
    }
    if (script_length == 0) {
        fail_request("the script is empty");
        return;
    }
    lua_CompileOptions options{};
    std::size_t bytecode_size = 0;
    char* bytecode = luau_compile(g_mailbox->script, script_length, &options, &bytecode_size);
    if (bytecode == nullptr) {
        fail_request("out of memory while compiling the script");
        return;
    }
    const int load_status = luau_load(g_state, "=loop", bytecode, bytecode_size, 0);
    std::free(bytecode);
    if (load_status != 0) {
        const char* message = lua_tostring(g_state, -1);
        fail_request(message != nullptr ? message : "the script could not be loaded");
        lua_pop(g_state, 1);
        return;
    }
    refresh_roots();

    lua_State* co = lua_newthread(g_state);
    lua_pushvalue(g_state, -2);
    lua_xmove(g_state, co, 1);
    lua_remove(g_state, -2);  // leaves [co] on the state's stack
    g_slot_ref[slot] = lua_ref(g_state, -1);
    lua_pop(g_state, 1);
    g_slot_co[slot] = co;
    g_slot_resumed_at[slot] = GetTickCount64();
    g_slot_wake[slot] = g_slot_resumed_at[slot];
    g_slot_running[slot] = true;
    s.active = 1;  // Aether waits for this before it sends another loop
    resume_slot(slot, true);
}

void run_executor(AETHER_EXEC_MAILBOX* box) {
    g_mailbox = box;
    setup_state();
    if (g_state == nullptr) {
        box->failed = 1;
        copy_error("luaL_newstate failed");
        return;
    }
    use_mailbox_target();
    // The client thread that makes the writes is this one: its id goes back to
    // Aether for the report, and it names itself a neutral Windows-looking
    // name, so a thread listing shows a named thread instead of an unnamed one.
    box->thread_id = GetCurrentThreadId();
    set_thread_name(box->thread_name, sizeof(box->thread_name));
    box->writes = 0;
    box->loaded = 1;

    // One Luau state for the whole run: each request id runs its script in it,
    // and every loop slot keeps its own coroutine, resumed here whenever its
    // task.wait ends until it returns, fails or Aether stops it.
    std::uint32_t last_request = box->request_id;
    std::uint32_t last_loop[AETHER_EXEC_LOOP_SLOTS] = {};
    while (box->stop == 0) {
        const ULONGLONG now = GetTickCount64();
        for (int s = 0; s < kLoopSlots; ++s) {
            if (!g_slot_running[s]) continue;
            if (box->loops[s].stop != 0 || now >= g_slot_wake[s]) resume_slot(s, false);
        }
        for (std::uint32_t s = 0; s < AETHER_EXEC_LOOP_SLOTS; ++s) {
            const std::uint32_t id = box->loops[s].request_id;
            if (id != 0 && id != last_loop[s]) {
                last_loop[s] = id;
                if (!g_slot_running[s]) start_slot(s);
            }
        }
        const std::uint32_t id = box->request_id;
        if (id != 0 && id != last_request) {
            last_request = id;
            run_script();
        } else {
            Sleep(2);
        }
    }
    lua_close(g_state);
    g_state = nullptr;
    g_mailbox = nullptr;
}

}  // namespace

// The executor thread starts at the PE entry point (_DllMainCRTStartup), whose
// first argument is the thread argument Aether passed: the mailbox address.
BOOL WINAPI DllMain(HINSTANCE instance, DWORD reason, LPVOID reserved) {
    UNREFERENCED_PARAMETER(reserved);
    if (reason == DLL_PROCESS_ATTACH && instance != nullptr) {
        auto* box = reinterpret_cast<AETHER_EXEC_MAILBOX*>(instance);
        if (box->magic == AETHER_EXEC_MAILBOX_MAGIC) {
            run_executor(box);
        }
    }
    return TRUE;
}
