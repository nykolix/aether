#include "api.hpp"

#include "http.hpp"
#include "log.hpp"
#include "lua_host.hpp"
#include "roblox.hpp"

#include <lua.h>
#include <lualib.h>

namespace aether {
namespace {

const Game* g_game = nullptr;
LuaHost* g_host = nullptr;

constexpr const char* kInstanceMeta = "Aether.Instance";

struct InstanceProxy {
    std::uintptr_t address;
};

InstanceProxy* push_instance(lua_State* L, std::uintptr_t address) {
    auto* proxy = static_cast<InstanceProxy*>(lua_newuserdata(L, sizeof(InstanceProxy)));
    proxy->address = address;
    luaL_getmetatable(L, kInstanceMeta);
    lua_setmetatable(L, -2);
    return proxy;
}

InstanceProxy* check_instance(lua_State* L, int index) {
    return static_cast<InstanceProxy*>(luaL_checkudata(L, index, kInstanceMeta));
}

std::string to_text(lua_State* L, int index) {
    const int type = lua_type(L, index);
    switch (type) {
        case LUA_TNIL:
            return "nil";
        case LUA_TBOOLEAN:
            return lua_toboolean(L, index) ? "true" : "false";
        case LUA_TNUMBER: {
            char buffer[64];
            std::snprintf(buffer, sizeof(buffer), "%.14g", static_cast<double>(lua_tonumber(L, index)));
            return buffer;
        }
        case LUA_TSTRING: {
            std::size_t length = 0;
            const char* text = lua_tolstring(L, index, &length);
            return text ? std::string(text, length) : std::string();
        }
        default:
            break;
    }
    if (type == LUA_TUSERDATA && lua_getmetatable(L, index)) {
        luaL_getmetatable(L, kInstanceMeta);
        const bool is_instance = lua_rawequal(L, -1, -2) != 0;
        lua_pop(L, 2);
        if (is_instance) {
            auto* proxy = static_cast<InstanceProxy*>(lua_touserdata(L, index));
            std::string name;
            std::string class_name;
            g_game->name_of(proxy->address, name);
            g_game->class_of(proxy->address, class_name);
            return name.empty() ? class_name : (name + " (" + class_name + ")");
        }
    }
    return lua_typename(L, type);
}

// --- instance methods --------------------------------------------------------

void push_vector3(lua_State* L, const float values[3]) {
    lua_createtable(L, 0, 3);
    lua_pushnumber(L, static_cast<double>(values[0]));
    lua_setfield(L, -2, "X");
    lua_pushnumber(L, static_cast<double>(values[1]));
    lua_setfield(L, -2, "Y");
    lua_pushnumber(L, static_cast<double>(values[2]));
    lua_setfield(L, -2, "Z");
}

int l_instance_index(lua_State* L) {
    auto* proxy = static_cast<InstanceProxy*>(lua_touserdata(L, 1));
    if (!proxy) {
        lua_pushnil(L);
        return 1;
    }
    const char* key = lua_tostring(L, 2);
    if (!key) {
        lua_pushnil(L);
        return 1;
    }
    const std::string_view name(key);

    if (name == "Name") {
        std::string value;
        if (g_game->name_of(proxy->address, value)) lua_pushlstring(L, value.data(), value.size());
        else lua_pushnil(L);
        return 1;
    }
    if (name == "ClassName") {
        std::string value;
        if (g_game->class_of(proxy->address, value)) lua_pushlstring(L, value.data(), value.size());
        else lua_pushnil(L);
        return 1;
    }
    if (name == "Parent") {
        std::uintptr_t parent = 0;
        if (g_game->parent_of(proxy->address, parent) && parent != 0) push_instance(L, parent);
        else lua_pushnil(L);
        return 1;
    }
    if (name == "Address") {
        lua_pushnumber(L, static_cast<double>(proxy->address));
        return 1;
    }
    if (name == "Position" || name == "Size" || name == "Color") {
        float values[3] = {};
        const bool ok = name == "Position"   ? g_game->position_of(proxy->address, values)
                        : name == "Size"     ? g_game->size_of(proxy->address, values)
                                             : g_game->color_of(proxy->address, values);
        if (ok) push_vector3(L, values);
        else lua_pushnil(L);
        return 1;
    }
    if (name == "Health" || name == "MaxHealth" || name == "WalkSpeed" ||
        name == "JumpPower") {
        float value = 0.0f;
        const bool ok = name == "Health"      ? g_game->health_of(proxy->address, value)
                        : name == "MaxHealth" ? g_game->max_health_of(proxy->address, value)
                        : name == "WalkSpeed" ? g_game->walkspeed_of(proxy->address, value)
                                              : g_game->jump_power_of(proxy->address, value);
        if (ok) lua_pushnumber(L, static_cast<double>(value));
        else lua_pushnil(L);
        return 1;
    }
    if (name == "Anchored" || name == "Jump") {
        bool value = false;
        const bool ok = name == "Anchored" ? g_game->anchored_of(proxy->address, value)
                                            : g_game->jump_of(proxy->address, value);
        if (ok) lua_pushboolean(L, value ? 1 : 0);
        else lua_pushnil(L);
        return 1;
    }

    // Methods live in the table kept as this metamethod's upvalue.
    lua_getfield(L, lua_upvalueindex(1), key);
    return 1;
}

// The write side in the loader's own Lua host: the loader is external
// (read-only), so the writes only warn - they are made by the in-client
// executor's thread when the executor is running.
int l_instance_newindex(lua_State* L) {
    auto* proxy = static_cast<InstanceProxy*>(lua_touserdata(L, 1));
    const char* key = lua_tostring(L, 2);
    if (proxy == nullptr || key == nullptr) return 0;
    const std::string_view name(key);
    if (name == "Position" || name == "Size" || name == "Color" || name == "WalkSpeed" ||
        name == "Anchored" || name == "JumpPower" || name == "Jump") {
        LOG_WARN("%s: the loader is external (read-only); the write APIs need the in-client "
                 "executor",
                 key);
    } else {
        LOG_WARN("%s: not writable here; the write APIs set Part.Position, Part.Size, "
                 "Part.Color, Part.Anchored, Humanoid.WalkSpeed, Humanoid.JumpPower and "
                 "Humanoid.Jump in the in-client executor",
                 key);
    }
    return 0;
}

int l_instance_tostring(lua_State* L) {
    auto* proxy = check_instance(L, 1);
    std::string name;
    std::string class_name;
    g_game->name_of(proxy->address, name);
    g_game->class_of(proxy->address, class_name);
    const std::string text = name.empty() ? class_name : (name + " (" + class_name + ")");
    lua_pushlstring(L, text.data(), text.size());
    return 1;
}

int l_instance_equal(lua_State* L) {
    auto* a = static_cast<InstanceProxy*>(lua_touserdata(L, 1));
    auto* b = static_cast<InstanceProxy*>(lua_touserdata(L, 2));
    lua_pushboolean(L, (a && b && a->address == b->address) ? 1 : 0);
    return 1;
}

int l_get_children(lua_State* L) {
    auto* proxy = check_instance(L, 1);
    std::vector<std::uintptr_t> children;
    g_game->children_of(proxy->address, children);
    lua_createtable(L, static_cast<int>(children.size()), 0);
    for (std::size_t i = 0; i < children.size(); ++i) {
        push_instance(L, children[i]);
        lua_rawseti(L, -2, static_cast<int>(i + 1));
    }
    return 1;
}

int l_get_descendants(lua_State* L) {
    auto* proxy = check_instance(L, 1);
    std::vector<std::uintptr_t> pending{proxy->address};
    std::vector<std::uintptr_t> found;
    while (!pending.empty() && found.size() <= 100000) {
        const std::uintptr_t current = pending.back();
        pending.pop_back();
        std::vector<std::uintptr_t> children;
        if (!g_game->children_of(current, children)) continue;
        for (const std::uintptr_t child : children) {
            found.push_back(child);
            pending.push_back(child);
        }
    }
    lua_createtable(L, static_cast<int>(found.size()), 0);
    for (std::size_t i = 0; i < found.size(); ++i) {
        push_instance(L, found[i]);
        lua_rawseti(L, -2, static_cast<int>(i + 1));
    }
    return 1;
}

int l_find_first_child(lua_State* L) {
    auto* proxy = check_instance(L, 1);
    std::size_t length = 0;
    const char* name = luaL_checklstring(L, 2, &length);
    const bool recursive = lua_toboolean(L, 3) != 0;
    const std::uintptr_t found =
        g_game->find_first_child(proxy->address, std::string_view(name, length), recursive ? 8 : 1);
    if (found) push_instance(L, found);
    else lua_pushnil(L);
    return 1;
}

int l_wait_for_child(lua_State* L) {
    auto* proxy = check_instance(L, 1);
    std::size_t length = 0;
    const char* name = luaL_checklstring(L, 2, &length);
    const double timeout = luaL_optnumber(L, 3, -1.0);
    const double started = g_host->now();
    while (true) {
        const std::uintptr_t found =
            g_game->find_first_child(proxy->address, std::string_view(name, length), 1);
        if (found) {
            push_instance(L, found);
            return 1;
        }
        if (timeout >= 0.0 && g_host->now() - started >= timeout) break;
        Sleep(25);  // blocking poll: give WaitForChild a timeout
    }
    lua_pushnil(L);
    return 1;
}

int l_get_full_name(lua_State* L) {
    auto* proxy = check_instance(L, 1);
    std::string path;
    if (g_game->full_name(proxy->address, path)) lua_pushlstring(L, path.data(), path.size());
    else lua_pushnil(L);
    return 1;
}

int l_isa(lua_State* L) {
    auto* proxy = check_instance(L, 1);
    std::size_t length = 0;
    const char* expected = luaL_checklstring(L, 2, &length);
    std::string class_name;
    g_game->class_of(proxy->address, class_name);
    const std::string_view wanted(expected, length);
    lua_pushboolean(L, (class_name == wanted || wanted == "Instance") ? 1 : 0);
    return 1;
}

int l_is_descendant_of(lua_State* L) {
    auto* proxy = check_instance(L, 1);
    auto* ancestor = check_instance(L, 2);
    lua_pushboolean(L, g_game->is_descendant_of(proxy->address, ancestor->address) ? 1 : 0);
    return 1;
}

int l_get_service(lua_State* L) {
    auto* proxy = check_instance(L, 1);
    std::size_t length = 0;
    const char* name = luaL_checklstring(L, 2, &length);
    const std::uintptr_t found =
        g_game->find_first_child(proxy->address, std::string_view(name, length), 1);
    if (found) push_instance(L, found);
    else lua_pushnil(L);
    return 1;
}

int l_http_get(lua_State* L) {
    std::size_t length = 0;
    const char* url = luaL_checklstring(L, 2, &length);
    HttpRequest request;
    request.url = utf8_to_wide(std::string_view(url, length));
    const HttpResponse response = http_send(request);
    if (!response.error.empty()) {
        LOG_ERR("HttpGet: %s", response.error.c_str());
        lua_pushnil(L);
        return 1;
    }
    lua_pushlstring(L, response.body.data(), response.body.size());
    return 1;
}

// --- task library ------------------------------------------------------------

int l_task_wait(lua_State* L) {
    const double seconds = luaL_optnumber(L, 1, 0.0);
    if (seconds <= 0.0) return 0;
    g_host->suspend(L, seconds);
    return lua_yield(L, 0);
}

int l_task_spawn(lua_State* L) {
    const int top = lua_gettop(L);
    luaL_checktype(L, 1, LUA_TFUNCTION);
    lua_State* co = lua_newthread(L);
    lua_pushvalue(L, 1);
    for (int i = 2; i <= top; ++i) lua_pushvalue(L, i);
    lua_xmove(L, co, top);  // the function and its arguments
    const int ref = lua_ref(L, -1);  // pins the thread
    lua_pop(L, 1);
    g_host->adopt(co, ref, 0.0);
    return 0;
}

int l_task_delay(lua_State* L) {
    const double seconds = luaL_optnumber(L, 1, 0.0);
    const int top = lua_gettop(L);
    luaL_checktype(L, 2, LUA_TFUNCTION);
    lua_State* co = lua_newthread(L);
    lua_pushvalue(L, 2);
    for (int i = 3; i <= top; ++i) lua_pushvalue(L, i);
    lua_xmove(L, co, top - 1);
    const int ref = lua_ref(L, -1);
    lua_pop(L, 1);
    g_host->adopt(co, ref, seconds);
    return 0;
}

int l_wait(lua_State* L) {
    return l_task_wait(L);
}

int l_spawn(lua_State* L) {
    return l_task_spawn(L);
}

int l_delay(lua_State* L) {
    return l_task_delay(L);
}

// --- globals -----------------------------------------------------------------

int l_print(lua_State* L) {
    const int count = lua_gettop(L);
    std::string line;
    for (int i = 1; i <= count; ++i) {
        if (i > 1) line += ' ';
        line += to_text(L, i);
    }
    log_raw(line);
    return 0;
}

int l_warn(lua_State* L) {
    const int count = lua_gettop(L);
    std::string line;
    for (int i = 1; i <= count; ++i) {
        if (i > 1) line += ' ';
        line += to_text(L, i);
    }
    LOG_WARN("%s", line.c_str());
    return 0;
}

int l_typeof(lua_State* L) {
    if (lua_type(L, 1) == LUA_TUSERDATA && lua_getmetatable(L, 1)) {
        luaL_getmetatable(L, kInstanceMeta);
        const bool is_instance = lua_rawequal(L, -1, -2) != 0;
        lua_pop(L, 2);
        if (is_instance) {
            lua_pushliteral(L, "Instance");
            return 1;
        }
    }
    lua_pushstring(L, lua_typename(L, lua_type(L, 1)));
    return 1;
}

int l_tick(lua_State* L) {
    FILETIME file_time;
    GetSystemTimeAsFileTime(&file_time);
    ULARGE_INTEGER value;
    value.LowPart = file_time.dwLowDateTime;
    value.HighPart = file_time.dwHighDateTime;
    // 100 ns ticks between 1601-01-01 and 1970-01-01.
    const double seconds = static_cast<double>(value.QuadPart - 116444736000000000ULL) / 1e7;
    lua_pushnumber(L, seconds);
    return 1;
}

int l_time(lua_State* L) {
    lua_pushnumber(L, g_host->now());
    return 1;
}

int l_http_request(lua_State* L) {
    luaL_checktype(L, 1, LUA_TTABLE);
    HttpRequest request;

    lua_getfield(L, 1, "Url");
    {
        std::size_t length = 0;
        const char* url = lua_tolstring(L, -1, &length);
        if (url) request.url = utf8_to_wide(std::string_view(url, length));
    }
    lua_pop(L, 1);

    lua_getfield(L, 1, "Method");
    {
        std::size_t length = 0;
        const char* method = lua_tolstring(L, -1, &length);
        if (method) request.method = utf8_to_wide(std::string_view(method, length));
    }
    lua_pop(L, 1);

    lua_getfield(L, 1, "Body");
    {
        std::size_t length = 0;
        const char* body = lua_tolstring(L, -1, &length);
        if (body) request.body.assign(body, length);
    }
    lua_pop(L, 1);

    lua_getfield(L, 1, "Headers");
    if (lua_type(L, -1) == LUA_TTABLE) {
        const int headers = lua_gettop(L);
        lua_pushnil(L);
        while (lua_next(L, headers)) {
            const char* name = lua_tostring(L, -2);
            const char* value = lua_tostring(L, -1);
            if (name && value) {
                request.headers.emplace_back(utf8_to_wide(name), utf8_to_wide(value));
            }
            lua_pop(L, 1);
        }
    }
    lua_pop(L, 1);

    const HttpResponse response = http_send(request);

    lua_createtable(L, 0, 4);
    lua_pushboolean(L, response.ok ? 1 : 0);
    lua_setfield(L, -2, "Success");
    lua_pushnumber(L, response.status);
    lua_setfield(L, -2, "StatusCode");
    lua_pushlstring(L, response.body.data(), response.body.size());
    lua_setfield(L, -2, "Body");
    lua_pushlstring(L, response.error.data(), response.error.size());
    lua_setfield(L, -2, "ErrorMessage");
    return 1;
}

// The method side in the loader's own Lua host: the loader is external
// (read-only), so client method calls only warn - they are called on the
// in-client executor's thread when the executor is running.
int l_destroy(lua_State* L) {
    LOG_WARN("Destroy: the loader is external (read-only); client method calls need the "
             "in-client executor");
    return 0;
}

int l_take_damage(lua_State* L) {
    LOG_WARN("TakeDamage: the loader is external (read-only); client method calls need the "
             "in-client executor");
    return 0;
}

int l_instance_new(lua_State* L) {
    LOG_WARN("Instance.new: the loader is external (read-only); creating instances needs the "
             "in-client executor");
    lua_pushnil(L);
    return 1;
}

// --- registration ------------------------------------------------------------

void register_instance_type(lua_State* L) {
    luaL_newmetatable(L, kInstanceMeta);

    lua_createtable(L, 0, 10);
    lua_pushcclosure(L, l_get_children, nullptr, 0);
    lua_setfield(L, -2, "GetChildren");
    lua_pushcclosure(L, l_get_descendants, nullptr, 0);
    lua_setfield(L, -2, "GetDescendants");
    lua_pushcclosure(L, l_find_first_child, nullptr, 0);
    lua_setfield(L, -2, "FindFirstChild");
    lua_pushcclosure(L, l_wait_for_child, nullptr, 0);
    lua_setfield(L, -2, "WaitForChild");
    lua_pushcclosure(L, l_get_full_name, nullptr, 0);
    lua_setfield(L, -2, "GetFullName");
    lua_pushcclosure(L, l_isa, nullptr, 0);
    lua_setfield(L, -2, "IsA");
    lua_pushcclosure(L, l_is_descendant_of, nullptr, 0);
    lua_setfield(L, -2, "IsDescendantOf");
    lua_pushcclosure(L, l_get_service, nullptr, 0);
    lua_setfield(L, -2, "GetService");
    lua_pushcclosure(L, l_http_get, nullptr, 0);
    lua_setfield(L, -2, "HttpGet");
    lua_pushcclosure(L, l_destroy, nullptr, 0);
    lua_setfield(L, -2, "Destroy");
    lua_pushcclosure(L, l_take_damage, nullptr, 0);
    lua_setfield(L, -2, "TakeDamage");

    lua_pushcclosure(L, l_instance_index, nullptr, 1);  // upvalue: the methods table
    lua_setfield(L, -2, "__index");
    lua_pushcclosure(L, l_instance_newindex, nullptr, 0);
    lua_setfield(L, -2, "__newindex");
    lua_pushcclosure(L, l_instance_tostring, nullptr, 0);
    lua_setfield(L, -2, "__tostring");
    lua_pushcclosure(L, l_instance_equal, nullptr, 0);
    lua_setfield(L, -2, "__eq");

    lua_pop(L, 1);
}

}  // namespace

void register_api(LuaHost& host, const Game& game) {
    g_host = &host;
    g_game = &game;
    lua_State* L = host.raw();
    if (!L) return;

    register_instance_type(L);

    lua_pushcclosure(L, l_print, nullptr, 0);
    lua_setglobal(L, "print");
    lua_pushcclosure(L, l_warn, nullptr, 0);
    lua_setglobal(L, "warn");
    lua_pushcclosure(L, l_typeof, nullptr, 0);
    lua_setglobal(L, "typeof");
    lua_pushcclosure(L, l_tick, nullptr, 0);
    lua_setglobal(L, "tick");
    lua_pushcclosure(L, l_time, nullptr, 0);
    lua_setglobal(L, "time");
    lua_pushcclosure(L, l_http_request, nullptr, 0);
    lua_setglobal(L, "http_request");

    lua_createtable(L, 0, 4);
    lua_pushcclosure(L, l_task_wait, nullptr, 0);
    lua_setfield(L, -2, "wait");
    lua_pushcclosure(L, l_task_spawn, nullptr, 0);
    lua_setfield(L, -2, "spawn");
    lua_pushcclosure(L, l_task_spawn, nullptr, 0);
    lua_setfield(L, -2, "defer");
    lua_pushcclosure(L, l_task_delay, nullptr, 0);
    lua_setfield(L, -2, "delay");
    lua_setglobal(L, "task");

    // Roblox-style shorthands.
    lua_pushcclosure(L, l_wait, nullptr, 0);
    lua_setglobal(L, "wait");
    lua_pushcclosure(L, l_spawn, nullptr, 0);
    lua_setglobal(L, "spawn");
    lua_pushcclosure(L, l_delay, nullptr, 0);
    lua_setglobal(L, "delay");

    lua_createtable(L, 0, 1);
    lua_pushcclosure(L, l_instance_new, nullptr, 0);
    lua_setfield(L, -2, "new");
    lua_setglobal(L, "Instance");

    if (game.data_model() != 0) {
        push_instance(L, game.data_model());
        lua_setglobal(L, "game");
        const std::uintptr_t workspace = game.find_first_child(game.data_model(), "Workspace", 1);
        if (workspace != 0) {
            push_instance(L, workspace);
            lua_setglobal(L, "workspace");
        }
    }
}

}  // namespace aether
