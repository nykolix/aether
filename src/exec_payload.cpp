// The in-client executor image: built as aether-exec.dll and manual-mapped into
// the client by Aether (src/payload.cpp). It carries the Luau VM plus a small
// bootstrap entry: it starts a Luau state, runs the built-in test script
// print("aether") and writes what it printed into the shared mailbox, then
// waits until Aether writes the stop flag.

#include "exec_mailbox.h"

#include <windows.h>

#include <lua.h>
#include <luacode.h>
#include <lualib.h>

#include <cstdlib>
#include <cstring>

namespace {

AETHER_EXEC_MAILBOX* g_mailbox = nullptr;

void append_output(const char* text, std::size_t length) {
    if (g_mailbox == nullptr || text == nullptr || length == 0) return;
    const std::size_t room = sizeof(g_mailbox->output) - 1 - g_mailbox->output_length;
    if (room == 0) return;
    const std::size_t take = length < room ? length : room;
    std::memcpy(g_mailbox->output + g_mailbox->output_length, text, take);
    g_mailbox->output_length += static_cast<std::uint32_t>(take);
    g_mailbox->output[g_mailbox->output_length] = '\0';
}

void append_text(const char* text) {
    if (text != nullptr) append_output(text, std::strlen(text));
}

void record_error(const char* text) {
    if (g_mailbox == nullptr) return;
    g_mailbox->failed = 1;
    if (text == nullptr) return;
    const std::size_t length = std::strlen(text);
    const std::size_t take = length < sizeof(g_mailbox->error) - 1 ? length : sizeof(g_mailbox->error) - 1;
    std::memcpy(g_mailbox->error, text, take);
    g_mailbox->error[take] = '\0';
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

}  // namespace

// The entry point the injected thread starts at (rcx = the mailbox address).
extern "C" __declspec(dllexport) unsigned long __stdcall AetherExecMain(void* mailbox) {
    auto* box = static_cast<AETHER_EXEC_MAILBOX*>(mailbox);
    if (box == nullptr || box->magic != AETHER_EXEC_MAILBOX_MAGIC) return 0;
    g_mailbox = box;

    lua_State* L = luaL_newstate();
    if (L == nullptr) {
        record_error("luaL_newstate failed");
        return 0;
    }
    luaL_openlibs(L);
    lua_pushcclosure(L, executor_print, "print", 0);
    lua_setglobal(L, "print");

    const char* test = "print(\"aether\")";
    lua_CompileOptions options{};
    std::size_t bytecode_size = 0;
    char* bytecode = luau_compile(test, std::strlen(test), &options, &bytecode_size);
    if (bytecode == nullptr) {
        record_error("luau_compile failed");
        lua_close(L);
        return 0;
    }
    const int load_status = luau_load(L, "=executor", bytecode, bytecode_size, 0);
    std::free(bytecode);
    if (load_status != 0) {
        const char* message = lua_tostring(L, -1);
        record_error(message != nullptr ? message : "luau_load failed");
        lua_close(L);
        return 0;
    }
    const int call_status = lua_pcall(L, 0, 0, 0);
    if (call_status != 0) {
        const char* message = lua_tostring(L, -1);
        record_error(message != nullptr ? message : "lua_pcall failed");
        lua_close(L);
        return 0;
    }
    box->loaded = 1;

    // Stay alive until Aether writes the stop flag, then end the thread.
    while (box->stop == 0) Sleep(10);
    lua_close(L);
    g_mailbox = nullptr;
    return 0;
}
