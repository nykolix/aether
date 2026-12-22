// The in-client executor image: built as aether-exec.dll and manual-mapped into
// the client by Aether (src/payload.cpp). It carries the Luau VM plus a small
// bootstrap: it starts a Luau state, runs the built-in test script
// print("aether") and writes what it printed into the shared mailbox, then
// waits until Aether writes the stop flag.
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
    const std::size_t limit = sizeof(g_mailbox->error) - 1;
    const std::size_t take = length < limit ? length : limit;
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

void run_executor(AETHER_EXEC_MAILBOX* box) {
    g_mailbox = box;

    lua_State* L = luaL_newstate();
    if (L == nullptr) {
        record_error("luaL_newstate failed");
        return;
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
        return;
    }
    const int load_status = luau_load(L, "=executor", bytecode, bytecode_size, 0);
    std::free(bytecode);
    if (load_status != 0) {
        const char* message = lua_tostring(L, -1);
        record_error(message != nullptr ? message : "luau_load failed");
        lua_close(L);
        return;
    }
    const int call_status = lua_pcall(L, 0, 0, 0);
    if (call_status != 0) {
        const char* message = lua_tostring(L, -1);
        record_error(message != nullptr ? message : "lua_pcall failed");
        lua_close(L);
        return;
    }
    box->loaded = 1;

    // Stay alive until Aether writes the stop flag, then end the thread.
    while (box->stop == 0) Sleep(10);
    lua_close(L);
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
