// The in-client executor image: built as aether-exec.dll and manual-mapped into
// the client by Aether (src/payload.cpp). It carries the Luau VM plus a small
// bootstrap: it starts one Luau state (kept between scripts), runs each script
// Aether writes into the shared mailbox (by request id) in a coroutine so
// task.wait yields, and writes the prints or the error back with the same id.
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
lua_State* g_state = nullptr;
ULONGLONG g_wake_ms = 0;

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

void copy_error(const char* text) {
    if (g_mailbox == nullptr || text == nullptr) return;
    const std::size_t length = std::strlen(text);
    const std::size_t limit = sizeof(g_mailbox->error) - 1;
    const std::size_t take = length < limit ? length : limit;
    std::memcpy(g_mailbox->error, text, take);
    g_mailbox->error[take] = '\0';
}

// The script (or the executor) failed: the answer carries the error.
void fail_request(const char* text) {
    if (g_mailbox == nullptr) return;
    g_mailbox->request_state = AETHER_EXEC_STATE_FAILED;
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
// coroutine after the wait and passes back the time that passed.
int executor_wait(lua_State* L) {
    const double seconds = luaL_optnumber(L, 1, 0.0);
    ULONGLONG wait_ms = seconds > 0.0 ? static_cast<ULONGLONG>(seconds * 1000.0) : 0;
    if (wait_ms > 60000) wait_ms = 60000;
    g_wake_ms = GetTickCount64() + wait_ms;
    return lua_yield(L, 0);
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
}

void run_script() {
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

void run_executor(AETHER_EXEC_MAILBOX* box) {
    g_mailbox = box;
    setup_state();
    if (g_state == nullptr) {
        box->failed = 1;
        copy_error("luaL_newstate failed");
        return;
    }
    box->loaded = 1;

    // One Luau state for the whole run: each request id runs its script in it.
    std::uint32_t last_request = box->request_id;
    while (box->stop == 0) {
        const std::uint32_t id = box->request_id;
        if (id != 0 && id != last_request) {
            last_request = id;
            run_script();
        } else {
            Sleep(5);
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
