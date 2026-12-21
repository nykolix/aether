#include "lua_host.hpp"

#include "api.hpp"
#include "log.hpp"

#include <lua.h>
#include <luacode.h>
#include <lualib.h>

namespace aether {

LuaHost::LuaHost(const Game& game) : origin_(std::chrono::steady_clock::now()) {
    main_ = luaL_newstate();
    if (!main_) return;
    luaL_openlibs(main_);
    register_api(*this, game);
}

LuaHost::~LuaHost() {
    if (!main_) return;
    for (auto& task : tasks_) {
        if (task.ref != 0) luaL_unref(main_, LUA_REGISTRYINDEX, task.ref);
    }
    lua_close(main_);
}

double LuaHost::now() const {
    const std::chrono::duration<double> elapsed = std::chrono::steady_clock::now() - origin_;
    return elapsed.count();
}

bool LuaHost::execute(std::string_view name, std::string_view source, std::string& error) {
    if (!main_) {
        error = "the Lua state was not created";
        return false;
    }

    lua_CompileOptions options{};
    options.optimizationLevel = 1;
    options.debugLevel = 1;
    std::size_t bytecode_size = 0;
    char* bytecode =
        luau_compile(source.data(), source.size(), &options, &bytecode_size);
    if (!bytecode) {
        error = "out of memory while compiling";
        return false;
    }

    lua_State* co = lua_newthread(main_);
    const int ref = luaL_ref(main_, LUA_REGISTRYINDEX);
    const std::string chunk_name(name);
    const int load_status = luau_load(co, chunk_name.c_str(), bytecode, bytecode_size, 0);
    std::free(bytecode);
    if (load_status != 0) {
        const char* message = lua_tostring(co, -1);
        error = message ? std::string(message) : "compile error";
        luaL_unref(main_, LUA_REGISTRYINDEX, ref);
        return false;
    }

    Task task;
    task.co = co;
    task.ref = ref;
    tasks_.push_back(std::move(task));
    const std::size_t index = tasks_.size() - 1;
    if (!resume_at(index, &error)) return false;
    return true;
}

void LuaHost::suspend(lua_State* co, double seconds) {
    const std::size_t index = find_task(co);
    if (index == tasks_.size()) return;
    tasks_[index].wake = now() + seconds;
    tasks_[index].resumed_at = now();
}

void LuaHost::adopt(lua_State* co, int ref, double delay_seconds) {
    if (!main_ || !co) {
        if (main_ && ref != 0) luaL_unref(main_, LUA_REGISTRYINDEX, ref);
        return;
    }
    Task task;
    task.co = co;
    task.ref = ref;
    task.wake = now() + (delay_seconds > 0.0 ? delay_seconds : 0.0);
    tasks_.push_back(std::move(task));
    if (delay_seconds <= 0.0) resume_at(tasks_.size() - 1, nullptr);
}

bool LuaHost::resume_at(std::size_t index, std::string* error) {
    if (index >= tasks_.size() || tasks_[index].done) return false;
    lua_State* co = tasks_[index].co;
    const bool started = tasks_[index].started;
    const double elapsed = started ? now() - tasks_[index].resumed_at : 0.0;
    tasks_[index].started = true;

    int nargs = 0;
    if (started) {
        lua_pushnumber(co, elapsed);
        nargs = 1;
    }
    const int status = lua_resume(co, nullptr, nargs);

    Task& task = tasks_[index];  // re-fetch: a script may have spawned more tasks
    if (status == LUA_YIELD) {
        if (task.wake <= now()) task.wake = now() + 0.005;  // yielded without a duration
        return true;
    }
    task.done = true;
    if (status == LUA_OK) return true;

    const char* message = lua_tostring(co, -1);
    task.error = message ? message : "lua error";
    if (error) *error = task.error;
    LOG_ERR("%s", task.error.c_str());
    return false;
}

std::size_t LuaHost::find_task(lua_State* co) const {
    for (std::size_t i = 0; i < tasks_.size(); ++i) {
        if (tasks_[i].co == co) return i;
    }
    return tasks_.size();
}

void LuaHost::pump() {
    const double time = now();
    const std::size_t count = tasks_.size();
    for (std::size_t i = 0; i < count; ++i) {
        if (tasks_[i].done) continue;
        if (tasks_[i].wake > time) continue;
        resume_at(i, nullptr);
    }
}

bool LuaHost::idle() const {
    for (const auto& task : tasks_) {
        if (!task.done) return false;
    }
    return true;
}

}  // namespace aether
