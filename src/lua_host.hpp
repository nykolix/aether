#pragma once

#include "common.hpp"

struct lua_State;

namespace aether {

class Game;

// Runs scripts in Roblox's Lua dialect (Luau) in this process, outside the game.
// Scripts run in coroutines so `task.wait` yields instead of blocking everything.
class LuaHost {
public:
    explicit LuaHost(const Game& game);
    ~LuaHost();
    LuaHost(const LuaHost&) = delete;
    LuaHost& operator=(const LuaHost&) = delete;

    lua_State* raw() const { return main_; }
    double now() const;

    bool execute(std::string_view name, std::string_view source, std::string& error);
    void pump();
    bool idle() const;

    // Called by the API when a script yields in task.wait.
    void suspend(lua_State* co, double seconds);
    // Anchors and starts a coroutine created by task.spawn / task.defer.
    void adopt(lua_State* co, int ref, double delay_seconds = 0.0);

private:
    struct Task {
        lua_State* co = nullptr;
        int ref = 0;  // registry reference keeping the thread alive
        double wake = 0.0;
        double resumed_at = 0.0;
        bool started = false;
        bool done = false;
        std::string error;
    };

    bool resume_at(std::size_t index, std::string* error);
    std::size_t find_task(lua_State* co) const;

    lua_State* main_ = nullptr;
    std::vector<Task> tasks_;
    std::chrono::steady_clock::time_point origin_;
};

}  // namespace aether
