#pragma once

namespace aether {

class Game;
class LuaHost;

// Registers `game`, `workspace`, instance proxies, the `task` library and the rest
// of the API on the host's Luau state.
void register_api(LuaHost& host, const Game& game);

}  // namespace aether
