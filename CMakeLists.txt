cmake_minimum_required(VERSION 3.24)
project(aether LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

if (NOT WIN32 OR NOT CMAKE_SIZEOF_VOID_P EQUAL 8)
  message(FATAL_ERROR "aether builds only for 64-bit Windows.")
endif()

# Luau (the Lua dialect Roblox uses) is fetched at configure time so the repo
# stays small. The first configure needs network access.
include(FetchContent)
set(LUAU_BUILD_CLI OFF CACHE BOOL "" FORCE)
set(LUAU_BUILD_TESTS OFF CACHE BOOL "" FORCE)
set(LUAU_BUILD_WEB OFF CACHE BOOL "" FORCE)
set(LUAU_BUILD_BENCH OFF CACHE BOOL "" FORCE)
set(LUAU_WERROR OFF CACHE BOOL "" FORCE)
set(LUAU_ENABLE_ASSERT OFF CACHE BOOL "" FORCE)
FetchContent_Declare(luau
  GIT_REPOSITORY https://github.com/luau-lang/luau.git
  GIT_TAG master
  GIT_SHALLOW TRUE)
FetchContent_MakeAvailable(luau)

add_executable(aether
  src/main.cpp
  src/syscall.cpp
  src/process.cpp
  src/scan.cpp
  src/roblox.cpp
  src/session.cpp
  src/inject.cpp
  src/payload.cpp
  src/profile.cpp
  src/dashboard.cpp
  src/tree.cpp
  src/disguise.cpp
  src/guard_watch.cpp
  src/markers.cpp
  src/scrub.cpp
  src/self_check.cpp
  src/reexec.cpp
  src/driver.cpp
  src/lua_host.cpp
  src/api.cpp
  src/http.cpp
  src/stealth.cpp)

target_include_directories(aether PRIVATE src)
target_link_libraries(aether PRIVATE Luau.VM Luau.Compiler winhttp version psapi advapi32)
target_compile_options(aether PRIVATE /W4 /permissive- /utf-8)
