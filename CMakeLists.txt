cmake_minimum_required(VERSION 3.24)
project(aether LANGUAGES CXX)
# The resource compiler embeds the payload resource in aether.exe (below).
enable_language(RC)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
# A static runtime: the in-client executor image (aether-exec.dll) then imports
# only kernel32, which the client already has loaded.
set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")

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

# Everything but the entry points: shared by the single aether.exe, which is
# both the window app and the console version (src/entry.cpp picks one).
add_library(aether_core STATIC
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
  src/integrity.cpp
  src/scrub.cpp
  src/self_check.cpp
  src/reexec.cpp
  src/driver.cpp
  src/lua_host.cpp
  src/api.cpp
  src/http.cpp
  src/stealth.cpp
  src/audit.cpp)

target_include_directories(aether_core PUBLIC src)
target_link_libraries(aether_core PUBLIC Luau.VM Luau.Compiler winhttp version psapi advapi32)
target_compile_options(aether_core PRIVATE /W4 /permissive- /utf-8)

# The embedded payload: 50 MB of data in a resource, so the built aether.exe is
# about 50 MB on disk (about the size of an average Roblox executor). The
# resource is generated once at configure time and is not read at runtime.
set(AETHER_PAYLOAD_BYTES 52428800)
set(AETHER_PAYLOAD_BIN "${CMAKE_BINARY_DIR}/aether_payload.bin")
set(AETHER_PAYLOAD_RC "${CMAKE_BINARY_DIR}/aether_payload.rc")
if(NOT EXISTS "${AETHER_PAYLOAD_BIN}")
  find_program(AETHER_POWERSHELL NAMES powershell pwsh)
  if(AETHER_POWERSHELL)
    execute_process(
      COMMAND "${AETHER_POWERSHELL}" -NoProfile -ExecutionPolicy Bypass -Command
        "$p='${AETHER_PAYLOAD_BIN}'; $b=[byte[]]::new(${AETHER_PAYLOAD_BYTES}); $r=[System.Random]::new(50); $r.NextBytes($b); [IO.File]::WriteAllBytes($p,$b)"
      RESULT_VARIABLE AETHER_PAYLOAD_RESULT)
  endif()
  if(EXISTS "${AETHER_PAYLOAD_BIN}")
    file(SIZE "${AETHER_PAYLOAD_BIN}" AETHER_PAYLOAD_SIZE)
    if(AETHER_PAYLOAD_SIZE LESS AETHER_PAYLOAD_BYTES)
      file(REMOVE "${AETHER_PAYLOAD_BIN}")
    endif()
  endif()
  if(NOT EXISTS "${AETHER_PAYLOAD_BIN}")
    # Fallback when PowerShell is not there: a text filler of the same size.
    file(WRITE "${AETHER_PAYLOAD_BIN}" "")
    string(REPEAT "A" 65536 AETHER_PAYLOAD_BLOCK)
    foreach(AETHER_PAYLOAD_INDEX RANGE 1 800)
      file(APPEND "${AETHER_PAYLOAD_BIN}" "${AETHER_PAYLOAD_BLOCK}")
    endforeach()
  endif()
endif()
# A neutral resource name (no "aether" in the resource directory).
file(WRITE "${AETHER_PAYLOAD_RC}"
  "RuntimeBrokerPayload RCDATA \"${AETHER_PAYLOAD_BIN}\"\n")

# The single aether.exe: the window app when started with no arguments (no
# console window, Win32 controls only), the console version with arguments or
# with --cli (it attaches to the parent's console, or opens one if there is
# none).
add_executable(aether WIN32 src/entry.cpp src/main.cpp src/app_main.cpp
  "${AETHER_PAYLOAD_RC}")
target_link_libraries(aether PRIVATE aether_core user32 gdi32 shell32 comdlg32)
target_compile_options(aether PRIVATE /W4 /permissive- /utf-8)

# The in-client executor image: the Luau VM plus the small bootstrap entry,
# manual-mapped into the client by Aether (run aether_exec_entry).
add_library(aether-exec SHARED src/exec_payload.cpp)
target_link_libraries(aether-exec PRIVATE Luau.VM Luau.Compiler)
target_compile_options(aether-exec PRIVATE /W4 /permissive- /utf-8)
