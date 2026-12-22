// Shared between Aether (src/payload.cpp) and the in-client executor image
// (src/exec_payload.cpp, built as aether-exec.dll): the mailbox in the client's
// memory. Aether asks for a script by writing script / script_length and then a
// new request_id; the executor runs it in its Luau state and writes the prints
// (output, output_length) and errors (error) back with the same request id in
// request_state.
#pragma once

#include <stdint.h>

// Set by Aether before the executor thread starts; the executor leaves it as is.
#define AETHER_EXEC_MAILBOX_MAGIC 0x58454341u

// request_state values.
#define AETHER_EXEC_STATE_IDLE 0u
#define AETHER_EXEC_STATE_RUNNING 1u
#define AETHER_EXEC_STATE_DONE 2u
#define AETHER_EXEC_STATE_FAILED 3u

// The largest script the mailbox carries (script is 12288 bytes with its NUL).
#define AETHER_EXEC_MAX_SCRIPT 12287u

typedef struct _AETHER_EXEC_MAILBOX {
    uint32_t magic;          // 0x00  AETHER_EXEC_MAILBOX_MAGIC
    uint32_t loaded;         // 0x04  1 when the Luau state is up
    uint32_t failed;         // 0x08  1 when the executor itself failed (see error)
    uint32_t stop;           // 0x0C  Aether writes 1 to stop the executor thread
    uint32_t output_length;  // 0x10  bytes written in output
    uint32_t request_id;     // 0x14  Aether writes a new nonzero id to run a script
    uint32_t request_state;  // 0x18  AETHER_EXEC_STATE_*
    uint32_t script_length;  // 0x1C  bytes of script to run
    uint32_t reserved;       // 0x20
    uint32_t reserved2;      // 0x24
    char error[256];         // 0x28  why the script or the executor failed
    char output[1024];       // 0x128 what the script printed
    char script[12288];      // 0x528 the script to run (NUL padded)
} AETHER_EXEC_MAILBOX;
