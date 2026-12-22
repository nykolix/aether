// Shared between Aether (src/payload.cpp) and the in-client executor image
// (src/exec_payload.cpp, built as aether-exec.dll): the mailbox in one page of
// the client's memory that the executor writes its result into.
#pragma once

#include <stdint.h>

// Set by Aether before the executor thread starts; the executor leaves it as is.
#define AETHER_EXEC_MAILBOX_MAGIC 0x58454341u

typedef struct _AETHER_EXEC_MAILBOX {
    uint32_t magic;          // 0x00  AETHER_EXEC_MAILBOX_MAGIC
    uint32_t loaded;         // 0x04  1 when the Luau state started and the test ran
    uint32_t failed;         // 0x08  1 when the executor failed (see error)
    uint32_t stop;           // 0x0C  Aether writes 1 to stop the executor thread
    uint32_t output_length;  // 0x10  bytes written in output
    uint32_t reserved;       // 0x14
    char output[512];        // 0x18  what the test script printed
    char error[256];         // 0x218 why it failed
} AETHER_EXEC_MAILBOX;
