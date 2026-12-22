// Shared between Aether (src/payload.cpp) and the in-client executor image
// (src/exec_payload.cpp, built as aether-exec.dll): the mailbox in the client's
// memory. Aether asks for a script by writing script / script_length, the write
// API's offsets and root instances (AETHER_EXEC_API) and then a new request_id;
// the executor runs it in its Luau state and writes the prints (output,
// output_length) and errors (error) back with the same request id in
// request_state. Background loops have their own request slots
// (AETHER_EXEC_LOOP_SLOT): each with its own request id, prints, write count,
// loop state and error, so several loops can run at once. The executor also
// writes back the writes it made, its own thread id, the neutral name it set
// for its thread (empty when it could not set one) and the client method calls
// it made (the thread inside the client).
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

// The write API's offsets and root instances: the instance fields and property
// offsets (relative to an instance pointer, -1 when unknown), the DataModel
// and Workspace addresses and the client's method addresses Instance:Destroy and
// Humanoid:TakeDamage (0 when unknown, found by the signature scan). Aether
// fills this before it writes a request id.
typedef struct _AETHER_EXEC_API {
    uint64_t datamodel;   // 0x00  the DataModel instance address (0: none)
    uint64_t workspace;   // 0x08  the Workspace instance address (0: none)
    int64_t name;         // 0x10  offsets of the instance fields; -1 = unknown
    int64_t parent;       // 0x18
    int64_t children;     // 0x20
    int64_t class_name;   // 0x28
    int64_t position;     // 0x30  offsets of the writable properties
    int64_t size;         // 0x38
    int64_t color;        // 0x40
    int64_t health;       // 0x48
    int64_t max_health;   // 0x50
    int64_t walkspeed;    // 0x58
    int64_t anchored;      // 0x60  Part.Anchored (one byte)
    int64_t jump_power;    // 0x68  Humanoid.JumpPower (one float)
    int64_t jump;          // 0x70  Humanoid.Jump (one byte)
    uint64_t destroy;      // 0x78  the client's Instance:Destroy (0: unknown)
    uint64_t take_damage;  // 0x80  the client's Humanoid:TakeDamage (0: unknown)
} AETHER_EXEC_API;

// A background loop's own request slot: its own request id, prints, write
// count, loop state and error, so several loops can run at once. Aether starts
// a loop by writing the script (after the API block) and the slot's request id;
// the executor keeps the slot's active flag as long as the loop runs and writes
// its prints, writes, state and error here. Aether stops one loop with its stop
// flag.
#define AETHER_EXEC_LOOP_SLOTS 4u
typedef struct _AETHER_EXEC_LOOP_SLOT {
    uint32_t request_id;     // 0x00  Aether writes a new nonzero id to start this loop
    uint32_t active;         // 0x04  1 while the loop runs (the executor keeps it)
    uint32_t stop;           // 0x08  Aether writes 1 to stop this loop
    uint32_t request_state;  // 0x0C  AETHER_EXEC_STATE_* for this loop
    uint32_t output_length;  // 0x10  bytes written in output
    uint32_t writes;         // 0x14  writes the loop made
    char error[256];         // 0x18  why the loop failed
    char output[1024];       // 0x118 what the loop printed
} AETHER_EXEC_LOOP_SLOT;

typedef struct _AETHER_EXEC_MAILBOX {
    uint32_t magic;          // 0x00  AETHER_EXEC_MAILBOX_MAGIC
    uint32_t loaded;         // 0x04  1 when the Luau state is up
    uint32_t failed;         // 0x08  1 when the executor itself failed (see error)
    uint32_t stop;           // 0x0C  Aether writes 1 to stop the executor thread
    uint32_t output_length;  // 0x10  bytes written in output
    uint32_t request_id;     // 0x14  Aether writes a new nonzero id to run a script
    uint32_t request_state;  // 0x18  AETHER_EXEC_STATE_*
    uint32_t script_length;  // 0x1C  bytes of script to run
    uint32_t writes;         // 0x20  writes the executor's thread made (properties, Instance.new)
    uint32_t thread_id;      // 0x24  the executor thread's id inside the client
    uint32_t calls;          // 0x28  client method calls the executor's thread made
    char thread_name[32];    // 0x2C  the name the executor set for its thread (empty: not set)
    char error[256];         // 0x4C  why the script or the executor failed
    char output[1024];       // 0x14C what the script printed
    char script[12288];      // 0x54C the script to run (NUL padded)
    AETHER_EXEC_API api;     // the write API's offsets and root instances
    AETHER_EXEC_LOOP_SLOT loops[AETHER_EXEC_LOOP_SLOTS];  // the loops' request slots
} AETHER_EXEC_MAILBOX;
