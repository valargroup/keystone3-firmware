#ifndef _PQ_BENCH_H
#define _PQ_BENCH_H

#include "stdint.h"
#include "stdbool.h"
#include "librust_c.h"

#ifdef FEATURE_PQ_BENCH

// Hash-based signature benchmark: times key generation, signing and verification of 192-bit
// leanSphincs, plus SHA-256 and SHA-512 on their own (the Rust side is rust/apps/pq_bench).

#define PQ_BENCH_ALL_SCHEMES        (-1)
#define PQ_BENCH_MAX_SCHEMES        32
// One round per run: a Run press does one key generation, one signature and one verification.
#define PQ_BENCH_DEFAULT_ITERATIONS 1

// Run options, to find where time goes on the device. With none set the stack and the
// schemes' heap allocations are in PSRAM and the task runs below every other task.
#define PQ_BENCH_STACK_ON_CHIP      (1u << 0)   // stack in on-chip SRAM
#define PQ_BENCH_HIGH_PRIORITY      (1u << 1)   // above the UI, USB and touch tasks
#define PQ_BENCH_HEAP_ON_CHIP       (1u << 2)   // Rust allocations in on-chip SRAM
#define PQ_BENCH_DEFAULT_OPTIONS    PQ_BENCH_STACK_ON_CHIP

typedef enum {
    PQ_BENCH_IDLE,
    PQ_BENCH_RUNNING,
    PQ_BENCH_DONE,
} PqBenchState_t;

typedef struct {
    uint32_t scheme;
    int32_t status;             // PQ_BENCH_OK or a negative PQ_BENCH_* code
    uint32_t options;           // PQ_BENCH_* option bits of the run
    PqBenchReport report;
} PqBenchResult_t;

// The latest result of every scheme, and the step running now, kept in SPI flash so it
// survives a reset. The device writes it before every step, so after a crash it names the
// step that was running.
typedef struct {
    uint32_t magic;
    uint32_t running;           // 1 from the start of a scheme's run until it finishes
    uint32_t scheme;            // the scheme running, or last run
    uint32_t step;              // 0 keygen, 1 sign, 2 verify
    uint32_t iteration;         // counted from 0
    uint32_t iterations;
    uint32_t options;           // of the run in progress, or last run
    uint32_t finished;          // bit i set: results[i] holds scheme i's latest run
    PqBenchResult_t results[PQ_BENCH_MAX_SCHEMES];  // indexed by scheme
} PqBenchRecord_t;

// Starts a run of one scheme, or all of them in turn with PQ_BENCH_ALL_SCHEMES. iterations == 0 uses
// PQ_BENCH_DEFAULT_ITERATIONS; options is a set of the PQ_BENCH_* option bits above. On the device the run happens on its own task and results also
// go to the UART as CSV; the simulator runs it before returning. Returns false when a run is
// already in progress or the task cannot be created.
bool PqBenchStart(int32_t scheme, uint32_t iterations, uint32_t options);

PqBenchState_t PqBenchGetState(void);

// Why the last PqBenchStart call returned false, for the screen; empty otherwise.
const char *PqBenchGetError(void);

// The record, loaded from flash on first use. While a run is in progress it shows the step
// running now; when no run is in progress and record->running is set, the device reset during
// that step. Returns NULL when nothing has run yet.
const PqBenchRecord_t *PqBenchGetRecord(void);

// True on the benchmark's task when the run keeps its Rust allocations in PSRAM, that is
// without PQ_BENCH_HEAP_ON_CHIP.
bool PqBenchHeapInPsram(void);

// "on-chip stack, PSRAM heap, low priority" and the like, for the screen and the UART log.
const char *PqBenchOptionsText(uint32_t options);

// "keygen", "sign" or "verify".
const char *PqBenchStepName(uint32_t step);

// Reads a row's data file (for the Rust side) at `path` into `buf`, which holds `len` bytes, or
// with `buf` NULL only finds its size. Returns the file's size, or -1 if it cannot be read whole.
// The device reads the SD card ("0:/..."); the simulator has none and always returns -1.
int32_t pq_bench_read_file(const char *path, uint8_t *buf, uint32_t len);

// A sampling profiler for one row, called from the Rust side. start returns false when it cannot
// run (the simulator, or no PSRAM for its table); stage sets the stage later samples count under;
// finish writes the table to `path` on the SD card, logs a PQPROF summary, and returns 0 when the
// file was written. PqBenchProfileTick runs from the SysTick handler.
bool pq_bench_profile_start(void);
void pq_bench_profile_stage(uint32_t stage);
int32_t pq_bench_profile_finish(const char *path);
void PqBenchProfileTick(void);

// The largest allocation the Rust heap can take now: the PSRAM heap's largest free block, or 0
// when the bench heap is on-chip. Device only; the Rust side sizes the Hinoki row-image cache by it.
size_t pq_bench_heap_largest_free(void);

#endif

#endif
