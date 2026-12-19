#include "pq_bench.h"

#ifdef FEATURE_PQ_BENCH

#include "stdio.h"
#include "string.h"

#ifdef COMPILE_SIMULATOR
#include <time.h>
#else
#include "cmsis_os.h"
#include "FreeRTOS.h"
#include "task.h"
#include "mhscpu.h"
#include "psram_heap_4.h"
#include "drv_gd25qxx.h"
#include "screen_manager.h"
#include "flash_address.h"
#include "log.h"
#include "ff.h"
#endif

// Signatures are signed into heap memory, so the deepest scheme uses about 31 KB of stack on
// the Mac (Bonsai); the on-chip stack leaves room for deeper configurations. The PSRAM stack
// keeps the size the old on-stack signing needed, to compare against earlier runs. Each stack is
// allocated on its first run and kept for later ones.
#define PQ_BENCH_ON_CHIP_STACK_BYTES    (64 * 1024)
#define PQ_BENCH_PSRAM_STACK_BYTES      (240 * 1024)
// Below the watchdog and command tasks (Realtime7), above everything else.
#define PQ_BENCH_HIGH_PRIORITY_LEVEL    osPriorityRealtime
// Bumped whenever the scheme list changes, so results kept by an older build are not shown
// against the wrong scheme.
#define PQ_BENCH_RECORD_MAGIC           0x50514239  // "PQB9"

static volatile PqBenchState_t g_pqBenchState = PQ_BENCH_IDLE;
static int32_t g_pqBenchScheme;
static uint32_t g_pqBenchIterations;
static uint32_t g_pqBenchOptions;
static char g_pqBenchError[96];
static PqBenchRecord_t g_pqBenchRecord;
static bool g_pqBenchRecordLoaded;

#ifdef COMPILE_SIMULATOR

static uint64_t PqBenchNowNs(void)
{
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    return (uint64_t)now.tv_sec * 1000000000ULL + (uint64_t)now.tv_nsec;
}

static void LoadRecord(void)
{
}

// The simulator has no SD card, so a row that reads a data file fails verification there.
int32_t pq_bench_read_file(const char *path, uint8_t *buf, uint32_t len)
{
    (void)path;
    (void)buf;
    (void)len;
    return -1;
}

// The simulator has no SysTick to sample from, so it never profiles.
bool pq_bench_profile_start(void)
{
    return false;
}

void pq_bench_profile_stage(uint32_t stage)
{
    (void)stage;
}

int32_t pq_bench_profile_finish(const char *path)
{
    (void)path;
    return -1;
}

static void SaveRecord(void)
{
}

#else

// Time from the OS tick plus the SysTick countdown inside the current tick. The cycle counter
// does not run on the MH1903, but SysTick always does: it drives the 1 ms OS tick, and its
// countdown splits each tick into LOAD + 1 counts, which gives sub-microsecond resolution.
static uint64_t PqBenchNowNs(void)
{
    static uint64_t last;
    uint32_t tick, load, remaining;
    uint64_t now;

    // Read again if the tick moved on between the two reads, so the countdown belongs to the tick.
    do {
        tick = osKernelGetTickCount();
        load = SysTick->LOAD;
        remaining = SysTick->VAL;
    } while (tick != osKernelGetTickCount());
    now = (uint64_t)tick * 1000000ULL + (uint64_t)(load - remaining) * 1000000ULL / (load + 1);
    // The countdown restarts a moment before the tick interrupt counts the new tick; never step
    // back across that gap, or a step's time would go negative.
    if (now < last) {
        now = last;
    }
    last = now;
    return now;
}

int32_t pq_bench_read_file(const char *path, uint8_t *buf, uint32_t len)
{
    FIL fp;
    UINT got = 0;
    if (f_open(&fp, path, FA_OPEN_EXISTING | FA_READ) != FR_OK) {
        return -1;
    }
    FSIZE_t size = f_size(&fp);
    FRESULT res = FR_OK;
    if (buf != NULL) {
        res = len == size ? f_read(&fp, buf, len, &got) : FR_INVALID_PARAMETER;
    }
    f_close(&fp);
    if (res != FR_OK || (buf != NULL && got != len) || size > INT32_MAX) {
        return -1;
    }
    return (int32_t)size;
}

static void LoadRecord(void)
{
    Gd25FlashReadBuffer(SPI_FLASH_ADDR_PQ_BENCH, (uint8_t *)&g_pqBenchRecord, sizeof(g_pqBenchRecord));
}

static void SaveRecord(void)
{
    Gd25FlashSectorErase(SPI_FLASH_ADDR_PQ_BENCH);
    Gd25FlashWriteBuffer(SPI_FLASH_ADDR_PQ_BENCH, (const uint8_t *)&g_pqBenchRecord, sizeof(g_pqBenchRecord));
}

#endif

// Refuse to run with a clock that stands still, which would report every step as 0.
static bool PqBenchClockRuns(void)
{
    uint64_t first = PqBenchNowNs();
    for (volatile uint32_t i = 0; i < 10000; i++) {
    }
    return PqBenchNowNs() > first;
}

_Static_assert(sizeof(PqBenchRecord_t) <= 0x1000, "the record must fit one flash sector");

static void EnsureRecordLoaded(void)
{
    if (g_pqBenchRecordLoaded) {
        return;
    }
    g_pqBenchRecordLoaded = true;
    LoadRecord();
    if (g_pqBenchRecord.magic != PQ_BENCH_RECORD_MAGIC ||
            g_pqBenchRecord.scheme >= pq_bench_scheme_count() || g_pqBenchRecord.step > 2) {
        memset(&g_pqBenchRecord, 0, sizeof(g_pqBenchRecord));
        return;
    }
    if (g_pqBenchRecord.running) {
        printf("pqbench,last_run_reset_during,%s,%s,%lu,%lu,%s\r\n", pq_bench_scheme_name(g_pqBenchRecord.scheme),
               PqBenchStepName(g_pqBenchRecord.step), (unsigned long)g_pqBenchRecord.iteration + 1,
               (unsigned long)g_pqBenchRecord.iterations, PqBenchOptionsText(g_pqBenchRecord.options));
    }
}

// Prints a line to the UART and, on the device, also writes it to the system log, which
// Settings > About > Export System Log copies to the microSD card. Lines start with a token
// (PQRUN, PQTRACE, PQRESULT, PQMEM) so `strings Log_*.bin | grep PQ` finds them.
static void PqBenchLog(const char *line)
{
    printf("%s\r\n", line);
#ifndef COMPILE_SIMULATOR
    WriteLogFormat(EVENT_ID_PQ_BENCH, "%s", line);
#endif
}

static unsigned long ToMicros(uint64_t ns)
{
    return (unsigned long)(ns / 1000);
}

static void PrintResult(const PqBenchResult_t *result)
{
    const PqBenchReport *r = &result->report;
    const char *name = pq_bench_scheme_name(result->scheme);

    char line[192];

    if (result->status != PQ_BENCH_OK) {
        printf("pqbench,%s,error,%d\r\n", name, (int)result->status);
        snprintf(line, sizeof(line), "PQRESULT %s error=%d", name, (int)result->status);
        PqBenchLog(line);
        return;
    }
    printf("pqbench,%s,%lu,%lu,%lu,%lu,%lu,%lu,%lu,%lu,%lu,%lu,%lu,%lu\r\n", name,
           (unsigned long)r->iterations,
           ToMicros(r->keygen.median_ns), ToMicros(r->keygen.min_ns), ToMicros(r->keygen.max_ns),
           ToMicros(r->sign.median_ns), ToMicros(r->sign.min_ns), ToMicros(r->sign.max_ns),
           ToMicros(r->verify.median_ns), ToMicros(r->verify.min_ns), ToMicros(r->verify.max_ns),
           (unsigned long)r->signature_bytes, (unsigned long)r->public_key_bytes);
    snprintf(line, sizeof(line), "PQRESULT %s n=%lu keygen_us=%lu sign_us=%lu verify_us=%lu sig=%lu pk=%lu", name,
             (unsigned long)r->iterations, ToMicros(r->keygen.median_ns), ToMicros(r->sign.median_ns),
             ToMicros(r->verify.median_ns), (unsigned long)r->signature_bytes, (unsigned long)r->public_key_bytes);
    PqBenchLog(line);
}

// Called before each step, outside the timed part. Saving the step first means a reset
// during it leaves the step in flash.
static void PqBenchProgress(uint32_t step, uint32_t iteration)
{
    g_pqBenchRecord.step = step;
    g_pqBenchRecord.iteration = iteration;
    SaveRecord();
    printf("pqbench,step,%s,%s,%lu,%lu\r\n", pq_bench_scheme_name(g_pqBenchRecord.scheme), PqBenchStepName(step),
           (unsigned long)iteration + 1, (unsigned long)g_pqBenchRecord.iterations);
}

static void PqBenchRun(void)
{
    uint32_t first = 0, last = pq_bench_scheme_count() - 1;

    if (g_pqBenchScheme != PQ_BENCH_ALL_SCHEMES) {
        first = last = (uint32_t)g_pqBenchScheme;
    }
    if (g_pqBenchRecord.magic != PQ_BENCH_RECORD_MAGIC) {
        memset(&g_pqBenchRecord, 0, sizeof(g_pqBenchRecord));
        g_pqBenchRecord.magic = PQ_BENCH_RECORD_MAGIC;
    }
    g_pqBenchRecord.iterations = g_pqBenchIterations;
    g_pqBenchRecord.options = g_pqBenchOptions;
    printf("pqbench,options,%s\r\n", PqBenchOptionsText(g_pqBenchOptions));
    char line[160];
    snprintf(line, sizeof(line), "PQRUN schemes=%s iterations=%lu options=\"%s\"",
             g_pqBenchScheme == PQ_BENCH_ALL_SCHEMES ? "all" : pq_bench_scheme_name((uint32_t)g_pqBenchScheme),
             (unsigned long)g_pqBenchIterations, PqBenchOptionsText(g_pqBenchOptions));
    PqBenchLog(line);
    printf("pqbench,scheme,n,keygen_median_us,keygen_min_us,keygen_max_us,"
           "sign_median_us,sign_min_us,sign_max_us,verify_median_us,verify_min_us,verify_max_us,"
           "signature_bytes,public_key_bytes\r\n");
    for (uint32_t scheme = first; scheme <= last; scheme++) {
        PqBenchResult_t result = {.scheme = scheme, .options = g_pqBenchOptions};

        if ((g_pqBenchOptions & PQ_BENCH_STACK_ON_CHIP) && pq_bench_scheme_needs_psram_stack(scheme)) {
            printf("pqbench,skip,%s,needs the PSRAM stack\r\n", pq_bench_scheme_name(scheme));
            continue;
        }

        g_pqBenchRecord.running = 1;
        g_pqBenchRecord.scheme = scheme;
        g_pqBenchRecord.finished &= ~(1UL << scheme);
        result.status = pq_bench_run(scheme, g_pqBenchIterations, PqBenchNowNs, PqBenchProgress, PqBenchLog,
                                     &result.report);
        g_pqBenchRecord.results[scheme] = result;
        g_pqBenchRecord.finished |= 1UL << scheme;
        g_pqBenchRecord.running = 0;
        SaveRecord();
        PrintResult(&result);
    }
#ifndef COMPILE_SIMULATOR
    snprintf(line, sizeof(line), "PQMEM stack_bytes=%lu stack_free_bytes=%lu heap_min_free_bytes=%lu psram_min_free_bytes=%lu",
             (unsigned long)((g_pqBenchOptions & PQ_BENCH_STACK_ON_CHIP) ? PQ_BENCH_ON_CHIP_STACK_BYTES
                             : PQ_BENCH_PSRAM_STACK_BYTES),
             (unsigned long)(uxTaskGetStackHighWaterMark(NULL) * sizeof(StackType_t)),
             (unsigned long)xPortGetMinimumEverFreeHeapSize(), (unsigned long)PsramGetMinimumEverFreeHeapSize());
    PqBenchLog(line);
#endif
    printf("pqbench,done\r\n");
}

#ifndef COMPILE_SIMULATOR
// One task per stack placement, each created on its first run and kept for the life of the
// firmware, so its stack is never freed and reused.
//
// When the screen locks, the device sleeps with PSRAM switched off, and other tasks can still be
// scheduled while it does. So between runs a task waits for a start signal instead of waking
// to poll (a task with its stack in PSRAM would fault and reset the device), and during a run
// the screen does not lock.
typedef struct {
    const char *name;
    uint32_t stackBytes;
    bool onChip;
    void *stack;
    osThreadId_t id;
    StaticTask_t control;
} PqBenchTask_t;

static PqBenchTask_t g_pqBenchTasks[2] = {
    {.name = "PqBenchOnChip", .stackBytes = PQ_BENCH_ON_CHIP_STACK_BYTES, .onChip = true},
    {.name = "PqBenchPsram", .stackBytes = PQ_BENCH_PSRAM_STACK_BYTES, .onChip = false},
};
#define PQ_BENCH_START_FLAG 1U

static void PqBenchTask(void *argument)
{
    (void)argument;
    while (1) {
        osThreadFlagsWait(PQ_BENCH_START_FLAG, osFlagsWaitAny, osWaitForever);
        SetPageLockScreen(false);
        PqBenchRun();
        SetPageLockScreen(true);
        g_pqBenchState = PQ_BENCH_DONE;
    }
}

static bool PqBenchCreateTask(PqBenchTask_t *task)
{
    if (task->id != NULL) {
        return true;
    }
    void *stack = task->onChip ? pvPortMalloc(task->stackBytes) : PsramMalloc(task->stackBytes);
    if (stack == NULL) {
        snprintf(g_pqBenchError, sizeof(g_pqBenchError), "No %lu KB of %s for the stack (%lu KB free).",
                 (unsigned long)(task->stackBytes / 1024), task->onChip ? "on-chip RAM" : "PSRAM",
                 (unsigned long)((task->onChip ? xPortGetFreeHeapSize() : PsramGetFreeHeapSize()) / 1024));
        return false;
    }
    const osThreadAttr_t attributes = {
        .name = task->name,
        .cb_mem = &task->control,
        .cb_size = sizeof(task->control),
        .stack_mem = stack,
        .stack_size = task->stackBytes,
        .priority = (osPriority_t)(osPriorityLow - 1),
    };
    task->id = osThreadNew(PqBenchTask, task, &attributes);
    if (task->id == NULL) {
        task->onChip ? vPortFree(stack) : PsramFree(stack);
        snprintf(g_pqBenchError, sizeof(g_pqBenchError), "Could not create the benchmark task.");
        return false;
    }
    task->stack = stack;
    return true;
}

// A sampling profiler for one row. While it is on, each 1 ms SysTick (traceISR_ENTER in
// FreeRTOSConfig.h) counts the benchmark task's interrupted PC in a PSRAM table keyed by the row's
// stage. SysTick has the lowest priority, so it only interrupts a task, whose exception frame is at
// the PSP. Addresses are counted in 16-byte granules of flash. The binding row's PCs fill about
// 7,600 slots; its LRs were mostly stale and took 109,000 more, so they are no longer counted.
#define PQ_PROF_BITS        14
#define PQ_PROF_SLOTS       (1u << PQ_PROF_BITS)
#define PQ_PROF_PROBES      64
#define PQ_PROF_STAGES      128
#define PQ_PROF_MAGIC       0x46505150  // "PQPF"
#define PQ_PROF_FLASH_BASE  0x01000000u
#define PQ_PROF_SHIFT       4
#define PQ_PROF_GRANULES    (1u << 23)

typedef struct {
    uint32_t key;               // (stage + 1) << 24 | granule; 0 is empty
    uint32_t count;
} PqProfSlot_t;

typedef struct {
    uint32_t magic;
    uint32_t version;
    uint32_t slots;
    uint32_t flashBase;
    uint32_t shift;
    uint32_t samples;           // ticks that found the benchmark task running
    uint32_t other;             // ticks that found another task running
    uint32_t dropped;           // keys that found no free slot
    uint32_t stageSamples[PQ_PROF_STAGES];
} PqProfHeader_t;

static PqProfSlot_t *g_pqProfTable;
static volatile uint32_t g_pqProfOn;
static volatile uint32_t g_pqProfStage;
static uint32_t g_pqProfStackLow, g_pqProfStackHigh;
static PqProfHeader_t g_pqProf;

static void PqProfAdd(uint32_t key)
{
    uint32_t slot = (key * 0x9E3779B1u) >> (32 - PQ_PROF_BITS);
    for (uint32_t probe = 0; probe < PQ_PROF_PROBES; probe++) {
        PqProfSlot_t *entry = &g_pqProfTable[slot];
        if (entry->key == key) {
            entry->count++;
            return;
        }
        if (entry->key == 0) {
            entry->key = key;
            entry->count = 1;
            return;
        }
        slot = (slot + 1) & (PQ_PROF_SLOTS - 1);
    }
    g_pqProf.dropped++;
}

void PqBenchProfileTick(void)
{
    if (!g_pqProfOn) {
        return;
    }
    uint32_t psp = __get_PSP();
    if (psp < g_pqProfStackLow || psp + 32 > g_pqProfStackHigh) {
        g_pqProf.other++;
        return;
    }
    const uint32_t *frame = (const uint32_t *)psp;
    uint32_t stage = g_pqProfStage < PQ_PROF_STAGES ? g_pqProfStage : PQ_PROF_STAGES - 1;
    uint32_t base = (stage + 1) << 24;
    PqProfAdd(base | (((frame[6] - PQ_PROF_FLASH_BASE) >> PQ_PROF_SHIFT) & (PQ_PROF_GRANULES - 1)));
    g_pqProf.samples++;
    g_pqProf.stageSamples[stage]++;
}

size_t pq_bench_heap_largest_free(void)
{
    return PqBenchHeapInPsram() ? PsramGetLargestFreeBlockSize() : 0;
}

bool pq_bench_profile_start(void)
{
    uint32_t sp = __get_PSP();
    const PqBenchTask_t *running = NULL;
    for (uint32_t i = 0; i < sizeof(g_pqBenchTasks) / sizeof(g_pqBenchTasks[0]); i++) {
        uint32_t low = (uint32_t)g_pqBenchTasks[i].stack;
        if (low != 0 && sp >= low && sp < low + g_pqBenchTasks[i].stackBytes) {
            running = &g_pqBenchTasks[i];
        }
    }
    if (running == NULL || g_pqProfTable != NULL) {
        return false;
    }
    g_pqProfTable = PsramMalloc(PQ_PROF_SLOTS * sizeof(PqProfSlot_t));
    if (g_pqProfTable == NULL) {
        return false;
    }
    memset(g_pqProfTable, 0, PQ_PROF_SLOTS * sizeof(PqProfSlot_t));
    memset(&g_pqProf, 0, sizeof(g_pqProf));
    g_pqProf.magic = PQ_PROF_MAGIC;
    g_pqProf.version = 1;
    g_pqProf.slots = PQ_PROF_SLOTS;
    g_pqProf.flashBase = PQ_PROF_FLASH_BASE;
    g_pqProf.shift = PQ_PROF_SHIFT;
    g_pqProfStackLow = (uint32_t)running->stack;
    g_pqProfStackHigh = g_pqProfStackLow + running->stackBytes;
    g_pqProfStage = 0;
    __DSB();
    g_pqProfOn = 1;
    return true;
}

void pq_bench_profile_stage(uint32_t stage)
{
    g_pqProfStage = stage;
}

int32_t pq_bench_profile_finish(const char *path)
{
    if (g_pqProfTable == NULL) {
        return -1;
    }
    g_pqProfOn = 0;
    __DSB();
    uint32_t used = 0;
    for (uint32_t i = 0; i < PQ_PROF_SLOTS; i++) {
        used += g_pqProfTable[i].key != 0;
    }
    FIL fp;
    UINT wrote = 0, wroteTable = 0;
    FRESULT res = f_open(&fp, path, FA_CREATE_ALWAYS | FA_WRITE);
    if (res == FR_OK) {
        res = f_write(&fp, &g_pqProf, sizeof(g_pqProf), &wrote);
        if (res == FR_OK) {
            res = f_write(&fp, g_pqProfTable, PQ_PROF_SLOTS * sizeof(PqProfSlot_t), &wroteTable);
        }
        f_close(&fp);
    }
    bool ok = res == FR_OK && wrote == sizeof(g_pqProf) && wroteTable == PQ_PROF_SLOTS * sizeof(PqProfSlot_t);
    char line[256];
    snprintf(line, sizeof(line), "PQPROF file=%s written=%d samples=%lu other=%lu dropped=%lu slots_used=%lu", path,
             ok ? 1 : 0, (unsigned long)g_pqProf.samples, (unsigned long)g_pqProf.other,
             (unsigned long)g_pqProf.dropped, (unsigned long)used);
    PqBenchLog(line);
    // The per-stage counts also go to the log, in case the file cannot be written.
    int len = snprintf(line, sizeof(line), "PQPROFSTAGES");
    for (uint32_t i = 0; i < PQ_PROF_STAGES && len < (int)sizeof(line) - 16; i++) {
        if (g_pqProf.stageSamples[i] != 0) {
            len += snprintf(line + len, sizeof(line) - len, " %lu=%lu", (unsigned long)i,
                            (unsigned long)g_pqProf.stageSamples[i]);
        }
    }
    PqBenchLog(line);
    PsramFree(g_pqProfTable);
    g_pqProfTable = NULL;
    return ok ? 0 : -1;
}
#endif

bool PqBenchStart(int32_t scheme, uint32_t iterations, uint32_t options)
{
    EnsureRecordLoaded();
    g_pqBenchError[0] = '\0';
    if (g_pqBenchState == PQ_BENCH_RUNNING) {
        snprintf(g_pqBenchError, sizeof(g_pqBenchError), "A run is already in progress.");
        printf("pqbench,busy\r\n");
        return false;
    }
    if (scheme != PQ_BENCH_ALL_SCHEMES && (scheme < 0 || (uint32_t)scheme >= pq_bench_scheme_count())) {
        snprintf(g_pqBenchError, sizeof(g_pqBenchError), "Unknown scheme %d.", (int)scheme);
        printf("pqbench,error,unknown scheme %d\r\n", (int)scheme);
        return false;
    }
    if (!PqBenchClockRuns()) {
        snprintf(g_pqBenchError, sizeof(g_pqBenchError), "The timer is not running, so times would read 0.");
        printf("pqbench,error,%s\r\n", g_pqBenchError);
        return false;
    }
    // A scheme deeper than the on-chip stack runs on the PSRAM stack, so a tap cannot overflow it.
    if (scheme != PQ_BENCH_ALL_SCHEMES && pq_bench_scheme_needs_psram_stack((uint32_t)scheme)) {
        options &= ~PQ_BENCH_STACK_ON_CHIP;
    }
    g_pqBenchScheme = scheme;
    g_pqBenchIterations = iterations ? iterations : PQ_BENCH_DEFAULT_ITERATIONS;
    g_pqBenchOptions = options;
#ifdef COMPILE_SIMULATOR
    g_pqBenchState = PQ_BENCH_RUNNING;
    PqBenchRun();
    g_pqBenchState = PQ_BENCH_DONE;
#else
    PqBenchTask_t *task = &g_pqBenchTasks[(options & PQ_BENCH_STACK_ON_CHIP) ? 0 : 1];
    if (!PqBenchCreateTask(task)) {
        printf("pqbench,error,%s\r\n", g_pqBenchError);
        return false;
    }
    // Low priority runs below every other task but the idle task; high priority runs above the
    // UI, so the screen does not update until the run ends.
    osThreadSetPriority(task->id, (options & PQ_BENCH_HIGH_PRIORITY) ? PQ_BENCH_HIGH_PRIORITY_LEVEL
                        : (osPriority_t)(osPriorityLow - 1));
    g_pqBenchState = PQ_BENCH_RUNNING;
    osThreadFlagsSet(task->id, PQ_BENCH_START_FLAG);
#endif
    return true;
}

const char *PqBenchGetError(void)
{
    return g_pqBenchError;
}

PqBenchState_t PqBenchGetState(void)
{
    return g_pqBenchState;
}

const PqBenchRecord_t *PqBenchGetRecord(void)
{
    EnsureRecordLoaded();
    return g_pqBenchRecord.magic == PQ_BENCH_RECORD_MAGIC ? &g_pqBenchRecord : NULL;
}

bool PqBenchHeapInPsram(void)
{
#ifdef COMPILE_SIMULATOR
    return false;
#else
    if (g_pqBenchOptions & PQ_BENCH_HEAP_ON_CHIP) {
        return false;
    }
    osThreadId_t current = osThreadGetId();
    return current != NULL && (current == g_pqBenchTasks[0].id || current == g_pqBenchTasks[1].id);
#endif
}

const char *PqBenchOptionsText(uint32_t options)
{
    static char text[64];
    snprintf(text, sizeof(text), "%s stack, %s heap, %s priority",
             (options & PQ_BENCH_STACK_ON_CHIP) ? "on-chip" : "PSRAM",
             (options & PQ_BENCH_HEAP_ON_CHIP) ? "on-chip" : "PSRAM",
             (options & PQ_BENCH_HIGH_PRIORITY) ? "high" : "low");
    return text;
}

const char *PqBenchStepName(uint32_t step)
{
    switch (step) {
    case 0:
        return "keygen";
    case 1:
        return "sign";
    default:
        return "verify";
    }
}

#endif
