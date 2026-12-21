// What the hardware wallet key switch's prover (rust_c's `zcash::hw_key::prover`) takes from
// the firmware: tasks with stacks deep enough for the prover and for witness synthesis, the
// PSRAM heap's largest free block, a clock and the system log.
#include "librust_c.h"

#ifdef FEATURE_ZCASH_HW_KEY

#include <stdbool.h>
#include <stdint.h>
#include "FreeRTOS.h"
#include "cmsis_os.h"
#include "log.h"
#include "psram_heap_4.h"
#include "task.h"

typedef void (*ZcashHwKeyJob_t)(void *ctx);

typedef struct {
    ZcashHwKeyJob_t job;
    void *ctx;
    osSemaphoreId_t done;
    uint32_t stackFree;
    StaticTask_t control;
} ZcashHwKeyTask_t;

/// Runs the job, records how much of its stack it left, and signals the task that started it.
static void ZcashHwKeyTask(void *argument)
{
    ZcashHwKeyTask_t *task = argument;
    task->job(task->ctx);
    task->stackFree = uxTaskGetStackHighWaterMark(NULL) * sizeof(StackType_t);
    osSemaphoreRelease(task->done);
    // The task that started this one ends it and frees its stack.
    osThreadSuspend(osThreadGetId());
}

/// Runs job(ctx) to completion on a new task with a stack of stackBytes, then ends the task,
/// and sets stackUsed to the most of that stack the task used. The stack is on-chip when
/// onChip is set and the FreeRTOS heap has room, and in PSRAM otherwise. Returns 0 for an
/// on-chip stack, 1 for a PSRAM stack, and -1 when no task started.
int32_t ZcashHwKeyRunOnStack(ZcashHwKeyJob_t job, void *ctx, uint32_t stackBytes, bool onChip, uint32_t *stackUsed)
{
    *stackUsed = 0;
    ZcashHwKeyTask_t *task = pvPortMalloc(sizeof(ZcashHwKeyTask_t));
    void *stack = onChip ? pvPortMalloc(stackBytes) : NULL;
    bool inPsram = stack == NULL;
    if (inPsram) {
        stack = PsramMalloc(stackBytes);
    }
    osSemaphoreId_t done = osSemaphoreNew(1, 0, NULL);
    int32_t result = -1;
    if (task != NULL && stack != NULL && done != NULL) {
        task->job = job;
        task->ctx = ctx;
        task->done = done;
        const osThreadAttr_t attributes = {
            .name = "ZcashHwKeyProver",
            .cb_mem = &task->control,
            .cb_size = sizeof(task->control),
            .stack_mem = stack,
            .stack_size = stackBytes,
            // Below every task but the idle task, as in the Keystone prover benchmark, so the
            // screen keeps drawing while it proves.
            .priority = (osPriority_t)(osPriorityLow - 1),
        };
        osThreadId_t id = osThreadNew(ZcashHwKeyTask, task, &attributes);
        if (id != NULL) {
            osSemaphoreAcquire(done, osWaitForever);
            osThreadTerminate(id);
            *stackUsed = stackBytes - task->stackFree;
            result = inPsram ? 1 : 0;
        }
    }
    if (done != NULL) {
        osSemaphoreDelete(done);
    }
    if (stack != NULL) {
        inPsram ? PsramFree(stack) : vPortFree(stack);
    }
    if (task != NULL) {
        vPortFree(task);
    }
    return result;
}

/// The largest block the Rust heap, which is PSRAM in cypherpunk builds, can allocate now.
size_t ZcashHwKeyLargestFreeBlock(void)
{
    return PsramGetLargestFreeBlockSize();
}

/// Milliseconds since boot.
uint32_t ZcashHwKeyNowMs(void)
{
    return osKernelGetTickCount();
}

/// Writes line to the system log, which Export System Log saves to the SD card.
void ZcashHwKeyLog(const char *line)
{
    WriteLogFormat(EVENT_ID_ZCASH_HW_KEY, "ZHWK %s", line);
}

#endif
