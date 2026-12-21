// What the hw key switch demo's prover (rust_c's `zcash::hw_demo`) takes from the firmware:
// the statement's key from the SD card, the PSRAM heap's free space and peak, a clock, the
// system log, and tasks with stacks deep enough for the prover and for witness synthesis.
#include "librust_c.h"

#ifdef FEATURE_ZCASH_HW_DEMO

#include <stdbool.h>
#include <stdint.h>
#include "FreeRTOS.h"
#include "cmsis_os.h"
#include "ff.h"
#include "log.h"
#include "psram_heap_4.h"
#include "task.h"

typedef void (*HwDemoJob_t)(void *ctx);

typedef struct {
    HwDemoJob_t job;
    void *ctx;
    osSemaphoreId_t done;
    uint32_t stackFree;
    StaticTask_t control;
} HwDemoTask_t;

static void HwDemoTask(void *argument)
{
    HwDemoTask_t *task = argument;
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
int32_t HwDemoRunOnStack(HwDemoJob_t job, void *ctx, uint32_t stackBytes, bool onChip, uint32_t *stackUsed)
{
    *stackUsed = 0;
    HwDemoTask_t *task = pvPortMalloc(sizeof(HwDemoTask_t));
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
            .name = "HwDemoProver",
            .cb_mem = &task->control,
            .cb_size = sizeof(task->control),
            .stack_mem = stack,
            .stack_size = stackBytes,
            // Below every task but the idle task, as in the Keystone prover benchmark, so the
            // screen keeps drawing while it proves.
            .priority = (osPriority_t)(osPriorityLow - 1),
        };
        osThreadId_t id = osThreadNew(HwDemoTask, task, &attributes);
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

/// Reads the file at path into buf, which must hold exactly its size, or only returns its size
/// when buf is NULL. Returns the size, or -1 when the file can't be read.
int32_t HwDemoReadFile(const char *path, uint8_t *buf, uint32_t len)
{
    FIL fp;
    if (f_open(&fp, path, FA_OPEN_EXISTING | FA_READ) != FR_OK) {
        return -1;
    }
    FSIZE_t size = f_size(&fp);
    UINT got = 0;
    FRESULT res = FR_OK;
    if (buf != NULL) {
        res = len == size ? f_read(&fp, buf, len, &got) : FR_INVALID_PARAMETER;
    }
    f_close(&fp);
    if (res != FR_OK || size > INT32_MAX || (buf != NULL && got != len)) {
        return -1;
    }
    return (int32_t)size;
}

/// The largest block the Rust heap, which is PSRAM in cypherpunk builds, can allocate now.
size_t HwDemoLargestFreeBlock(void)
{
    return PsramGetLargestFreeBlockSize();
}

/// The PSRAM heap's bytes in use now, and in peak its most in use since the last call that
/// passed resetPeak, which starts a new peak.
size_t HwDemoHeap(bool resetPeak, size_t *peak)
{
    if (resetPeak) {
        PsramResetMinimumEverFreeHeapSize();
    }
    size_t total = PsramGetTotalSize();
    *peak = total - PsramGetMinimumEverFreeHeapSize();
    return total - PsramGetFreeHeapSize();
}

/// Milliseconds since boot.
uint32_t HwDemoNowMs(void)
{
    return osKernelGetTickCount();
}

/// Writes line to the system log, which Export System Log saves to the SD card.
void HwDemoLog(const char *line)
{
    WriteLogFormat(EVENT_ID_HW_DEMO, "HWDEMO %s", line);
}

#endif
