#ifndef _PSRAM_HEAP_H
#define _PSRAM_HEAP_H

//PSRAM 8MB
#define PSRAM_HEAP_SIZE         (0x800000 - 0x1000)

#include <stdlib.h>
#include "stdint.h"

void *PsramMalloc(size_t xWantedSize);
void PsramFree(void *pv);
size_t PsramGetFreeHeapSize(void);
size_t PsramGetMinimumEverFreeHeapSize(void);
// The largest allocation PsramMalloc can satisfy now.
size_t PsramGetLargestFreeBlockSize(void);
size_t PsramGetTotalSize(void);

#endif


