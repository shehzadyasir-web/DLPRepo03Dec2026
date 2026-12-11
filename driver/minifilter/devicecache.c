/*
 * Kernel-side USB allow/deny cache (updated by the DLP service).
 */

#include "dwusbflt.h"

typedef struct _DWUSBFLT_CACHE_ENTRY {
    DWUSBFLT_DEVICE_ID Device;
    UCHAR Allow;
    UCHAR InUse;
} DWUSBFLT_CACHE_ENTRY;

static ERESOURCE g_dwusbfltCacheLock;
static DWUSBFLT_CACHE_ENTRY g_dwusbfltCache[DWUSBFLT_MAX_DEVICE_LIST_ENTRIES];
static volatile LONG g_dwusbfltCacheInit = 0;

static VOID DwUsbFltCacheInitOnce(VOID)
{
    if (InterlockedCompareExchange(&g_dwusbfltCacheInit, 1, 0) == 0) {
        ExInitializeResourceLite(&g_dwusbfltCacheLock);
    }
}

static BOOLEAN DwUsbFltDeviceEqual(_In_ PDWUSBFLT_DEVICE_ID A, _In_ PDWUSBFLT_DEVICE_ID B)
{
    return (RtlCompareMemory(A->Vid, B->Vid, DWUSBFLT_VID_LEN) == DWUSBFLT_VID_LEN &&
            RtlCompareMemory(A->Pid, B->Pid, DWUSBFLT_PID_LEN) == DWUSBFLT_PID_LEN &&
            RtlCompareMemory(A->Serial, B->Serial, DWUSBFLT_SERIAL_LEN) == DWUSBFLT_SERIAL_LEN);
}

BOOLEAN DwUsbFltDeviceAllowed(_In_ PDWUSBFLT_DEVICE_ID Device)
{
    ULONG i;
    BOOLEAN allowed = TRUE;
    BOOLEAN found = FALSE;

    DwUsbFltCacheInitOnce();
    KeEnterCriticalRegion();
    ExAcquireResourceSharedLite(&g_dwusbfltCacheLock, TRUE);

    for (i = 0; i < DWUSBFLT_MAX_DEVICE_LIST_ENTRIES; i++) {
        if (!g_dwusbfltCache[i].InUse) {
            continue;
        }
        if (DwUsbFltDeviceEqual(Device, &g_dwusbfltCache[i].Device)) {
            found = TRUE;
            allowed = g_dwusbfltCache[i].Allow ? TRUE : FALSE;
            break;
        }
    }

    ExReleaseResourceLite(&g_dwusbfltCacheLock);
    KeLeaveCriticalRegion();

    if (!found) {
        return g_dwusbfltDefaultDenyUnlisted ? FALSE : TRUE;
    }
    return allowed;
}

NTSTATUS DwUsbFltPushDeviceList(_In_reads_bytes_(Len) PVOID Buffer, _In_ ULONG Len)
{
    PDWUSBFLT_DEVICE_LIST list;
    PDWUSBFLT_DEVICE_ENTRY entries;
    ULONG i, count;

    if (Buffer == NULL || Len < sizeof(DWUSBFLT_DEVICE_LIST)) {
        return STATUS_INVALID_PARAMETER;
    }

    list = (PDWUSBFLT_DEVICE_LIST)Buffer;
    count = list->Count;
    if (count > DWUSBFLT_MAX_DEVICE_LIST_ENTRIES) {
        return STATUS_INVALID_PARAMETER;
    }
    if (Len < sizeof(DWUSBFLT_DEVICE_LIST) + count * sizeof(DWUSBFLT_DEVICE_ENTRY)) {
        return STATUS_BUFFER_TOO_SMALL;
    }

    entries = (PDWUSBFLT_DEVICE_ENTRY)((PUCHAR)list + sizeof(DWUSBFLT_DEVICE_LIST));

    DwUsbFltCacheInitOnce();
    KeEnterCriticalRegion();
    ExAcquireResourceExclusiveLite(&g_dwusbfltCacheLock, TRUE);
    RtlZeroMemory(g_dwusbfltCache, sizeof(g_dwusbfltCache));

    for (i = 0; i < count; i++) {
        g_dwusbfltCache[i].Device = entries[i].Device;
        g_dwusbfltCache[i].Allow = entries[i].Allow;
        g_dwusbfltCache[i].InUse = 1;
    }

    ExReleaseResourceLite(&g_dwusbfltCacheLock);
    KeLeaveCriticalRegion();
    return STATUS_SUCCESS;
}

NTSTATUS DwUsbFltPushConfig(_In_ PDWUSBFLT_CONFIG Config)
{
    if (Config == NULL) {
        return STATUS_INVALID_PARAMETER;
    }
    g_dwusbfltServicePid = Config->ServicePid;
    g_dwusbfltScanTimeoutMs = Config->ScanTimeoutMs ? Config->ScanTimeoutMs : 5000;
    g_dwusbfltFailOpen = Config->FailOpen ? 1 : 0;
    g_dwusbfltDefaultDenyUnlisted = Config->DefaultDenyUnlisted ? 1 : 0;
    return STATUS_SUCCESS;
}