/*
 * DataWarden USB pre-write minifilter (dwusbflt.sys)
 */
#pragma once

#include <fltKernel.h>
#include "protocol.h"

#define DWUSBFLT_POOL_TAG 'FUWD'

/* Placeholder Content Screener altitude — replace with a Microsoft-assigned value before production. */
#define DWUSBFLT_ALTITUDE L"260500.5"

NTSTATUS DwUsbFltUnload(_In_ FLT_FILTER_UNLOAD_FLAGS Flags);
NTSTATUS NTAPI DwUsbFltInstanceSetup(
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_ FLT_INSTANCE_SETUP_FLAGS Flags,
    _In_ DEVICE_TYPE VolumeDeviceType,
    _In_ FLT_FILESYSTEM_TYPE VolumeFilesystemType);

extern PFLT_FILTER g_dwusbfltFilter;
extern PFLT_PORT   g_dwusbfltServerPort;
extern PFLT_PORT   g_dwusbfltClientPort;
extern volatile LONG g_dwusbfltConnected;
extern ULONG       g_dwusbfltServicePid;
extern ULONG       g_dwusbfltScanTimeoutMs;
extern UCHAR       g_dwusbfltFailOpen;
extern UCHAR       g_dwusbfltDefaultDenyUnlisted;
extern ULONG       g_dwusbfltMsgSequence;

typedef struct _DWUSBFLT_INSTANCE_CONTEXT {
    DWUSBFLT_DEVICE_ID Device;
    BOOLEAN RemovableUsb;
} DWUSBFLT_INSTANCE_CONTEXT, *PDWUSBFLT_INSTANCE_CONTEXT;

NTSTATUS DwUsbFltQueryUsbVolume(_In_ PFLT_VOLUME Volume, _Out_ PDWUSBFLT_INSTANCE_CONTEXT Ctx);
BOOLEAN  DwUsbFltShouldAttachVolume(_In_ PFLT_VOLUME Volume, _Out_opt_ PDWUSBFLT_INSTANCE_CONTEXT Ctx);

BOOLEAN DwUsbFltDeviceAllowed(_In_ PDWUSBFLT_DEVICE_ID Device);
NTSTATUS DwUsbFltPushDeviceList(_In_reads_bytes_(Len) PVOID Buffer, _In_ ULONG Len);
NTSTATUS DwUsbFltPushConfig(_In_ PDWUSBFLT_CONFIG Config);

NTSTATUS DwUsbFltScanWithService(
    _In_ PFLT_CALLBACK_DATA Data,
    _In_ ULONG Operation,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_opt_ PVOID WriteBuf,
    _In_ ULONG WriteLen
);

FLT_PREOP_CALLBACK_STATUS DwUsbFltPreCreate(_Inout_ PFLT_CALLBACK_DATA Data, _In_ PCFLT_RELATED_OBJECTS FltObjects, _Flt_CompletionContext_Outptr_ PVOID *CompletionContext);
FLT_PREOP_CALLBACK_STATUS DwUsbFltPreWrite(_Inout_ PFLT_CALLBACK_DATA Data, _In_ PCFLT_RELATED_OBJECTS FltObjects, _Flt_CompletionContext_Outptr_ PVOID *CompletionContext);
FLT_PREOP_CALLBACK_STATUS DwUsbFltPreSetInformation(_Inout_ PFLT_CALLBACK_DATA Data, _In_ PCFLT_RELATED_OBJECTS FltObjects, _Flt_CompletionContext_Outptr_ PVOID *CompletionContext);
FLT_PREOP_CALLBACK_STATUS DwUsbFltPreCleanup(_Inout_ PFLT_CALLBACK_DATA Data, _In_ PCFLT_RELATED_OBJECTS FltObjects, _Flt_CompletionContext_Outptr_ PVOID *CompletionContext);

NTSTATUS DwUsbFltPortConnect(
    _In_ PFLT_PORT ClientPort,
    _In_opt_ PVOID ServerPortCookie,
    _In_reads_bytes_(SizeOfContext) PVOID ConnectionContext,
    _In_ ULONG SizeOfContext,
    _Outptr_result_maybenull_ PVOID *ConnectionCookie
);
VOID DwUsbFltPortDisconnect(_In_opt_ PVOID ConnectionCookie);
NTSTATUS DwUsbFltPortMessage(
    _In_opt_ PVOID ConnectionCookie,
    _In_reads_bytes_opt_(InputBufferSize) PVOID InputBuffer,
    _In_ ULONG InputBufferSize,
    _Out_writes_bytes_to_opt_(OutputBufferSize, *ReturnOutputBufferLength) PVOID OutputBuffer,
    _In_ ULONG OutputBufferSize,
    _Out_ PULONG ReturnOutputBufferLength
);