/*
 * Filter Manager communication port (single DLP service connection).
 */

#include "dwusbflt.h"

NTSTATUS
DwUsbFltPortConnect(
    _In_ PFLT_PORT ClientPort,
    _In_opt_ PVOID ServerPortCookie,
    _In_reads_bytes_(SizeOfContext) PVOID ConnectionContext,
    _In_ ULONG SizeOfContext,
    _Outptr_result_maybenull_ PVOID *ConnectionCookie)
{
    UNREFERENCED_PARAMETER(ServerPortCookie);
    UNREFERENCED_PARAMETER(ConnectionContext);
    UNREFERENCED_PARAMETER(SizeOfContext);

    if (g_dwusbfltClientPort != NULL) {
        return STATUS_ALREADY_REGISTERED;
    }

    g_dwusbfltClientPort = ClientPort;
    InterlockedExchange(&g_dwusbfltConnected, 1);
    if (ConnectionCookie) {
        *ConnectionCookie = NULL;
    }
    return STATUS_SUCCESS;
}

VOID
DwUsbFltPortDisconnect(_In_opt_ PVOID ConnectionCookie)
{
    UNREFERENCED_PARAMETER(ConnectionCookie);
    InterlockedExchange(&g_dwusbfltConnected, 0);
    g_dwusbfltClientPort = NULL;
}

NTSTATUS
DwUsbFltPortMessage(
    _In_opt_ PVOID ConnectionCookie,
    _In_reads_bytes_opt_(InputBufferSize) PVOID InputBuffer,
    _In_ ULONG InputBufferSize,
    _Out_writes_bytes_to_opt_(OutputBufferSize, *ReturnOutputBufferLength) PVOID OutputBuffer,
    _In_ ULONG OutputBufferSize,
    _Out_ PULONG ReturnOutputBufferLength)
{
    PDWUSBFLT_MSG_HEADER hdr;
    NTSTATUS status = STATUS_SUCCESS;

    UNREFERENCED_PARAMETER(ConnectionCookie);
    UNREFERENCED_PARAMETER(OutputBuffer);
    UNREFERENCED_PARAMETER(OutputBufferSize);

    if (ReturnOutputBufferLength) {
        *ReturnOutputBufferLength = 0;
    }
    if (InputBuffer == NULL || InputBufferSize < sizeof(DWUSBFLT_MSG_HEADER)) {
        return STATUS_INVALID_PARAMETER;
    }

    hdr = (PDWUSBFLT_MSG_HEADER)InputBuffer;
    if (hdr->Magic != DWUSBFLT_PROTOCOL_MAGIC || hdr->Version != DWUSBFLT_PROTOCOL_VERSION) {
        return STATUS_INVALID_PARAMETER;
    }

    if (InputBufferSize < sizeof(DWUSBFLT_MSG_HEADER) + hdr->BodySize) {
        return STATUS_BUFFER_TOO_SMALL;
    }

    switch (hdr->Type) {
    case DWUSBFLT_MSG_DEVICE_LIST:
        status = DwUsbFltPushDeviceList(
            (PUCHAR)InputBuffer + sizeof(DWUSBFLT_MSG_HEADER),
            hdr->BodySize);
        break;
    case DWUSBFLT_MSG_CONFIG:
        if (hdr->BodySize < sizeof(DWUSBFLT_CONFIG)) {
            status = STATUS_BUFFER_TOO_SMALL;
        } else {
            status = DwUsbFltPushConfig((PDWUSBFLT_CONFIG)((PUCHAR)InputBuffer + sizeof(DWUSBFLT_MSG_HEADER)));
        }
        break;
    default:
        status = STATUS_INVALID_PARAMETER;
        break;
    }
    return status;
}