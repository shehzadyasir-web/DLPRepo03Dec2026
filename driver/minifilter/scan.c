/*
 * Content-aware scans via FltSendMessage (PASSIVE_LEVEL only).
 */

#include "dwusbflt.h"

static BOOLEAN DwUsbFltIsServiceProcess(VOID)
{
    PEPROCESS proc = PsGetCurrentProcess();
    HANDLE pid = PsGetProcessId(proc);
    return (g_dwusbfltServicePid != 0 && (ULONG)(ULONG_PTR)pid == g_dwusbfltServicePid);
}

static NTSTATUS DwUsbFltBuildScanFrame(
    _In_ ULONG Operation,
    _In_ ULONG CreateDisposition,
    _In_ PCUNICODE_STRING Path,
    _In_ PDWUSBFLT_DEVICE_ID Device,
    _In_opt_ PVOID WriteBuf,
    _In_ ULONG WriteLen,
    _Out_ PVOID *Frame,
    _Out_ PULONG FrameLen,
    _Out_ PULONG Sequence)
{
    ULONG pathChars, previewLen, bodyLen, total;
    PDWUSBFLT_MSG_HEADER hdr;
    PDWUSBFLT_SCAN_REQUEST body;
    PUCHAR cursor;
    ULONG seq = InterlockedIncrement((volatile LONG *)&g_dwusbfltMsgSequence);

    if (Path == NULL) {
        return STATUS_INVALID_PARAMETER;
    }

    pathChars = Path->Length / sizeof(WCHAR);
    if (pathChars > DWUSBFLT_MAX_PATH_CHARS) {
        pathChars = DWUSBFLT_MAX_PATH_CHARS;
    }

    previewLen = WriteLen;
    if (previewLen > DWUSBFLT_MAX_WRITE_PREVIEW) {
        previewLen = DWUSBFLT_MAX_WRITE_PREVIEW;
    }

    bodyLen = (ULONG)sizeof(DWUSBFLT_SCAN_REQUEST) + pathChars * sizeof(WCHAR) + previewLen;
    total = (ULONG)sizeof(DWUSBFLT_MSG_HEADER) + bodyLen;

    *Frame = ExAllocatePoolWithTag(NonPagedPoolNx, total, DWUSBFLT_POOL_TAG);
    if (*Frame == NULL) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    RtlZeroMemory(*Frame, total);
    hdr = (PDWUSBFLT_MSG_HEADER)*Frame;
    hdr->Magic = DWUSBFLT_PROTOCOL_MAGIC;
    hdr->Version = DWUSBFLT_PROTOCOL_VERSION;
    hdr->Type = DWUSBFLT_MSG_SCAN_REQUEST;
    hdr->Sequence = seq;
    hdr->BodySize = bodyLen;

    body = (PDWUSBFLT_SCAN_REQUEST)((PUCHAR)hdr + sizeof(DWUSBFLT_MSG_HEADER));
    body->Operation = Operation;
    body->CreateDisposition = CreateDisposition;
    body->PathChars = pathChars;
    body->PreviewLen = previewLen;
    if (Device) {
        body->Device = *Device;
    }

    cursor = (PUCHAR)body + sizeof(DWUSBFLT_SCAN_REQUEST);
    if (pathChars > 0) {
        RtlCopyMemory(cursor, Path->Buffer, pathChars * sizeof(WCHAR));
        cursor += pathChars * sizeof(WCHAR);
    }
    if (previewLen > 0 && WriteBuf != NULL) {
        RtlCopyMemory(cursor, WriteBuf, previewLen);
    }

    *FrameLen = total;
    *Sequence = seq;
    return STATUS_SUCCESS;
}

NTSTATUS
DwUsbFltScanWithService(
    _In_ PFLT_CALLBACK_DATA Data,
    _In_ ULONG Operation,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_opt_ PVOID WriteBuf,
    _In_ ULONG WriteLen)
{
    NTSTATUS status;
    PDWUSBFLT_INSTANCE_CONTEXT instCtx = NULL;
    UNICODE_STRING path;
    PVOID frame = NULL, reply = NULL;
    ULONG frameLen = 0, replyLen = 0, sequence = 0;
    LARGE_INTEGER timeout;
    PUCHAR replyBody;

    UNREFERENCED_PARAMETER(FltObjects);

    if (DwUsbFltIsServiceProcess()) {
        return STATUS_SUCCESS; /* self-exemption */
    }

    if (KeGetCurrentIrql() > PASSIVE_LEVEL) {
        if (g_dwusbfltFailOpen) {
            return STATUS_SUCCESS;
        }
        Data->IoStatus.Status = STATUS_ACCESS_DENIED;
        Data->IoStatus.Information = 0;
        return STATUS_ACCESS_DENIED;
    }

    if (g_dwusbfltClientPort == NULL || InterlockedCompareExchange(&g_dwusbfltConnected, 1, 1) != 1) {
        if (g_dwusbfltFailOpen) {
            return STATUS_SUCCESS;
        }
        Data->IoStatus.Status = STATUS_ACCESS_DENIED;
        Data->IoStatus.Information = 0;
        return STATUS_ACCESS_DENIED;
    }

    status = FltGetInstanceContext(Data->Iopb->TargetInstance, (PFLT_CONTEXT *)&instCtx);
    if (!NT_SUCCESS(status) || instCtx == NULL) {
        if (g_dwusbfltFailOpen) {
            return STATUS_SUCCESS;
        }
        return STATUS_ACCESS_DENIED;
    }

    status = FltGetFileNameInformation(Data, FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT, &path);
    if (!NT_SUCCESS(status)) {
        FltReleaseContext(instCtx);
        return g_dwusbfltFailOpen ? STATUS_SUCCESS : STATUS_ACCESS_DENIED;
    }
    FltParseFileNameInformation(&path);

    status = DwUsbFltBuildScanFrame(
        Operation,
        Data->Iopb->Parameters.Create.Options & 0x00FFFFFF,
        &path,
        &instCtx->Device,
        WriteBuf,
        WriteLen,
        &frame,
        &frameLen,
        &sequence);

    FltReleaseFileNameInformation(&path);
    FltReleaseContext(instCtx);

    if (!NT_SUCCESS(status)) {
        return g_dwusbfltFailOpen ? STATUS_SUCCESS : STATUS_ACCESS_DENIED;
    }

    reply = ExAllocatePoolWithTag(
        NonPagedPoolNx,
        sizeof(FILTER_REPLY_HEADER) + sizeof(DWUSBFLT_MSG_HEADER) + sizeof(DWUSBFLT_SCAN_REPLY),
        DWUSBFLT_POOL_TAG);
    if (reply == NULL) {
        ExFreePoolWithTag(frame, DWUSBFLT_POOL_TAG);
        return g_dwusbfltFailOpen ? STATUS_SUCCESS : STATUS_ACCESS_DENIED;
    }

    timeout.QuadPart = -(LONGLONG)g_dwusbfltScanTimeoutMs * 10 * 1000; /* 100ns units */

    status = FltSendMessage(
        g_dwusbfltFilter,
        &g_dwusbfltClientPort,
        frame,
        frameLen,
        reply,
        (ULONG)(sizeof(FILTER_REPLY_HEADER) + sizeof(DWUSBFLT_MSG_HEADER) + sizeof(DWUSBFLT_SCAN_REPLY)),
        &replyLen,
        &timeout);

    ExFreePoolWithTag(frame, DWUSBFLT_POOL_TAG);

    if (!NT_SUCCESS(status)) {
        ExFreePoolWithTag(reply, DWUSBFLT_POOL_TAG);
        if (g_dwusbfltFailOpen) {
            return STATUS_SUCCESS;
        }
        Data->IoStatus.Status = STATUS_ACCESS_DENIED;
        Data->IoStatus.Information = 0;
        return STATUS_ACCESS_DENIED;
    }

    replyBody = (PUCHAR)reply + sizeof(FILTER_REPLY_HEADER) + sizeof(DWUSBFLT_MSG_HEADER);
    if (replyLen >= sizeof(FILTER_REPLY_HEADER) + sizeof(DWUSBFLT_MSG_HEADER) + sizeof(DWUSBFLT_SCAN_REPLY)) {
        PDWUSBFLT_SCAN_REPLY scanReply = (PDWUSBFLT_SCAN_REPLY)replyBody;
        if (scanReply->Verdict == DWUSBFLT_VERDICT_BLOCK) {
            ExFreePoolWithTag(reply, DWUSBFLT_POOL_TAG);
            Data->IoStatus.Status = STATUS_ACCESS_DENIED;
            Data->IoStatus.Information = 0;
            return STATUS_ACCESS_DENIED;
        }
    }

    ExFreePoolWithTag(reply, DWUSBFLT_POOL_TAG);
    return STATUS_SUCCESS;
}