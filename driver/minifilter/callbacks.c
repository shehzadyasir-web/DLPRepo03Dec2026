/*
 * Pre-operation callbacks — block before the filesystem completes the IRP.
 */

#include "dwusbflt.h"

static BOOLEAN DwUsbFltCreatesWritableFile(_In_ PFLT_CALLBACK_DATA Data)
{
    ULONG dispo = (Data->Iopb->Parameters.Create.Options >> 24) & 0xff;
    switch (dispo) {
    case FILE_SUPERSEDE:
    case FILE_OVERWRITE:
    case FILE_OVERWRITE_IF:
        return TRUE;
    default:
        break;
    }
    ULONG access = Data->Iopb->Parameters.Create.SecurityContext->DesiredAccess;
    if (access & (FILE_WRITE_DATA | FILE_APPEND_DATA | DELETE)) {
        return TRUE;
    }
    ULONG opts = Data->Iopb->Parameters.Create.Options & 0x00FFFFFF;
    if (opts & FILE_DELETE_ON_CLOSE) {
        return TRUE;
    }
    return FALSE;
}

static FLT_PREOP_CALLBACK_STATUS DwUsbFltDeny(_Inout_ PFLT_CALLBACK_DATA Data)
{
    Data->IoStatus.Status = STATUS_ACCESS_DENIED;
    Data->IoStatus.Information = 0;
    return FLT_PREOP_COMPLETE;
}

static BOOLEAN DwUsbFltCopyInstanceDevice(
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Out_ PDWUSBFLT_DEVICE_ID Device)
{
    PDWUSBFLT_INSTANCE_CONTEXT ctx = NULL;
    NTSTATUS status = FltGetInstanceContext(FltObjects->Instance, (PFLT_CONTEXT *)&ctx);
    if (!NT_SUCCESS(status) || ctx == NULL) {
        return FALSE;
    }
    *Device = ctx->Device;
    FltReleaseContext(ctx);
    return TRUE;
}

FLT_PREOP_CALLBACK_STATUS
DwUsbFltPreCreate(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID *CompletionContext)
{
    DWUSBFLT_DEVICE_ID dev;
    NTSTATUS status;

    UNREFERENCED_PARAMETER(CompletionContext);

    if (!DwUsbFltCreatesWritableFile(Data)) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    if (!DwUsbFltCopyInstanceDevice(FltObjects, &dev)) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    if (!DwUsbFltDeviceAllowed(&dev)) {
        return DwUsbFltDeny(Data);
    }

    status = DwUsbFltScanWithService(
        Data,
        DWUSBFLT_OP_CREATE,
        FltObjects,
        NULL,
        0);
    if (!NT_SUCCESS(status)) {
        return DwUsbFltDeny(Data);
    }
    return FLT_PREOP_SUCCESS_NO_CALLBACK;
}

FLT_PREOP_CALLBACK_STATUS
DwUsbFltPreWrite(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID *CompletionContext)
{
    PVOID buffer = NULL;
    NTSTATUS status;

    UNREFERENCED_PARAMETER(CompletionContext);

    if (Data->Iopb->Parameters.Write.Length == 0) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    if (!NT_SUCCESS(FltLockUserBuffer(Data))) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    status = FltGetUserBuffer(Data, &buffer);
    if (!NT_SUCCESS(status) || buffer == NULL) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    status = DwUsbFltScanWithService(
        Data,
        DWUSBFLT_OP_WRITE,
        FltObjects,
        buffer,
        Data->Iopb->Parameters.Write.Length);
    if (!NT_SUCCESS(status)) {
        return DwUsbFltDeny(Data);
    }
    return FLT_PREOP_SUCCESS_NO_CALLBACK;
}

FLT_PREOP_CALLBACK_STATUS
DwUsbFltPreSetInformation(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID *CompletionContext)
{
    NTSTATUS status;
    ULONG infoClass = Data->Iopb->Parameters.SetFileInformation.FileInformationClass;

    UNREFERENCED_PARAMETER(CompletionContext);

    switch (infoClass) {
    case FileRenameInformation:
    case FileRenameInformationEx:
    case FileLinkInformation:
    case FileLinkInformationEx:
        break;
    default:
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    status = DwUsbFltScanWithService(
        Data,
        DWUSBFLT_OP_SET_INFORMATION,
        FltObjects,
        NULL,
        0);
    if (!NT_SUCCESS(status)) {
        return DwUsbFltDeny(Data);
    }
    return FLT_PREOP_SUCCESS_NO_CALLBACK;
}

FLT_PREOP_CALLBACK_STATUS
DwUsbFltPreCleanup(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID *CompletionContext)
{
    NTSTATUS status;

    UNREFERENCED_PARAMETER(CompletionContext);

    status = DwUsbFltScanWithService(
        Data,
        DWUSBFLT_OP_CLEANUP,
        FltObjects,
        NULL,
        0);
    if (!NT_SUCCESS(status)) {
        return DwUsbFltDeny(Data);
    }
    return FLT_PREOP_SUCCESS_NO_CALLBACK;
}