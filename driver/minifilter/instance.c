/*
 * Volume instance setup — attach only to USB / removable storage volumes.
 */

#include "dwusbflt.h"
#include <ntddstor.h>

NTSTATUS
NTAPI
DwUsbFltInstanceSetup(
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_ FLT_INSTANCE_SETUP_FLAGS Flags,
    _In_ DEVICE_TYPE VolumeDeviceType,
    _In_ FLT_FILESYSTEM_TYPE VolumeFilesystemType)
{
    PDWUSBFLT_INSTANCE_CONTEXT instCtx = NULL;
    NTSTATUS status;

    UNREFERENCED_PARAMETER(Flags);
    UNREFERENCED_PARAMETER(VolumeDeviceType);
    UNREFERENCED_PARAMETER(VolumeFilesystemType);

    if (!DwUsbFltShouldAttachVolume(FltObjects->Volume, NULL)) {
        return STATUS_FLT_DO_NOT_ATTACH;
    }

    status = FltAllocateContext(
        FltObjects->Filter,
        FLT_INSTANCE_CONTEXT,
        sizeof(DWUSBFLT_INSTANCE_CONTEXT),
        NonPagedPoolNx,
        (PFLT_CONTEXT *)&instCtx);
    if (!NT_SUCCESS(status)) {
        return STATUS_FLT_DO_NOT_ATTACH;
    }

    status = DwUsbFltQueryUsbVolume(FltObjects->Volume, instCtx);
    if (!NT_SUCCESS(status) || !instCtx->RemovableUsb) {
        FltReleaseContext(instCtx);
        return STATUS_FLT_DO_NOT_ATTACH;
    }

    status = FltSetInstanceContext(
        FltObjects->Instance,
        FLT_SET_CONTEXT_REPLACE_IF_EXISTS,
        (PFLT_CONTEXT)instCtx,
        NULL);
    FltReleaseContext(instCtx);
    return NT_SUCCESS(status) ? STATUS_SUCCESS : STATUS_FLT_DO_NOT_ATTACH;
}

BOOLEAN
DwUsbFltShouldAttachVolume(
    _In_ PFLT_VOLUME Volume,
    _Out_opt_ PDWUSBFLT_INSTANCE_CONTEXT Ctx)
{
    DWUSBFLT_INSTANCE_CONTEXT tmp;
    NTSTATUS status;

    if (Ctx == NULL) {
        Ctx = &tmp;
    }
    RtlZeroMemory(Ctx, sizeof(*Ctx));
    status = DwUsbFltQueryUsbVolume(Volume, Ctx);
    return NT_SUCCESS(status) && Ctx->RemovableUsb;
}

NTSTATUS
DwUsbFltQueryUsbVolume(
    _In_ PFLT_VOLUME Volume,
    _Out_ PDWUSBFLT_INSTANCE_CONTEXT Ctx)
{
    NTSTATUS status;
    UCHAR buf[sizeof(STORAGE_PROPERTY_QUERY) + sizeof(STORAGE_DEVICE_DESCRIPTOR) + 512];
    PSTORAGE_PROPERTY_QUERY query = (PSTORAGE_PROPERTY_QUERY)buf;
    PSTORAGE_DEVICE_DESCRIPTOR desc;
    ULONG returned = 0;

    RtlZeroMemory(Ctx, sizeof(*Ctx));
    RtlZeroMemory(buf, sizeof(buf));
    query->PropertyId = StorageDeviceProperty;
    query->QueryType = PropertyStandardQuery;

    status = FltVolumeDeviceIoControl(
        Volume,
        IOCTL_STORAGE_QUERY_PROPERTY,
        buf,
        sizeof(STORAGE_PROPERTY_QUERY),
        buf,
        sizeof(buf),
        &returned,
        NULL);

    if (!NT_SUCCESS(status) || returned < sizeof(STORAGE_DEVICE_DESCRIPTOR)) {
        return status;
    }

    desc = (PSTORAGE_DEVICE_DESCRIPTOR)buf;
    Ctx->RemovableUsb = (desc->RemovableMedia || desc->BusType == BusTypeUsb) ? TRUE : FALSE;

    if (desc->SerialNumberOffset != 0 && desc->SerialNumberOffset < returned) {
        PCHAR serial = (PCHAR)buf + desc->SerialNumberOffset;
        SIZE_T len = 0;
        while (len < DWUSBFLT_SERIAL_LEN - 1 && serial[len] != '\0') {
            len++;
        }
        RtlCopyMemory(Ctx->Device.Serial, serial, len);
    }

    return STATUS_SUCCESS;
}