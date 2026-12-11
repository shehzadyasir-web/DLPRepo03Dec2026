/*
 * dwusbflt.sys — DataWarden USB removable-volume pre-write minifilter.
 */

#include "dwusbflt.h"

PFLT_FILTER g_dwusbfltFilter = NULL;
PFLT_PORT   g_dwusbfltServerPort = NULL;
PFLT_PORT   g_dwusbfltClientPort = NULL;
volatile LONG g_dwusbfltConnected = 0;
ULONG g_dwusbfltServicePid = 0;
ULONG g_dwusbfltScanTimeoutMs = 5000;
UCHAR g_dwusbfltFailOpen = 0;
UCHAR g_dwusbfltDefaultDenyUnlisted = 0;
ULONG g_dwusbfltMsgSequence = 1;

static const FLT_OPERATION_REGISTRATION Callbacks[] = {
    { IRP_MJ_CREATE, 0, DwUsbFltPreCreate, NULL },
    { IRP_MJ_WRITE, 0, DwUsbFltPreWrite, NULL },
    { IRP_MJ_SET_INFORMATION, 0, DwUsbFltPreSetInformation, NULL },
    { IRP_MJ_CLEANUP, 0, DwUsbFltPreCleanup, NULL },
    { IRP_MJ_OPERATION_END }
};

static const FLT_REGISTRATION FilterRegistration = {
    sizeof(FLT_REGISTRATION),
    FLT_REGISTRATION_VERSION,
    0,
    NULL,
    Callbacks,
    DwUsbFltUnload,
    DwUsbFltInstanceSetup,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL
};

NTSTATUS DriverEntry(_In_ PDRIVER_OBJECT DriverObject, _In_ PUNICODE_STRING RegistryPath)
{
    NTSTATUS status;
    OBJECT_ATTRIBUTES oa;
    PSECURITY_DESCRIPTOR sd = NULL;
    UNICODE_STRING portName;

    UNREFERENCED_PARAMETER(RegistryPath);

    status = FltRegisterFilter(DriverObject, &FilterRegistration, &g_dwusbfltFilter);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    status = FltBuildDefaultSecurityDescriptor(&sd, FLT_PORT_ALL_ACCESS);
    if (!NT_SUCCESS(status)) {
        FltUnregisterFilter(g_dwusbfltFilter);
        g_dwusbfltFilter = NULL;
        return status;
    }

    /* Strict SYSTEM-only: D:P(A;;GA;;;SY) */
    {
        UNICODE_STRING sddl;
        RtlInitUnicodeString(&sddl, L"D:P(A;;GA;;;SY)");
        RtlFreeSecurityDescriptor(sd);
        sd = NULL;
        status = RtlConvertStringSecurityDescriptorToSecurityDescriptor(
            &sddl, SDDL_REVISION_1, &sd, NULL);
        if (!NT_SUCCESS(status)) {
            FltUnregisterFilter(g_dwusbfltFilter);
            g_dwusbfltFilter = NULL;
            return status;
        }
    }

    RtlInitUnicodeString(&portName, DWUSBFLT_PORT_NAME);
    InitializeObjectAttributes(&oa, &portName, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, sd);

    status = FltCreateCommunicationPort(
        g_dwusbfltFilter,
        &g_dwusbfltServerPort,
        &oa,
        NULL,
        DwUsbFltPortConnect,
        DwUsbFltPortDisconnect,
        DwUsbFltPortMessage,
        1 /* single service connection */
    );

    RtlFreeSecurityDescriptor(sd);

    if (!NT_SUCCESS(status)) {
        FltUnregisterFilter(g_dwusbfltFilter);
        g_dwusbfltFilter = NULL;
        return status;
    }

    status = FltStartFiltering(g_dwusbfltFilter);
    if (!NT_SUCCESS(status)) {
        FltCloseCommunicationPort(g_dwusbfltServerPort);
        g_dwusbfltServerPort = NULL;
        FltUnregisterFilter(g_dwusbfltFilter);
        g_dwusbfltFilter = NULL;
        return status;
    }

    return STATUS_SUCCESS;
}

NTSTATUS DwUsbFltUnload(_In_ FLT_FILTER_UNLOAD_FLAGS Flags)
{
    UNREFERENCED_PARAMETER(Flags);

    if (g_dwusbfltClientPort) {
        FltCloseClientPort(g_dwusbfltFilter, &g_dwusbfltClientPort);
        g_dwusbfltClientPort = NULL;
    }
    if (g_dwusbfltServerPort) {
        FltCloseCommunicationPort(g_dwusbfltServerPort);
        g_dwusbfltServerPort = NULL;
    }
    if (g_dwusbfltFilter) {
        FltUnregisterFilter(g_dwusbfltFilter);
        g_dwusbfltFilter = NULL;
    }
    InterlockedExchange(&g_dwusbfltConnected, 0);
    return STATUS_SUCCESS;
}