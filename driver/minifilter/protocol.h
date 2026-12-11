/*
 * DataWarden USB filesystem minifilter — user/kernel wire protocol.
 * Keep byte layout in sync with agent/minifilter_protocol.go (unit-tested).
 */
#ifndef DWUSBFLT_PROTOCOL_H
#define DWUSBFLT_PROTOCOL_H

#ifdef _KERNEL_MODE
#include <ntddk.h>
#else
#include <stdint.h>
typedef uint8_t  UINT8;
typedef uint16_t UINT16;
typedef uint32_t UINT32;
typedef uint64_t UINT64;
#endif

#define DWUSBFLT_PROTOCOL_MAGIC     0x46555744u /* 'DWUF' */
#define DWUSBFLT_PROTOCOL_VERSION   1u

/* User-mode connect name (FilterConnectCommunicationPort). */
#define DWUSBFLT_PORT_NAME          L"\\DataWardenUsbFltPort"

#define DWUSBFLT_VID_LEN            8u
#define DWUSBFLT_PID_LEN            8u
#define DWUSBFLT_SERIAL_LEN         64u

#define DWUSBFLT_MAX_PATH_CHARS         260u
#define DWUSBFLT_MAX_WRITE_PREVIEW      (64u * 1024u)
#define DWUSBFLT_MAX_DEVICE_LIST_ENTRIES 256u

#define DWUSBFLT_MSG_SCAN_REQUEST   1u
#define DWUSBFLT_MSG_SCAN_REPLY     2u
#define DWUSBFLT_MSG_DEVICE_LIST    3u
#define DWUSBFLT_MSG_CONFIG         4u

#define DWUSBFLT_OP_CREATE              1u
#define DWUSBFLT_OP_WRITE               2u
#define DWUSBFLT_OP_SET_INFORMATION     3u
#define DWUSBFLT_OP_CLEANUP             4u

#define DWUSBFLT_VERDICT_ALLOW      0u
#define DWUSBFLT_VERDICT_BLOCK      1u

#define DWUSBFLT_REASON_NONE                0u
#define DWUSBFLT_REASON_DEVICE_DENIED       1u
#define DWUSBFLT_REASON_POLICY_BLOCK        2u
#define DWUSBFLT_REASON_SCAN_TIMEOUT        3u
#define DWUSBFLT_REASON_SERVICE_UNAVAILABLE 4u

#pragma pack(push, 1)

typedef struct _DWUSBFLT_DEVICE_ID {
    char Vid[DWUSBFLT_VID_LEN];
    char Pid[DWUSBFLT_PID_LEN];
    char Serial[DWUSBFLT_SERIAL_LEN];
} DWUSBFLT_DEVICE_ID;

typedef struct _DWUSBFLT_MSG_HEADER {
    UINT32 Magic;
    UINT16 Version;
    UINT16 Type;
    UINT32 Sequence;
    UINT32 BodySize; /* bytes following this header in the FILTER payload */
} DWUSBFLT_MSG_HEADER;

typedef struct _DWUSBFLT_SCAN_REQUEST {
    UINT32 Operation;
    UINT32 CreateDisposition;
    UINT64 FileSize;
    UINT32 PathChars;    /* WCHAR count for path following the fixed body */
    UINT32 PreviewLen;   /* bytes of write preview following path (UTF-16 path first) */
    UINT32 WriteOffset;
    UINT32 Reserved;
    DWUSBFLT_DEVICE_ID Device;
} DWUSBFLT_SCAN_REQUEST;

typedef struct _DWUSBFLT_SCAN_REPLY {
    UINT32 Verdict;
    UINT32 ReasonCode;
} DWUSBFLT_SCAN_REPLY;

typedef struct _DWUSBFLT_CONFIG {
    UINT32 ServicePid;
    UINT32 ScanTimeoutMs;
    UINT8  FailOpen;     /* 1 = scan timeout/disconnect fail-open, 0 = fail-closed */
    UINT8  DefaultDenyUnlisted; /* 1 = CREATE blocked when device not on allow list */
    UINT8  Reserved[2];
} DWUSBFLT_CONFIG;

typedef struct _DWUSBFLT_DEVICE_ENTRY {
    DWUSBFLT_DEVICE_ID Device;
    UINT8 Allow;         /* 1 = explicitly allowed, 0 = denied when listed */
    UINT8 Pad[7];
} DWUSBFLT_DEVICE_ENTRY;

typedef struct _DWUSBFLT_DEVICE_LIST {
    UINT32 Count;
    /* DWUSBFLT_DEVICE_ENTRY Entries[Count]; */
} DWUSBFLT_DEVICE_LIST;

#pragma pack(pop)

/* Fixed sizes for cross-language tests */
#define DWUSBFLT_SIZEOF_DEVICE_ID      80u
#define DWUSBFLT_SIZEOF_MSG_HEADER       16u
#define DWUSBFLT_SIZEOF_SCAN_REQUEST    112u
#define DWUSBFLT_SIZEOF_SCAN_REPLY         8u
#define DWUSBFLT_SIZEOF_CONFIG            12u
#define DWUSBFLT_SIZEOF_DEVICE_ENTRY      88u
#define DWUSBFLT_SIZEOF_DEVICE_LIST        4u

#endif /* DWUSBFLT_PROTOCOL_H */