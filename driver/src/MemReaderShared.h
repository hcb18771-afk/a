/*
 * MemReaderShared.h
 *
 * Shared definitions between driver and user-mode client.
 * Include this header in both the driver source and any user-mode application
 * that communicates with the MemReader driver.
 */

#ifndef MEM_READER_SHARED_H
#define MEM_READER_SHARED_H

#ifdef _KERNEL_MODE
#include <ntddk.h>
#else
#include <windows.h>
#endif

/* ========================================================================== */
/* IOCTL Definitions                                                          */
/* ========================================================================== */

#ifndef CTL_CODE
#define CTL_CODE(DeviceType, Function, Method, Access) \
    (((DeviceType) << 16) | ((Access) << 14) | ((Function) << 2) | (Method))
#endif

#define FILE_DEVICE_UNKNOWN         0x00000022
#define METHOD_BUFFERED             0
#define METHOD_OUT_DIRECT           2
#define FILE_READ_ACCESS            0x0001
#define FILE_WRITE_ACCESS           0x0002

/*
 * IOCTL_MRD_READ_PROCESS_MEMORY
 *   Method: METHOD_OUT_DIRECT (output via MDL)
 *   Input:  MRD_READ_REQUEST via SystemBuffer
 *   Output: Raw bytes via MDL-mapped user buffer
 */
#define IOCTL_MRD_READ_PROCESS_MEMORY \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x800, METHOD_OUT_DIRECT, \
             FILE_READ_ACCESS | FILE_WRITE_ACCESS)

/*
 * IOCTL_MRD_QUERY_INFO
 *   Method: METHOD_BUFFERED
 *   Input:  None
 *   Output: MRD_DRIVER_INFO via SystemBuffer
 */
#define IOCTL_MRD_QUERY_INFO \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x801, METHOD_BUFFERED, \
             FILE_READ_ACCESS)

/* ========================================================================== */
/* Wire structures (packed, no padding)                                       */
/* ========================================================================== */

#pragma pack(push, 1)

/*
 * MRD_READ_REQUEST — sent as input to IOCTL_MRD_READ_PROCESS_MEMORY
 *
 * Layout (20 bytes total):
 *   Offset 0:  ProcessId  (4 bytes, ULONG)
 *   Offset 4:  Address    (8 bytes, ULONGLONG)
 *   Offset 12: Size       (4 bytes, ULONG)
 *   Offset 16: Flags      (4 bytes, ULONG, must be 0)
 */
typedef struct _MRD_READ_REQUEST {
    unsigned long       ProcessId;
    unsigned long long  Address;
    unsigned long       Size;
    unsigned long       Flags;
} MRD_READ_REQUEST;

/*
 * MRD_DRIVER_INFO — returned by IOCTL_MRD_QUERY_INFO
 */
typedef struct _MRD_DRIVER_INFO {
    unsigned long   StructSize;
    unsigned long   VersionMajor;
    unsigned long   VersionMinor;
    unsigned long   VersionPatch;
    unsigned long   MaxReadSize;
    unsigned long   Features;
} MRD_DRIVER_INFO;

#pragma pack(pop)

/* ========================================================================== */
/* Constants                                                                  */
/* ========================================================================== */

#define MRD_DEVICE_SYMLINK      L"\\\\.\\MemReader"
#define MRD_DEVICE_SYMLINK_A    "\\\\.\\MemReader"
#define MRD_MAX_READ_SIZE       (4UL * 1024UL * 1024UL)  /* 4 MiB */

/* Feature flags returned in MRD_DRIVER_INFO.Features */
#define MRD_FEATURE_SID_CHECK       0x00000001
#define MRD_FEATURE_SESSION_CHECK   0x00000002

/* Version */
#define MRD_VERSION_MAJOR   2
#define MRD_VERSION_MINOR   0
#define MRD_VERSION_PATCH   0

#endif /* MEM_READER_SHARED_H */
