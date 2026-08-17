/*
 * MemReaderDriver.c
 *
 * Production-grade Windows kernel driver for reading live process memory.
 * Target: Windows 10/11 x64, WDM.
 *
 * Security model:
 *   - Administrator-only device ACL (IoCreateDeviceSecure with SDDL)
 *   - Same-user enforcement (requestor SID must equal target SID)
 *   - Same interactive session enforcement (no cross-session reads)
 *   - Service account rejection (LocalSystem, LocalService, NetworkService)
 *   - System/Idle process rejection (PID 0, PID 4)
 *   - Protected process (PP, PPL, Secure) rejection
 *   - Critical process (BreakOnTermination) rejection
 *   - Full address range validation (walks every region, rejects kernel VA)
 *   - Overflow-safe arithmetic throughout
 *   - OBJ_FORCE_ACCESS_CHECK preserves normal target process ACL
 *   - UserMode requestor enforcement (blocks kernel-mode callers)
 *   - Dynamic routine resolution (refuses to load if APIs unavailable)
 *   - METHOD_OUT_DIRECT for zero-copy output via MDL
 *   - Maximum 4 MiB per IOCTL (configurable)
 *   - Structured KdPrint logging for every decision
 *
 * Build: x64 only. Link against Wdmsec.lib.
 */

#if !defined(_WIN64)
#error MemReaderDriver requires x64 build target.
#endif

#include <ntifs.h>
#include <wdmsec.h>
#include <ntstrsafe.h>
#include <initguid.h>

#pragma comment(lib, "Wdmsec.lib")

/* ========================================================================== */
/* Constants and GUID                                                         */
/* ========================================================================== */

DEFINE_GUID(
    GUID_DEVCLASS_MEM_READER,
    0xa7b3c501, 0x4d2e, 0x4f8a,
    0xb1, 0x09, 0x3c, 0x7f, 0x88, 0x12, 0x4a, 0x6d
);

#define MRD_DEVICE_NAME     L"\\Device\\MemReader"
#define MRD_SYMBOLIC_LINK   L"\\DosDevices\\MemReader"
#define MRD_POOL_TAG        'dRmM'

/*
 * Maximum bytes per single IOCTL read. 4 MiB gives good throughput
 * while keeping MDL allocation reasonable.
 */
#define MRD_MAX_READ_SIZE   (4UL * 1024UL * 1024UL)

/*
 * IOCTL definition:
 *   Device: FILE_DEVICE_UNKNOWN (0x22)
 *   Function: 0x800 (vendor range)
 *   Method: METHOD_OUT_DIRECT (2) — output via MDL, input via SystemBuffer
 *   Access: FILE_READ_ACCESS | FILE_WRITE_ACCESS
 */
#define IOCTL_MRD_READ_PROCESS_MEMORY \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x800, METHOD_OUT_DIRECT, \
             FILE_READ_ACCESS | FILE_WRITE_ACCESS)

/*
 * IOCTL for querying driver version and capabilities.
 */
#define IOCTL_MRD_QUERY_INFO \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x801, METHOD_BUFFERED, \
             FILE_READ_ACCESS)

/* ProcessInformationClass values */
#define MRD_PROCESS_BASIC_INFORMATION       ((PROCESSINFOCLASS)0)
#define MRD_PROCESS_BREAK_ON_TERMINATION    ((PROCESSINFOCLASS)29)

/* MemoryInformationClass for ZwQueryVirtualMemory */
#define MRD_MEMORY_BASIC_INFORMATION_CLASS  0UL

/* NT Authority well-known RIDs for service accounts */
#define MRD_RID_LOCAL_SYSTEM        18UL
#define MRD_RID_LOCAL_SERVICE       19UL
#define MRD_RID_NETWORK_SERVICE     20UL
#define MRD_RID_SERVICE_GROUP       80UL
#define MRD_RID_IIS_APPPOOL         82UL
#define MRD_RID_VIRTUAL_SERVICE     83UL
#define MRD_RID_UMFD                96UL

/* ========================================================================== */
/* Logging macros                                                             */
/* ========================================================================== */

#define MRD_LOG_INFO(fmt, ...) \
    KdPrintEx((DPFLTR_IHVDRIVER_ID, DPFLTR_INFO_LEVEL, \
               "MemReader [INFO]: " fmt "\n", ##__VA_ARGS__))

#define MRD_LOG_WARN(fmt, ...) \
    KdPrintEx((DPFLTR_IHVDRIVER_ID, DPFLTR_WARNING_LEVEL, \
               "MemReader [WARN]: " fmt "\n", ##__VA_ARGS__))

#define MRD_LOG_ERROR(fmt, ...) \
    KdPrintEx((DPFLTR_IHVDRIVER_ID, DPFLTR_ERROR_LEVEL, \
               "MemReader [ERROR]: " fmt "\n", ##__VA_ARGS__))

/* ========================================================================== */
/* Wire structures                                                            */
/* ========================================================================== */

#pragma pack(push, 1)

typedef struct _MRD_READ_REQUEST {
    ULONG       ProcessId;      /* Target PID */
    ULONGLONG   Address;        /* Starting virtual address */
    ULONG       Size;           /* Bytes to read (1..MRD_MAX_READ_SIZE) */
    ULONG       Flags;          /* Reserved, must be zero */
} MRD_READ_REQUEST, *PMRD_READ_REQUEST;

C_ASSERT(sizeof(MRD_READ_REQUEST) == 20);

typedef struct _MRD_DRIVER_INFO {
    ULONG       StructSize;     /* sizeof(MRD_DRIVER_INFO) */
    ULONG       VersionMajor;
    ULONG       VersionMinor;
    ULONG       VersionPatch;
    ULONG       MaxReadSize;
    ULONG       Features;       /* Bitmask: 0x1 = SID check, 0x2 = session check */
} MRD_DRIVER_INFO, *PMRD_DRIVER_INFO;

C_ASSERT(sizeof(MRD_DRIVER_INFO) == 24);

#pragma pack(pop)

/* ========================================================================== */
/* Dynamically resolved routines                                              */
/* ========================================================================== */

typedef NTSTATUS (NTAPI *PFN_ZW_READ_VIRTUAL_MEMORY)(
    _In_ HANDLE ProcessHandle,
    _In_ PVOID BaseAddress,
    _Out_writes_bytes_(NumberOfBytesToRead) PVOID Buffer,
    _In_ SIZE_T NumberOfBytesToRead,
    _Out_opt_ PSIZE_T NumberOfBytesRead
);

typedef NTSTATUS (NTAPI *PFN_ZW_QUERY_VIRTUAL_MEMORY)(
    _In_ HANDLE ProcessHandle,
    _In_opt_ PVOID BaseAddress,
    _In_ ULONG MemoryInformationClass,
    _Out_writes_bytes_(MemoryInformationLength) PVOID MemoryInformation,
    _In_ SIZE_T MemoryInformationLength,
    _Out_opt_ PSIZE_T ReturnLength
);

typedef BOOLEAN (NTAPI *PFN_PS_IS_PROTECTED_PROCESS)(
    _In_ PEPROCESS Process
);

typedef BOOLEAN (NTAPI *PFN_PS_IS_PROTECTED_PROCESS_LIGHT)(
    _In_ PEPROCESS Process
);

typedef BOOLEAN (NTAPI *PFN_PS_IS_SECURE_PROCESS)(
    _In_ PEPROCESS Process
);

/* Global function pointers — set once at DriverEntry, cleared at Unload */
static PFN_ZW_READ_VIRTUAL_MEMORY          g_ZwReadVirtualMemory       = NULL;
static PFN_ZW_QUERY_VIRTUAL_MEMORY         g_ZwQueryVirtualMemory      = NULL;
static PFN_PS_IS_PROTECTED_PROCESS         g_PsIsProtectedProcess      = NULL;
static PFN_PS_IS_PROTECTED_PROCESS_LIGHT   g_PsIsProtectedProcessLight = NULL;
static PFN_PS_IS_SECURE_PROCESS            g_PsIsSecureProcess         = NULL;

/* Version */
#define MRD_VERSION_MAJOR   2
#define MRD_VERSION_MINOR   0
#define MRD_VERSION_PATCH   0

/* ========================================================================== */
/* Forward declarations                                                       */
/* ========================================================================== */

DRIVER_INITIALIZE   DriverEntry;
DRIVER_UNLOAD       MrdDriverUnload;
DRIVER_DISPATCH     MrdDispatchCreateClose;
DRIVER_DISPATCH     MrdDispatchDeviceControl;
DRIVER_DISPATCH     MrdDispatchUnsupported;

/* ========================================================================== */
/* Utility: safe arithmetic                                                   */
/* ========================================================================== */

_Must_inspect_result_
static BOOLEAN
MrdSafeAddU64(
    _In_ ULONGLONG A,
    _In_ ULONGLONG B,
    _Out_ PULONGLONG Result
)
{
    if (A > (MAXULONGLONG - B)) {
        *Result = 0;
        return FALSE;
    }
    *Result = A + B;
    return TRUE;
}

_Must_inspect_result_
static BOOLEAN
MrdSafeAddPtr(
    _In_ ULONG_PTR A,
    _In_ ULONG_PTR B,
    _Out_ PULONG_PTR Result
)
{
    if (A > (MAXULONG_PTR - B)) {
        *Result = 0;
        return FALSE;
    }
    *Result = A + B;
    return TRUE;
}

/* ========================================================================== */
/* Routine resolution                                                         */
/* ========================================================================== */

static PVOID
MrdResolveRoutine(
    _In_ PCWSTR RoutineName
)
{
    UNICODE_STRING name;
    RtlInitUnicodeString(&name, RoutineName);
    return MmGetSystemRoutineAddress(&name);
}

static NTSTATUS
MrdResolveAllRoutines(
    VOID
)
{
    g_ZwReadVirtualMemory = (PFN_ZW_READ_VIRTUAL_MEMORY)
        MrdResolveRoutine(L"ZwReadVirtualMemory");

    g_ZwQueryVirtualMemory = (PFN_ZW_QUERY_VIRTUAL_MEMORY)
        MrdResolveRoutine(L"ZwQueryVirtualMemory");

    g_PsIsProtectedProcess = (PFN_PS_IS_PROTECTED_PROCESS)
        MrdResolveRoutine(L"PsIsProtectedProcess");

    g_PsIsProtectedProcessLight = (PFN_PS_IS_PROTECTED_PROCESS_LIGHT)
        MrdResolveRoutine(L"PsIsProtectedProcessLight");

    g_PsIsSecureProcess = (PFN_PS_IS_SECURE_PROCESS)
        MrdResolveRoutine(L"PsIsSecureProcess");

    if (g_ZwReadVirtualMemory == NULL) {
        MRD_LOG_ERROR("Failed to resolve ZwReadVirtualMemory");
        return STATUS_PROCEDURE_NOT_FOUND;
    }

    if (g_ZwQueryVirtualMemory == NULL) {
        MRD_LOG_ERROR("Failed to resolve ZwQueryVirtualMemory");
        return STATUS_PROCEDURE_NOT_FOUND;
    }

    if (g_PsIsProtectedProcess == NULL) {
        MRD_LOG_ERROR("Failed to resolve PsIsProtectedProcess");
        return STATUS_PROCEDURE_NOT_FOUND;
    }

    if (g_PsIsProtectedProcessLight == NULL) {
        MRD_LOG_ERROR("Failed to resolve PsIsProtectedProcessLight");
        return STATUS_PROCEDURE_NOT_FOUND;
    }

    if (g_PsIsSecureProcess == NULL) {
        MRD_LOG_ERROR("Failed to resolve PsIsSecureProcess");
        return STATUS_PROCEDURE_NOT_FOUND;
    }

    MRD_LOG_INFO("All required routines resolved successfully");
    return STATUS_SUCCESS;
}

/* ========================================================================== */
/* Security: SID and session validation                                       */
/* ========================================================================== */

static BOOLEAN
MrdIsServiceAccountSid(
    _In_ PSID Sid
)
{
    SID_IDENTIFIER_AUTHORITY ntAuthority = SECURITY_NT_AUTHORITY;
    PSID_IDENTIFIER_AUTHORITY sidAuthority;
    PUCHAR subCount;
    ULONG firstRid;

    if (Sid == NULL || !RtlValidSid(Sid)) {
        return TRUE; /* Fail closed */
    }

    sidAuthority = RtlIdentifierAuthoritySid(Sid);
    if (RtlCompareMemory(sidAuthority, &ntAuthority, sizeof(ntAuthority))
        != sizeof(ntAuthority)) {
        return FALSE;
    }

    subCount = RtlSubAuthorityCountSid(Sid);
    if (subCount == NULL || *subCount == 0) {
        return FALSE;
    }

    firstRid = *RtlSubAuthoritySid(Sid, 0);

    switch (firstRid) {
    case MRD_RID_LOCAL_SYSTEM:
    case MRD_RID_LOCAL_SERVICE:
    case MRD_RID_NETWORK_SERVICE:
    case MRD_RID_SERVICE_GROUP:
    case MRD_RID_IIS_APPPOOL:
    case MRD_RID_VIRTUAL_SERVICE:
    case MRD_RID_UMFD:
        return TRUE;
    default:
        return FALSE;
    }
}

/*
 * Enforces:
 *   1. Same interactive session (no cross-session or session-0 reads)
 *   2. Same user SID
 *   3. Neither process is running under a service account
 */
static NTSTATUS
MrdValidateProcessOwnership(
    _In_ PEPROCESS RequestorProcess,
    _In_ PEPROCESS TargetProcess
)
{
    NTSTATUS status;
    PACCESS_TOKEN requestorToken = NULL;
    PACCESS_TOKEN targetToken = NULL;
    PTOKEN_USER requestorUser = NULL;
    PTOKEN_USER targetUser = NULL;
    ULONG requestorSession;
    ULONG targetSession;

    /* Session check */
    requestorSession = PsGetProcessSessionId(RequestorProcess);
    targetSession = PsGetProcessSessionId(TargetProcess);

    if (requestorSession == 0) {
        MRD_LOG_WARN("Requestor is in session 0 (service context)");
        return STATUS_ACCESS_DENIED;
    }

    if (targetSession == 0) {
        MRD_LOG_WARN("Target is in session 0 (service/system context)");
        return STATUS_ACCESS_DENIED;
    }

    if (requestorSession != targetSession) {
        MRD_LOG_WARN("Session mismatch: requestor=%lu target=%lu",
                     requestorSession, targetSession);
        return STATUS_ACCESS_DENIED;
    }

    /* Token-based SID comparison */
    requestorToken = PsReferencePrimaryToken(RequestorProcess);
    targetToken = PsReferencePrimaryToken(TargetProcess);

    if (requestorToken == NULL || targetToken == NULL) {
        status = STATUS_NO_TOKEN;
        goto Cleanup;
    }

    status = SeQueryInformationToken(requestorToken, TokenUser,
                                     (PVOID *)&requestorUser);
    if (!NT_SUCCESS(status)) {
        MRD_LOG_ERROR("Failed to query requestor token: 0x%08X", status);
        goto Cleanup;
    }

    status = SeQueryInformationToken(targetToken, TokenUser,
                                     (PVOID *)&targetUser);
    if (!NT_SUCCESS(status)) {
        MRD_LOG_ERROR("Failed to query target token: 0x%08X", status);
        goto Cleanup;
    }

    /* Validate SIDs exist and are well-formed */
    if (requestorUser == NULL || targetUser == NULL ||
        requestorUser->User.Sid == NULL || targetUser->User.Sid == NULL ||
        !RtlValidSid(requestorUser->User.Sid) ||
        !RtlValidSid(targetUser->User.Sid)) {
        MRD_LOG_ERROR("Invalid SID in token data");
        status = STATUS_INVALID_SID;
        goto Cleanup;
    }

    /* Reject service accounts on either side */
    if (MrdIsServiceAccountSid(requestorUser->User.Sid)) {
        MRD_LOG_WARN("Requestor runs under a service account SID");
        status = STATUS_ACCESS_DENIED;
        goto Cleanup;
    }

    if (MrdIsServiceAccountSid(targetUser->User.Sid)) {
        MRD_LOG_WARN("Target runs under a service account SID");
        status = STATUS_ACCESS_DENIED;
        goto Cleanup;
    }

    /* SIDs must match */
    if (!RtlEqualSid(requestorUser->User.Sid, targetUser->User.Sid)) {
        MRD_LOG_WARN("SID mismatch between requestor and target");
        status = STATUS_ACCESS_DENIED;
        goto Cleanup;
    }

    status = STATUS_SUCCESS;

Cleanup:
    if (targetUser != NULL)     ExFreePool(targetUser);
    if (requestorUser != NULL)  ExFreePool(requestorUser);
    if (targetToken != NULL)    PsDereferencePrimaryToken(targetToken);
    if (requestorToken != NULL) PsDereferencePrimaryToken(requestorToken);

    return status;
}

/* ========================================================================== */
/* Security: process protection and criticality checks                        */
/* ========================================================================== */

static NTSTATUS
MrdValidateTargetProcess(
    _In_ PEPROCESS RequestorProcess,
    _In_ PEPROCESS TargetProcess,
    _In_ ULONG TargetPid
)
{
    NTSTATUS status;

    /* Hard-reject system and idle */
    if (TargetPid == 0 || TargetPid == 4) {
        MRD_LOG_WARN("Rejected read against system/idle PID %lu", TargetPid);
        return STATUS_ACCESS_DENIED;
    }

    /* PsInitialSystemProcess is the System process object */
    if (TargetProcess == PsInitialSystemProcess) {
        MRD_LOG_WARN("Rejected read against PsInitialSystemProcess");
        return STATUS_ACCESS_DENIED;
    }

    /* Protected Process (PP) */
    if (g_PsIsProtectedProcess(TargetProcess)) {
        MRD_LOG_WARN("PID %lu is a Protected Process", TargetPid);
        return STATUS_ACCESS_DENIED;
    }

    /* Protected Process Light (PPL) */
    if (g_PsIsProtectedProcessLight(TargetProcess)) {
        MRD_LOG_WARN("PID %lu is a Protected Process Light", TargetPid);
        return STATUS_ACCESS_DENIED;
    }

    /* Secure Process (VBS/IUM) */
    if (g_PsIsSecureProcess(TargetProcess)) {
        MRD_LOG_WARN("PID %lu is a Secure Process", TargetPid);
        return STATUS_ACCESS_DENIED;
    }

    /* Same-user, same-session */
    status = MrdValidateProcessOwnership(RequestorProcess, TargetProcess);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    return STATUS_SUCCESS;
}

/* ========================================================================== */
/* Process handle acquisition with access check                               */
/* ========================================================================== */

static NTSTATUS
MrdOpenTargetProcess(
    _In_ PEPROCESS RequestorProcess,
    _In_ ULONG ProcessId,
    _Out_ PHANDLE ProcessHandle
)
{
    NTSTATUS status;
    PEPROCESS targetProcess = NULL;

    *ProcessHandle = NULL;

    /* Lookup by PID */
    status = PsLookupProcessByProcessId(
        (HANDLE)(ULONG_PTR)ProcessId,
        &targetProcess
    );

    if (!NT_SUCCESS(status)) {
        MRD_LOG_ERROR("PsLookupProcessByProcessId(%lu) failed: 0x%08X",
                      ProcessId, status);
        return status;
    }

    /* Run all security checks */
    status = MrdValidateTargetProcess(RequestorProcess, targetProcess, ProcessId);
    if (!NT_SUCCESS(status)) {
        ObDereferenceObject(targetProcess);
        return status;
    }

    /*
     * Open with OBJ_FORCE_ACCESS_CHECK so the kernel still enforces the
     * target's process DACL. We are NOT bypassing Windows access control.
     * The handle is opened in UserMode context.
     */
    status = ObOpenObjectByPointer(
        targetProcess,
        OBJ_KERNEL_HANDLE | OBJ_FORCE_ACCESS_CHECK,
        NULL,
        PROCESS_QUERY_INFORMATION | PROCESS_VM_READ,
        *PsProcessType,
        UserMode,
        ProcessHandle
    );

    if (!NT_SUCCESS(status)) {
        MRD_LOG_ERROR("ObOpenObjectByPointer for PID %lu failed: 0x%08X",
                      ProcessId, status);
    }

    ObDereferenceObject(targetProcess);
    return status;
}

/* ========================================================================== */
/* Process liveness and criticality via handle                                */
/* ========================================================================== */

typedef struct _MRD_PROCESS_BASIC_INFORMATION {
    NTSTATUS    ExitStatus;
    PVOID       PebBaseAddress;
    ULONG_PTR   AffinityMask;
    KPRIORITY   BasePriority;
    ULONG_PTR   UniqueProcessId;
    ULONG_PTR   InheritedFromUniqueProcessId;
} MRD_PROCESS_BASIC_INFORMATION, *PMRD_PROCESS_BASIC_INFORMATION;

static NTSTATUS
MrdCheckProcessAliveAndNonCritical(
    _In_ HANDLE ProcessHandle,
    _In_ ULONG ProcessId
)
{
    NTSTATUS status;
    MRD_PROCESS_BASIC_INFORMATION basicInfo;
    ULONG breakOnTermination = 0;
    ULONG returnLength = 0;

    RtlZeroMemory(&basicInfo, sizeof(basicInfo));

    /* Query basic info to check ExitStatus */
    status = ZwQueryInformationProcess(
        ProcessHandle,
        MRD_PROCESS_BASIC_INFORMATION,
        &basicInfo,
        sizeof(basicInfo),
        &returnLength
    );

    if (!NT_SUCCESS(status)) {
        MRD_LOG_ERROR("ZwQueryInformationProcess(Basic) PID %lu: 0x%08X",
                      ProcessId, status);
        return status;
    }

    /* STATUS_PENDING means still running */
    if (basicInfo.ExitStatus != STATUS_PENDING) {
        MRD_LOG_WARN("PID %lu has exited (ExitStatus=0x%08X)",
                     ProcessId, basicInfo.ExitStatus);
        return STATUS_PROCESS_IS_TERMINATING;
    }

    /* Check BreakOnTermination (critical process flag) */
    returnLength = 0;
    status = ZwQueryInformationProcess(
        ProcessHandle,
        MRD_PROCESS_BREAK_ON_TERMINATION,
        &breakOnTermination,
        sizeof(breakOnTermination),
        &returnLength
    );

    if (!NT_SUCCESS(status)) {
        /* Fail closed — if we can't determine criticality, deny */
        MRD_LOG_WARN("Cannot query BreakOnTermination for PID %lu: 0x%08X",
                     ProcessId, status);
        return STATUS_ACCESS_DENIED;
    }

    if (breakOnTermination != 0) {
        MRD_LOG_WARN("PID %lu is a critical process (BreakOnTermination set)",
                     ProcessId);
        return STATUS_ACCESS_DENIED;
    }

    return STATUS_SUCCESS;
}

/* ========================================================================== */
/* Address range validation                                                   */
/* ========================================================================== */

static BOOLEAN
MrdIsReadableProtection(
    _In_ ULONG Protect
)
{
    ULONG base;

    /* Guard and no-access instantly disqualify */
    if ((Protect & PAGE_GUARD) || (Protect & PAGE_NOACCESS)) {
        return FALSE;
    }

    base = Protect & 0xFF;

    switch (base) {
    case PAGE_READONLY:
    case PAGE_READWRITE:
    case PAGE_WRITECOPY:
    case PAGE_EXECUTE_READ:
    case PAGE_EXECUTE_READWRITE:
    case PAGE_EXECUTE_WRITECOPY:
        return TRUE;
    default:
        return FALSE;
    }
}

/*
 * Walks every memory region in the requested [Address, Address+Size) range
 * and confirms each region is:
 *   - Below MmHighestUserAddress (not kernel VA)
 *   - MEM_COMMIT state
 *   - Readable protection (not NOACCESS, not GUARD)
 *
 * Returns STATUS_SUCCESS only if the ENTIRE range is valid.
 */
static NTSTATUS
MrdValidateAddressRange(
    _In_ HANDLE ProcessHandle,
    _In_ ULONGLONG Address,
    _In_ ULONG Size
)
{
    NTSTATUS status;
    ULONGLONG requestedEnd;
    ULONGLONG highestUser;
    ULONGLONG currentAddr;
    ULONGLONG regionBase;
    ULONGLONG regionEnd;
    MEMORY_BASIC_INFORMATION mbi;
    SIZE_T returnLength;

    /* Overflow check on Address + Size */
    if (!MrdSafeAddU64(Address, (ULONGLONG)Size, &requestedEnd)) {
        MRD_LOG_WARN("Address range overflows 64 bits");
        return STATUS_INTEGER_OVERFLOW;
    }

    /* Must be entirely in user VA space */
    highestUser = (ULONGLONG)(ULONG_PTR)MmHighestUserAddress;

    if (Address > highestUser) {
        MRD_LOG_WARN("Address 0x%I64X is above MmHighestUserAddress", Address);
        return STATUS_ACCESS_VIOLATION;
    }

    if (requestedEnd == 0 || (requestedEnd - 1) > highestUser) {
        MRD_LOG_WARN("Range end 0x%I64X exceeds MmHighestUserAddress", requestedEnd);
        return STATUS_ACCESS_VIOLATION;
    }

    /* Walk region by region */
    currentAddr = Address;

    while (currentAddr < requestedEnd) {
        RtlZeroMemory(&mbi, sizeof(mbi));
        returnLength = 0;

        status = g_ZwQueryVirtualMemory(
            ProcessHandle,
            (PVOID)(ULONG_PTR)currentAddr,
            MRD_MEMORY_BASIC_INFORMATION_CLASS,
            &mbi,
            sizeof(mbi),
            &returnLength
        );

        if (!NT_SUCCESS(status)) {
            MRD_LOG_WARN("ZwQueryVirtualMemory at 0x%I64X failed: 0x%08X",
                         currentAddr, status);
            return status;
        }

        if (returnLength < sizeof(mbi)) {
            return STATUS_INFO_LENGTH_MISMATCH;
        }

        /* Must be committed */
        if (mbi.State != MEM_COMMIT) {
            MRD_LOG_WARN("Address 0x%I64X region is not MEM_COMMIT (State=0x%X)",
                         currentAddr, mbi.State);
            return STATUS_MEMORY_NOT_ALLOCATED;
        }

        /* Must be readable */
        if (!MrdIsReadableProtection(mbi.Protect)) {
            MRD_LOG_WARN("Address 0x%I64X protection 0x%X is not readable",
                         currentAddr, mbi.Protect);
            return STATUS_ACCESS_VIOLATION;
        }

        /* Compute region boundaries */
        regionBase = (ULONGLONG)(ULONG_PTR)mbi.BaseAddress;

        if (!MrdSafeAddU64(regionBase, (ULONGLONG)mbi.RegionSize, &regionEnd)) {
            return STATUS_INTEGER_OVERFLOW;
        }

        /* Sanity: current address should be within this region */
        if (mbi.RegionSize == 0 || currentAddr < regionBase || currentAddr >= regionEnd) {
            MRD_LOG_ERROR("Inconsistent region at 0x%I64X", currentAddr);
            return STATUS_INVALID_ADDRESS;
        }

        /* Advance to next region or end */
        if (regionEnd >= requestedEnd) {
            currentAddr = requestedEnd; /* Done */
        } else {
            currentAddr = regionEnd; /* Next region */
        }
    }

    return STATUS_SUCCESS;
}

/* ========================================================================== */
/* IOCTL: Read Process Memory                                                 */
/* ========================================================================== */

static NTSTATUS
MrdHandleReadMemory(
    _Inout_ PIRP Irp,
    _In_ PIO_STACK_LOCATION IrpStack,
    _Out_ PULONG_PTR BytesTransferred
)
{
    NTSTATUS status;
    MRD_READ_REQUEST request;
    PEPROCESS requestorProcess;
    HANDLE processHandle = NULL;
    PVOID outputBuffer;
    SIZE_T bytesRead = 0;
    ULONG inputLength;
    ULONG outputLength;

    *BytesTransferred = 0;

    /* Only accept user-mode requests */
    if (Irp->RequestorMode != UserMode) {
        MRD_LOG_ERROR("Rejected kernel-mode IOCTL call");
        return STATUS_ACCESS_DENIED;
    }

    inputLength = IrpStack->Parameters.DeviceIoControl.InputBufferLength;
    outputLength = IrpStack->Parameters.DeviceIoControl.OutputBufferLength;

    /* Validate input buffer */
    if (inputLength < sizeof(MRD_READ_REQUEST)) {
        MRD_LOG_ERROR("Input buffer too small: %lu < %lu",
                      inputLength, (ULONG)sizeof(MRD_READ_REQUEST));
        return STATUS_INVALID_PARAMETER;
    }

    if (Irp->AssociatedIrp.SystemBuffer == NULL) {
        return STATUS_INVALID_PARAMETER;
    }

    /* Copy request from system buffer */
    RtlCopyMemory(&request, Irp->AssociatedIrp.SystemBuffer, sizeof(request));

    /* Validate request fields */
    if (request.ProcessId == 0) {
        return STATUS_INVALID_PARAMETER;
    }

    if (request.Size == 0 || request.Size > MRD_MAX_READ_SIZE) {
        MRD_LOG_ERROR("Invalid size: %lu (max %lu)", request.Size, MRD_MAX_READ_SIZE);
        return STATUS_INVALID_BUFFER_SIZE;
    }

    if (request.Flags != 0) {
        MRD_LOG_ERROR("Reserved flags must be zero, got 0x%08X", request.Flags);
        return STATUS_INVALID_PARAMETER;
    }

    if (outputLength < request.Size) {
        MRD_LOG_ERROR("Output buffer %lu < requested size %lu",
                      outputLength, request.Size);
        return STATUS_BUFFER_TOO_SMALL;
    }

    /* Validate MDL output buffer */
    if (Irp->MdlAddress == NULL) {
        MRD_LOG_ERROR("No MDL for output buffer");
        return STATUS_INVALID_USER_BUFFER;
    }

    /* Get requestor context */
    requestorProcess = IoGetRequestorProcess(Irp);

    if (requestorProcess == NULL || requestorProcess != PsGetCurrentProcess()) {
        MRD_LOG_ERROR("Cannot determine requestor process context");
        return STATUS_INVALID_DEVICE_STATE;
    }

    /* Map output buffer via MDL */
    outputBuffer = MmGetSystemAddressForMdlSafe(
        Irp->MdlAddress,
        NormalPagePriority | MdlMappingNoExecute
    );

    if (outputBuffer == NULL) {
        MRD_LOG_ERROR("Failed to map MDL output buffer");
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    /* Open target with full security validation */
    status = MrdOpenTargetProcess(requestorProcess, request.ProcessId, &processHandle);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    /* Confirm process is alive and non-critical */
    status = MrdCheckProcessAliveAndNonCritical(processHandle, request.ProcessId);
    if (!NT_SUCCESS(status)) {
        goto Exit;
    }

    /* Validate the entire address range */
    status = MrdValidateAddressRange(processHandle, request.Address, request.Size);
    if (!NT_SUCCESS(status)) {
        goto Exit;
    }

    /* Zero output buffer before read (defense in depth) */
    RtlZeroMemory(outputBuffer, request.Size);

    /* Perform the actual memory read */
    status = g_ZwReadVirtualMemory(
        processHandle,
        (PVOID)(ULONG_PTR)request.Address,
        outputBuffer,
        (SIZE_T)request.Size,
        &bytesRead
    );

    /* Sanity check return */
    if (bytesRead > (SIZE_T)request.Size) {
        MRD_LOG_ERROR("ZwReadVirtualMemory returned more bytes than requested");
        status = STATUS_DATA_ERROR;
        bytesRead = 0;
        goto Exit;
    }

    /*
     * The target's address space can change between validation and read.
     * Accept partial reads as success (the client handles continuation).
     * Zero-byte reads remain errors.
     */
    if (status == STATUS_PARTIAL_COPY && bytesRead > 0) {
        status = STATUS_SUCCESS;
    }

    if (NT_SUCCESS(status) && bytesRead == 0) {
        status = STATUS_UNSUCCESSFUL;
    }

    if (NT_SUCCESS(status)) {
        *BytesTransferred = (ULONG_PTR)bytesRead;

        MRD_LOG_INFO("Read %Iu bytes from PID %lu at 0x%I64X",
                     bytesRead, request.ProcessId, request.Address);
    } else {
        MRD_LOG_ERROR("ZwReadVirtualMemory PID %lu addr 0x%I64X: 0x%08X",
                      request.ProcessId, request.Address, status);
    }

Exit:
    if (processHandle != NULL) {
        ZwClose(processHandle);
    }

    return status;
}

/* ========================================================================== */
/* IOCTL: Query Driver Info                                                   */
/* ========================================================================== */

static NTSTATUS
MrdHandleQueryInfo(
    _Inout_ PIRP Irp,
    _In_ PIO_STACK_LOCATION IrpStack,
    _Out_ PULONG_PTR BytesTransferred
)
{
    MRD_DRIVER_INFO info;
    ULONG outputLength;

    *BytesTransferred = 0;

    outputLength = IrpStack->Parameters.DeviceIoControl.OutputBufferLength;

    if (outputLength < sizeof(MRD_DRIVER_INFO)) {
        return STATUS_BUFFER_TOO_SMALL;
    }

    if (Irp->AssociatedIrp.SystemBuffer == NULL) {
        return STATUS_INVALID_PARAMETER;
    }

    RtlZeroMemory(&info, sizeof(info));
    info.StructSize     = sizeof(MRD_DRIVER_INFO);
    info.VersionMajor   = MRD_VERSION_MAJOR;
    info.VersionMinor   = MRD_VERSION_MINOR;
    info.VersionPatch   = MRD_VERSION_PATCH;
    info.MaxReadSize    = MRD_MAX_READ_SIZE;
    info.Features       = 0x1 | 0x2; /* SID check + session check */

    RtlCopyMemory(Irp->AssociatedIrp.SystemBuffer, &info, sizeof(info));
    *BytesTransferred = sizeof(info);

    return STATUS_SUCCESS;
}

/* ========================================================================== */
/* Dispatch routines                                                          */
/* ========================================================================== */

_Use_decl_annotations_
NTSTATUS
MrdDispatchCreateClose(
    PDEVICE_OBJECT DeviceObject,
    PIRP Irp
)
{
    UNREFERENCED_PARAMETER(DeviceObject);

    Irp->IoStatus.Status = STATUS_SUCCESS;
    Irp->IoStatus.Information = 0;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return STATUS_SUCCESS;
}

_Use_decl_annotations_
NTSTATUS
MrdDispatchUnsupported(
    PDEVICE_OBJECT DeviceObject,
    PIRP Irp
)
{
    UNREFERENCED_PARAMETER(DeviceObject);

    Irp->IoStatus.Status = STATUS_INVALID_DEVICE_REQUEST;
    Irp->IoStatus.Information = 0;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return STATUS_INVALID_DEVICE_REQUEST;
}

_Use_decl_annotations_
NTSTATUS
MrdDispatchDeviceControl(
    PDEVICE_OBJECT DeviceObject,
    PIRP Irp
)
{
    PIO_STACK_LOCATION irpStack;
    ULONG controlCode;
    ULONG_PTR bytesTransferred = 0;
    NTSTATUS status;

    UNREFERENCED_PARAMETER(DeviceObject);

    /* Must be at PASSIVE_LEVEL for Zw* calls */
    if (KeGetCurrentIrql() != PASSIVE_LEVEL) {
        Irp->IoStatus.Status = STATUS_INVALID_DEVICE_STATE;
        Irp->IoStatus.Information = 0;
        IoCompleteRequest(Irp, IO_NO_INCREMENT);
        return STATUS_INVALID_DEVICE_STATE;
    }

    irpStack = IoGetCurrentIrpStackLocation(Irp);
    controlCode = irpStack->Parameters.DeviceIoControl.IoControlCode;

    switch (controlCode) {
    case IOCTL_MRD_READ_PROCESS_MEMORY:
        status = MrdHandleReadMemory(Irp, irpStack, &bytesTransferred);
        break;

    case IOCTL_MRD_QUERY_INFO:
        status = MrdHandleQueryInfo(Irp, irpStack, &bytesTransferred);
        break;

    default:
        MRD_LOG_WARN("Unknown IOCTL code: 0x%08X", controlCode);
        status = STATUS_INVALID_DEVICE_REQUEST;
        break;
    }

    Irp->IoStatus.Status = status;
    Irp->IoStatus.Information = NT_SUCCESS(status) ? bytesTransferred : 0;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return status;
}

/* ========================================================================== */
/* Driver lifecycle                                                           */
/* ========================================================================== */

_Use_decl_annotations_
VOID
MrdDriverUnload(
    PDRIVER_OBJECT DriverObject
)
{
    UNICODE_STRING symLink;

    RtlInitUnicodeString(&symLink, MRD_SYMBOLIC_LINK);
    IoDeleteSymbolicLink(&symLink);

    if (DriverObject->DeviceObject != NULL) {
        IoDeleteDevice(DriverObject->DeviceObject);
    }

    /* Clear function pointers */
    g_ZwReadVirtualMemory = NULL;
    g_ZwQueryVirtualMemory = NULL;
    g_PsIsProtectedProcess = NULL;
    g_PsIsProtectedProcessLight = NULL;
    g_PsIsSecureProcess = NULL;

    MRD_LOG_INFO("Driver unloaded");
}

_Use_decl_annotations_
NTSTATUS
DriverEntry(
    PDRIVER_OBJECT DriverObject,
    PUNICODE_STRING RegistryPath
)
{
    NTSTATUS status;
    PDEVICE_OBJECT deviceObject = NULL;
    UNICODE_STRING deviceName;
    UNICODE_STRING symLink;
    UNICODE_STRING sddl;
    ULONG i;

    UNREFERENCED_PARAMETER(RegistryPath);

    MRD_LOG_INFO("DriverEntry starting (v%d.%d.%d)",
                 MRD_VERSION_MAJOR, MRD_VERSION_MINOR, MRD_VERSION_PATCH);

    /* Resolve all required routines — fail immediately if unavailable */
    status = MrdResolveAllRoutines();
    if (!NT_SUCCESS(status)) {
        MRD_LOG_ERROR("Routine resolution failed — driver will not load");
        return status;
    }

    /* Set all major functions to unsupported first */
    for (i = 0; i <= IRP_MJ_MAXIMUM_FUNCTION; i++) {
        DriverObject->MajorFunction[i] = MrdDispatchUnsupported;
    }

    DriverObject->MajorFunction[IRP_MJ_CREATE]         = MrdDispatchCreateClose;
    DriverObject->MajorFunction[IRP_MJ_CLOSE]          = MrdDispatchCreateClose;
    DriverObject->MajorFunction[IRP_MJ_DEVICE_CONTROL] = MrdDispatchDeviceControl;
    DriverObject->DriverUnload                         = MrdDriverUnload;

    /* Create device with admin-only ACL */
    RtlInitUnicodeString(&deviceName, MRD_DEVICE_NAME);
    RtlInitUnicodeString(&symLink, MRD_SYMBOLIC_LINK);

    /*
     * SDDL: D:P(A;;GA;;;BA)
     *   D:P = DACL, protected (no inheritance)
     *   A;;GA;;;BA = Allow Generic All to Built-in Administrators
     *
     * Only administrators can open this device. SID/session checks
     * provide additional enforcement per-IOCTL.
     */
    RtlInitUnicodeString(&sddl, L"D:P(A;;GA;;;BA)");

    status = IoCreateDeviceSecure(
        DriverObject,
        0,
        &deviceName,
        FILE_DEVICE_UNKNOWN,
        FILE_DEVICE_SECURE_OPEN,
        FALSE,
        &sddl,
        &GUID_DEVCLASS_MEM_READER,
        &deviceObject
    );

    if (!NT_SUCCESS(status)) {
        MRD_LOG_ERROR("IoCreateDeviceSecure failed: 0x%08X", status);
        return status;
    }

    /* Create symbolic link for user-mode access */
    status = IoCreateSymbolicLink(&symLink, &deviceName);
    if (!NT_SUCCESS(status)) {
        MRD_LOG_ERROR("IoCreateSymbolicLink failed: 0x%08X", status);
        IoDeleteDevice(deviceObject);
        return status;
    }

    /* Use direct I/O for output (MDL-based, zero-copy) */
    deviceObject->Flags |= DO_DIRECT_IO;
    deviceObject->Flags &= ~DO_DEVICE_INITIALIZING;

    MRD_LOG_INFO("Driver loaded — device: %wZ, max_read: %lu bytes",
                 &deviceName, MRD_MAX_READ_SIZE);

    return STATUS_SUCCESS;
}
