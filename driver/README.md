# MemReader — Live Process Memory Reader (Kernel Driver)

Windows x64 kernel driver that reads live process memory via IOCTL, with a production Python client and automated deployment scripts.

---

## Architecture

```
driver/
├── src/
│   ├── MemReaderDriver.c          # WDM kernel driver (main source)
│   ├── MemReaderShared.h          # Shared definitions (driver + client)
│   ├── MemReaderDriver.vcxproj    # Visual Studio project
│   └── MemReaderDriver.sln        # Visual Studio solution
├── client/
│   ├── memreader.py               # Python client (CLI + library)
│   └── memreader_config.example.json  # Example config
├── scripts/
│   └── deploy.ps1                 # Build/sign/install/uninstall automation
├── inf/
│   └── MemReaderDriver.inf        # INF for formal installation
└── README.md
```

---

## Security Model

The driver enforces multiple layers of security. It does **not** bypass Windows access control.

| Check | Description |
|-------|-------------|
| Admin-only DACL | Device created with `D:P(A;;GA;;;BA)` — only Administrators can open it |
| User-mode only | Rejects kernel-mode IOCTL callers |
| Same SID | Requestor's primary token SID must match target's primary token SID |
| Same session | Both processes must be in the same interactive session (not session 0) |
| Service account rejection | Blocks LocalSystem, LocalService, NetworkService, IIS AppPool, virtual service accounts |
| System/Idle rejection | PID 0 and PID 4 are always denied |
| Protected Process (PP) | Denies targets with PP protection |
| Protected Process Light (PPL) | Denies targets with PPL protection |
| Secure Process (VBS/IUM) | Denies VTL-1 isolated processes |
| Critical process | Denies processes with BreakOnTermination flag |
| OBJ_FORCE_ACCESS_CHECK | Kernel still enforces the target's DACL (no ACL bypass) |
| Address validation | Full range walk — every region must be MEM_COMMIT with readable protection |
| Kernel VA rejection | Addresses above MmHighestUserAddress are denied |
| Overflow protection | All address arithmetic uses safe-add with overflow checks |
| Dynamic resolution | ZwReadVirtualMemory/ZwQueryVirtualMemory resolved at load time; driver refuses to start if unavailable |

---

## Prerequisites

- **Windows 10/11 x64** (target and build)
- **Visual Studio 2019 or 2022** with:
  - Desktop development with C++
  - Windows SDK (matching your OS)
  - Windows Driver Kit (WDK) matching the SDK version
- **Python 3.8+** for the client
- **Administrator privileges** for signing, installing, and using the driver
- **Test VM recommended** — kernel driver bugs cause BSODs

---

## Quick Start

### One-command deployment (build + sign + install):

```powershell
# From elevated PowerShell
cd driver\scripts
.\deploy.ps1 -Action enable-test    # One-time, requires reboot
# After reboot:
.\deploy.ps1 -Action all
```

### Manual steps:

```powershell
# 1. Build
.\deploy.ps1 -Action build

# 2. Enable test signing (one-time, reboot required)
.\deploy.ps1 -Action enable-test

# 3. Sign the driver
.\deploy.ps1 -Action sign

# 4. Install and start
.\deploy.ps1 -Action install

# 5. Verify
.\deploy.ps1 -Action status
```

---

## Using the Python Client

### Query driver info:

```powershell
python client\memreader.py info
```

Output:
```
  Driver Version : 2.0.0
  Max Read Size  : 4,194,304 bytes (4 MiB)
  SID Check      : enabled
  Session Check  : enabled
```

### Hex dump (to stdout):

```powershell
python client\memreader.py dump 1234 0x7FF600000000 256
```

Output:
```
  PID 1234 @ 0x00007FF600000000 — 256 bytes

  00007FF600000000  4D 5A 90 00 03 00 00 00  04 00 00 00 FF FF 00 00  |MZ..............| 
  00007FF600000010  B8 00 00 00 00 00 00 00  40 00 00 00 00 00 00 00  |........@.......|
  ...
```

### Read to file:

```powershell
# Small read (buffered, atomic write)
python client\memreader.py read 1234 0x7FF600000000 64KiB -o region.bin

# Large read (streamed directly to disk)
python client\memreader.py read 1234 0x000001D400000000 128MiB -o heap.bin --stream

# Auto-named output
python client\memreader.py read 1234 0x7FF600000000 4096 --output-dir C:\Dumps
```

### With options:

```powershell
# Verbose with JSON logs
python client\memreader.py read 1234 0x7FF600000000 1MiB -o out.bin --verbose --json-logs

# Custom chunk size
python client\memreader.py read 1234 0x7FF600000000 16MiB -o out.bin --chunk-size 512KiB

# Overwrite existing
python client\memreader.py read 1234 0x7FF600000000 4096 -o out.bin --overwrite
```

### Using a config file:

```powershell
python client\memreader.py --config client\memreader_config.example.json read 1234 0x7FF600000000 4096
```

---

## Deploy Script Reference

All actions run from `driver\scripts\`:

| Action | Description |
|--------|-------------|
| `build` | Compile with MSBuild (auto-finds VS + WDK) |
| `sign` | Create test cert + sign the .sys file |
| `install` | Copy to C:\Drivers, create service, start driver |
| `uninstall` | Stop service, delete service, remove .sys |
| `status` | Show service state + test device connectivity |
| `enable-test` | `bcdedit /set testsigning on` (reboot required) |
| `disable-test` | `bcdedit /set testsigning off` (reboot required) |
| `cleanup` | Full removal: service + certificates + build artifacts |
| `all` | build → sign → install in one shot |

### Parameters:

```powershell
.\deploy.ps1 -Action build -Configuration Debug
.\deploy.ps1 -Action install -DriverPath "C:\custom\path\driver.sys" -InstallDir "D:\Drivers"
.\deploy.ps1 -Action sign -CertName "CN=My Custom Cert"
```

---

## IOCTL Interface

### IOCTL_MRD_READ_PROCESS_MEMORY

| Field | Value |
|-------|-------|
| Device | FILE_DEVICE_UNKNOWN (0x22) |
| Function | 0x800 |
| Method | METHOD_OUT_DIRECT |
| Access | FILE_READ_ACCESS \| FILE_WRITE_ACCESS |
| Code | 0x0022E008 |

**Input** (SystemBuffer, 20 bytes packed):

```c
#pragma pack(push, 1)
typedef struct {
    ULONG       ProcessId;   // Target PID
    ULONGLONG   Address;     // Virtual address to read
    ULONG       Size;        // Bytes to read (1..4194304)
    ULONG       Flags;       // Reserved, must be 0
} MRD_READ_REQUEST;          // sizeof = 20
#pragma pack(pop)
```

**Output** (MDL-mapped user buffer): Raw bytes read from target process.

### IOCTL_MRD_QUERY_INFO

| Field | Value |
|-------|-------|
| Method | METHOD_BUFFERED |
| Code | 0x00222004 |

**Output** (SystemBuffer, 24 bytes):

```c
#pragma pack(push, 1)
typedef struct {
    ULONG StructSize;    // 24
    ULONG VersionMajor;  // 2
    ULONG VersionMinor;  // 0
    ULONG VersionPatch;  // 0
    ULONG MaxReadSize;   // 4194304
    ULONG Features;      // 0x3 (SID + Session checks)
} MRD_DRIVER_INFO;
#pragma pack(pop)
```

---

## Error Codes

The driver returns NTSTATUS codes mapped to Win32 errors at the client:

| NTSTATUS | Win32 | Meaning |
|----------|-------|---------|
| STATUS_ACCESS_DENIED | 5 | Protected/critical process, SID mismatch, or session mismatch |
| STATUS_INVALID_PARAMETER | 87 | Bad PID, size, or flags |
| STATUS_BUFFER_TOO_SMALL | 122 | Output buffer smaller than requested size |
| STATUS_PROCESS_IS_TERMINATING | — | Target process has exited |
| STATUS_MEMORY_NOT_ALLOCATED | — | Address region is not committed |
| STATUS_ACCESS_VIOLATION | — | Address is kernel VA or has NOACCESS/GUARD protection |
| STATUS_INTEGER_OVERFLOW | — | Address + Size wraps around |
| STATUS_PROCEDURE_NOT_FOUND | 127 | Required NT routine unavailable (driver won't load) |

---

## Troubleshooting

### Driver won't load (error 127)

The Windows build doesn't export ZwReadVirtualMemory or ZwQueryVirtualMemory. This is a Windows version issue — the driver requires Windows 10 1607+ or Windows 11.

### Driver won't load (access denied / Secure Boot)

Test signing requires either:
- Secure Boot disabled in UEFI, **or**
- A properly provisioned test VM with test signing enabled

**Recommendation**: Use a dedicated VM for kernel development.

### Read returns access denied

Check:
1. Client is running as Administrator
2. Target PID is owned by the same user account
3. Target is in the same interactive session (not a service)
4. Target is not protected (PP/PPL), critical, or secure
5. Target PID is not 0 or 4

### Partial reads

If a read returns fewer bytes than requested, the address range spans a region boundary that changed between validation and read. The client handles this by issuing the next chunk from where the previous one ended.

---

## Uninstall

```powershell
# Stop and remove
.\deploy.ps1 -Action uninstall

# Full cleanup (service + certs + build)
.\deploy.ps1 -Action cleanup

# Disable test signing
.\deploy.ps1 -Action disable-test
# Reboot
```

---

## Design Decisions

1. **METHOD_OUT_DIRECT** — Output goes through an MDL that maps the user buffer into kernel VA. Zero-copy for reads up to 4 MiB. No pool allocation for output data.

2. **Dynamic resolution** — ZwReadVirtualMemory is not a stable WDK contract. Resolving via MmGetSystemRoutineAddress at DriverEntry means the driver fails cleanly on unsupported builds instead of linking against a missing export.

3. **OBJ_FORCE_ACCESS_CHECK** — The driver does not bypass process ACLs. Even with all our custom checks passing, Windows still enforces the target's DACL through ObOpenObjectByPointer with UserMode access mode.

4. **Packed wire struct (20 bytes)** — Using `#pragma pack(push, 1)` with `C_ASSERT` guarantees binary layout matches between driver and client regardless of compiler alignment settings.

5. **4 MiB max per IOCTL** — Large enough for practical use, small enough to keep MDL allocation reasonable. The Python client auto-chunks larger requests.

6. **Fail-closed policy** — Every security check defaults to denial on error. If the driver can't determine a process's criticality, SID, or session, the request is denied.

---

## License

For personal debugging use on owned systems only. Not for distribution.
