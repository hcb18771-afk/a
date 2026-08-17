"""
memreader.py — Production-grade Python client for the MemReader kernel driver.

Features:
  - Chunked reads up to 4 MiB per IOCTL (driver max), auto-splits larger requests
  - METHOD_OUT_DIRECT IOCTL matching driver's MDL-based output
  - JSON structured logging with configurable levels
  - Optional JSON config file for persistent settings
  - Atomic file writes with .partial intermediate + rename
  - Hex dump output with ASCII sidebar
  - Driver info query (version, capabilities)
  - Progress reporting for large reads
  - Proper error mapping from NTSTATUS to human-readable messages
  - Size unit parsing (KiB, MiB, GiB)
  - Full input validation before touching the driver

Requires: Windows, Python 3.8+, Administrator privileges.
"""

from __future__ import annotations

import argparse
import ctypes
from ctypes import wintypes
import json
import logging
import os
from pathlib import Path
import re
import struct
import sys
import time
from typing import Any, Dict, List, Optional, Sequence

# =============================================================================
# Constants
# =============================================================================

DEVICE_PATH = r"\\.\MemReader"
DRIVER_MAX_READ_SIZE = 4 * 1024 * 1024  # 4 MiB per IOCTL

# IOCTL codes — must match driver exactly
FILE_DEVICE_UNKNOWN = 0x22
METHOD_OUT_DIRECT = 2
METHOD_BUFFERED = 0
FILE_READ_ACCESS = 0x0001
FILE_WRITE_ACCESS = 0x0002


def _ctl_code(device_type: int, function: int, method: int, access: int) -> int:
    return (device_type << 16) | (access << 14) | (function << 2) | method


IOCTL_MRD_READ_PROCESS_MEMORY = _ctl_code(
    FILE_DEVICE_UNKNOWN, 0x800, METHOD_OUT_DIRECT, FILE_READ_ACCESS | FILE_WRITE_ACCESS
)

IOCTL_MRD_QUERY_INFO = _ctl_code(
    FILE_DEVICE_UNKNOWN, 0x801, METHOD_BUFFERED, FILE_READ_ACCESS
)

# Win32 constants
GENERIC_READ = 0x80000000
GENERIC_WRITE = 0x40000000
FILE_SHARE_READ = 0x00000001
FILE_SHARE_WRITE = 0x00000002
OPEN_EXISTING = 3
FILE_ATTRIBUTE_NORMAL = 0x00000080
INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value

# Wire format: packed struct matching driver's #pragma pack(push, 1)
# ULONG ProcessId (4) + ULONGLONG Address (8) + ULONG Size (4) + ULONG Flags (4) = 20 bytes
READ_REQUEST_FORMAT = "<IQI I"
READ_REQUEST_SIZE = struct.calcsize(READ_REQUEST_FORMAT)

# Driver info struct: 6 x ULONG = 24 bytes
DRIVER_INFO_FORMAT = "<6I"
DRIVER_INFO_SIZE = struct.calcsize(DRIVER_INFO_FORMAT)

IS_WINDOWS = os.name == "nt"

# =============================================================================
# Win32 API bindings
# =============================================================================

if IS_WINDOWS:
    _kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

    _kernel32.CreateFileW.argtypes = [
        wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD,
        ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE
    ]
    _kernel32.CreateFileW.restype = wintypes.HANDLE

    _kernel32.DeviceIoControl.argtypes = [
        wintypes.HANDLE, wintypes.DWORD,
        ctypes.c_void_p, wintypes.DWORD,
        ctypes.c_void_p, wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD), ctypes.c_void_p
    ]
    _kernel32.DeviceIoControl.restype = wintypes.BOOL

    _kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    _kernel32.CloseHandle.restype = wintypes.BOOL

    _kernel32.GetLastError.argtypes = []
    _kernel32.GetLastError.restype = wintypes.DWORD
else:
    _kernel32 = None  # type: ignore

# =============================================================================
# Error handling
# =============================================================================

# Common NTSTATUS / Win32 error codes from driver
ERROR_DESCRIPTIONS: Dict[int, str] = {
    2: "Device not found — driver is not loaded",
    5: "Access denied — run as Administrator",
    6: "Invalid handle",
    87: "Invalid parameter sent to driver",
    122: "Output buffer too small",
    127: "Required routine not found (driver cannot load on this Windows build)",
    170: "Resource busy",
    232: "No data available (pipe closing)",
    234: "More data available",
    298: "Too many posts",
    995: "Operation aborted",
    1117: "Device I/O error",
    1168: "Element not found",
    1460: "Timeout",
}


class MemReaderError(RuntimeError):
    """Base exception for MemReader client errors."""

    def __init__(self, message: str, error_code: int = 0):
        super().__init__(message)
        self.error_code = error_code


class DriverNotLoadedError(MemReaderError):
    """Driver device file could not be opened."""
    pass


class AccessDeniedError(MemReaderError):
    """Insufficient privileges or target process is protected."""
    pass


class InvalidParameterError(MemReaderError):
    """Bad input to the driver."""
    pass


class ProcessNotFoundError(MemReaderError):
    """Target PID does not exist or has exited."""
    pass


class AddressInvalidError(MemReaderError):
    """Target address range is not readable."""
    pass


def _win_error_message(code: int) -> str:
    """Get human-readable message for a Win32 error code."""
    desc = ERROR_DESCRIPTIONS.get(code)
    if desc:
        return f"Win32 error {code}: {desc}"
    try:
        msg = ctypes.FormatError(code).strip()
        return f"Win32 error {code}: {msg}"
    except (OSError, ValueError):
        return f"Win32 error {code}: Unknown"


def _raise_for_win_error(action: str) -> None:
    """Raise appropriate exception from last Win32 error."""
    code = ctypes.get_last_error()
    message = f"{action}: {_win_error_message(code)}"

    if code == 2:
        raise DriverNotLoadedError(message, code)
    elif code == 5:
        raise AccessDeniedError(message, code)
    elif code == 87:
        raise InvalidParameterError(message, code)
    else:
        raise MemReaderError(message, code)


# =============================================================================
# JSON structured logging
# =============================================================================

class JsonFormatter(logging.Formatter):
    """Outputs log records as single-line JSON objects."""

    def format(self, record: logging.LogRecord) -> str:
        payload: Dict[str, Any] = {
            "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(record.created)),
            "level": record.levelname,
            "msg": record.getMessage(),
        }
        # Include extra fields passed via logger.info(..., extra={...})
        for key, value in record.__dict__.items():
            if key.startswith("_mrd_"):
                payload[key[5:]] = value
        if record.exc_info and record.exc_info[0] is not None:
            payload["exception"] = self.formatException(record.exc_info)
        return json.dumps(payload, ensure_ascii=False, default=str)


class TextFormatter(logging.Formatter):
    """Clean text formatter for terminal output."""

    def __init__(self):
        super().__init__(
            fmt="%(asctime)s [%(levelname)s] %(message)s",
            datefmt="%H:%M:%S"
        )


def setup_logging(verbose: bool = False, debug: bool = False,
                  json_output: bool = False) -> logging.Logger:
    """Configure and return the module logger."""
    logger = logging.getLogger("memreader")
    logger.handlers.clear()
    logger.propagate = False

    if debug:
        level = logging.DEBUG
    elif verbose:
        level = logging.INFO
    else:
        level = logging.WARNING

    logger.setLevel(level)

    handler = logging.StreamHandler(sys.stderr)
    handler.setLevel(level)

    if json_output:
        handler.setFormatter(JsonFormatter())
    else:
        handler.setFormatter(TextFormatter())

    logger.addHandler(handler)
    return logger


# =============================================================================
# Size parsing
# =============================================================================

_SIZE_REGEX = re.compile(
    r"^\s*(\d+)\s*(B|K|KB|KiB|M|MB|MiB|G|GB|GiB)?\s*$",
    re.IGNORECASE
)

_SIZE_MULTIPLIERS: Dict[str, int] = {
    "": 1, "b": 1,
    "k": 1024, "kb": 1024, "kib": 1024,
    "m": 1024 ** 2, "mb": 1024 ** 2, "mib": 1024 ** 2,
    "g": 1024 ** 3, "gb": 1024 ** 3, "gib": 1024 ** 3,
}


def parse_size(value: str) -> int:
    """Parse a size string like '64KiB' or '4096' into bytes."""
    match = _SIZE_REGEX.fullmatch(value)
    if not match:
        raise argparse.ArgumentTypeError(
            f"Invalid size '{value}'. Examples: 4096, 64KiB, 2MiB"
        )
    quantity = int(match.group(1))
    unit = (match.group(2) or "").lower()
    result = quantity * _SIZE_MULTIPLIERS[unit]
    if result == 0:
        raise argparse.ArgumentTypeError("Size must be greater than zero")
    if result > 0xFFFFFFFF:
        raise argparse.ArgumentTypeError("Size exceeds 4 GiB (32-bit limit)")
    return result


def parse_address(value: str) -> int:
    """Parse a hex or decimal address string."""
    value = value.strip()
    try:
        if value.startswith(("0x", "0X")):
            return int(value, 16)
        # Try hex first if it looks like hex
        if any(c in value.upper() for c in "ABCDEF"):
            return int(value, 16)
        return int(value, 0)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(
            f"Invalid address '{value}'. Use hex (0x...) or decimal."
        ) from exc


def parse_pid(value: str) -> int:
    """Parse and validate a PID."""
    try:
        pid = int(value, 10)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("PID must be a decimal integer") from exc
    if not 1 <= pid <= 0xFFFFFFFF:
        raise argparse.ArgumentTypeError("PID must be between 1 and 4294967295")
    return pid


# =============================================================================
# Configuration file
# =============================================================================

CONFIG_SCHEMA: Dict[str, type] = {
    "device": str,
    "output_dir": str,
    "chunk_size": (int, str),  # type: ignore
    "overwrite": bool,
    "keep_partial": bool,
    "verbose": bool,
    "debug": bool,
    "json_logs": bool,
    "hex_width": int,
}


def load_config(path: Optional[Path]) -> Dict[str, Any]:
    """Load and validate a JSON config file. Returns empty dict if path is None."""
    if path is None:
        return {}

    if not path.exists():
        raise MemReaderError(f"Config file not found: {path}")

    try:
        with path.open("r", encoding="utf-8-sig") as f:
            data = json.load(f)
    except json.JSONDecodeError as exc:
        raise MemReaderError(
            f"Invalid JSON in config {path}: line {exc.lineno}: {exc.msg}"
        ) from exc

    if not isinstance(data, dict):
        raise MemReaderError("Config root must be a JSON object")

    unknown = sorted(set(data) - set(CONFIG_SCHEMA))
    if unknown:
        raise MemReaderError(f"Unknown config keys: {', '.join(unknown)}")

    return data


# =============================================================================
# Driver communication
# =============================================================================

class MemReaderClient:
    """
    Client interface to the MemReader kernel driver.

    Usage:
        with MemReaderClient() as client:
            info = client.query_info()
            data = client.read_memory(pid=1234, address=0x7FF600000000, size=4096)
    """

    def __init__(self, device_path: str = DEVICE_PATH, logger: Optional[logging.Logger] = None):
        if not IS_WINDOWS:
            raise MemReaderError("MemReader client requires Windows")

        self._logger = logger or logging.getLogger("memreader")
        self._device_path = device_path
        self._handle: Optional[int] = None

        self._open()

    def _open(self) -> None:
        """Open the driver device."""
        ctypes.set_last_error(0)

        handle = _kernel32.CreateFileW(
            self._device_path,
            GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            None,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            None
        )

        if handle is None or handle == INVALID_HANDLE_VALUE:
            _raise_for_win_error(f"CreateFileW({self._device_path})")

        self._handle = handle
        self._logger.debug("Opened driver device: %s", self._device_path)

    def close(self) -> None:
        """Close the driver handle."""
        if self._handle is not None:
            _kernel32.CloseHandle(self._handle)
            self._handle = None
            self._logger.debug("Closed driver device")

    def __enter__(self) -> "MemReaderClient":
        return self

    def __exit__(self, *args: Any) -> None:
        self.close()

    def query_info(self) -> Dict[str, Any]:
        """
        Query driver version and capabilities via IOCTL_MRD_QUERY_INFO.

        Returns dict with keys: version, max_read_size, features
        """
        if self._handle is None:
            raise MemReaderError("Device not open")

        output_buf = (ctypes.c_ubyte * DRIVER_INFO_SIZE)()
        bytes_returned = wintypes.DWORD(0)

        ctypes.set_last_error(0)

        success = _kernel32.DeviceIoControl(
            self._handle,
            IOCTL_MRD_QUERY_INFO,
            None,
            0,
            ctypes.cast(output_buf, ctypes.c_void_p),
            DRIVER_INFO_SIZE,
            ctypes.byref(bytes_returned),
            None
        )

        if not success:
            _raise_for_win_error("IOCTL_MRD_QUERY_INFO")

        if bytes_returned.value < DRIVER_INFO_SIZE:
            raise MemReaderError(
                f"Driver returned {bytes_returned.value} bytes, expected {DRIVER_INFO_SIZE}"
            )

        values = struct.unpack(DRIVER_INFO_FORMAT, bytes(output_buf))
        struct_size, major, minor, patch, max_read, features = values

        info = {
            "version": f"{major}.{minor}.{patch}",
            "version_major": major,
            "version_minor": minor,
            "version_patch": patch,
            "max_read_size": max_read,
            "features": {
                "sid_check": bool(features & 0x1),
                "session_check": bool(features & 0x2),
            },
        }

        self._logger.info(
            "Driver info: v%s, max_read=%d, features=0x%X",
            info["version"], max_read, features
        )

        return info

    def read_memory(self, pid: int, address: int, size: int) -> bytes:
        """
        Read memory from a single IOCTL call.

        Args:
            pid: Target process ID
            address: Virtual address to read from
            size: Bytes to read (1..DRIVER_MAX_READ_SIZE)

        Returns:
            Raw bytes read from the process.

        Raises:
            MemReaderError on any failure.
        """
        if self._handle is None:
            raise MemReaderError("Device not open")

        if not 1 <= pid <= 0xFFFFFFFF:
            raise InvalidParameterError("PID out of range", 87)

        if not 0 <= address <= 0xFFFFFFFFFFFFFFFF:
            raise InvalidParameterError("Address out of 64-bit range", 87)

        if not 1 <= size <= DRIVER_MAX_READ_SIZE:
            raise InvalidParameterError(
                f"Size must be 1..{DRIVER_MAX_READ_SIZE} per IOCTL", 87
            )

        if address + size > 0x10000000000000000:
            raise InvalidParameterError("Address + size overflows 64 bits", 87)

        # Pack the request struct (20 bytes, packed)
        request_data = struct.pack(READ_REQUEST_FORMAT, pid, address, size, 0)
        input_buf = (ctypes.c_ubyte * len(request_data)).from_buffer_copy(request_data)

        output_buf = (ctypes.c_ubyte * size)()
        bytes_returned = wintypes.DWORD(0)

        ctypes.set_last_error(0)

        success = _kernel32.DeviceIoControl(
            self._handle,
            IOCTL_MRD_READ_PROCESS_MEMORY,
            ctypes.cast(input_buf, ctypes.c_void_p),
            len(request_data),
            ctypes.cast(output_buf, ctypes.c_void_p),
            size,
            ctypes.byref(bytes_returned),
            None
        )

        if not success:
            code = ctypes.get_last_error()
            msg = _win_error_message(code)

            # Map specific codes to specific exceptions
            if code == 5:
                raise AccessDeniedError(
                    f"Read denied for PID {pid} at 0x{address:X}: {msg}", code
                )
            elif code in (87, 122):
                raise InvalidParameterError(msg, code)
            else:
                raise MemReaderError(
                    f"IOCTL_MRD_READ_PROCESS_MEMORY failed: {msg}", code
                )

        actual = bytes_returned.value

        if actual == 0:
            raise MemReaderError("Driver returned zero bytes")

        if actual > size:
            raise MemReaderError("Driver returned more bytes than requested")

        self._logger.debug(
            "Read %d bytes from PID %d at 0x%X",
            actual, pid, address
        )

        return bytes(output_buf[:actual])

    def read_memory_chunked(
        self,
        pid: int,
        address: int,
        size: int,
        chunk_size: int = DRIVER_MAX_READ_SIZE,
        progress_callback: Optional[Any] = None,
    ) -> bytes:
        """
        Read an arbitrary amount of memory using multiple IOCTL calls.

        Args:
            pid: Target process ID
            address: Starting virtual address
            size: Total bytes to read
            chunk_size: Max bytes per IOCTL (default: driver max)
            progress_callback: Optional callable(bytes_done, bytes_total)

        Returns:
            Complete bytes buffer.
        """
        if chunk_size > DRIVER_MAX_READ_SIZE:
            chunk_size = DRIVER_MAX_READ_SIZE

        if chunk_size < 1:
            chunk_size = 4096

        chunks: List[bytes] = []
        completed = 0

        while completed < size:
            remaining = size - completed
            request_size = min(chunk_size, remaining)
            current_address = address + completed

            data = self.read_memory(pid, current_address, request_size)
            chunks.append(data)
            completed += len(data)

            if progress_callback is not None:
                progress_callback(completed, size)

            self._logger.info(
                "Progress: %d / %d bytes (%.1f%%)",
                completed, size, (completed / size) * 100
            )

            # If we got fewer bytes than requested, the region ended
            if len(data) < request_size:
                self._logger.warning(
                    "Partial read at 0x%X: got %d, requested %d. "
                    "Region boundary or race condition.",
                    current_address, len(data), request_size
                )
                break

        return b"".join(chunks)


# =============================================================================
# Hex dump formatter
# =============================================================================

def hexdump(data: bytes, base_address: int = 0, width: int = 16) -> str:
    """
    Format bytes as a traditional hex dump with address, hex, and ASCII columns.

    Example output:
      00007FF600000000  48 8B 05 39 2A 00 00 48  89 44 24 08 48 83 EC 28  |H..9*..H.D$.H..(|
    """
    lines: List[str] = []
    addr_width = max(12, len(f"{base_address + len(data):X}"))

    for offset in range(0, len(data), width):
        chunk = data[offset:offset + width]
        addr = base_address + offset

        # Hex part with midpoint separator
        hex_parts: List[str] = []
        for i, byte in enumerate(chunk):
            if i == width // 2 and i > 0:
                hex_parts.append(" ")
            hex_parts.append(f"{byte:02X}")
        hex_str = " ".join(hex_parts) if width <= 16 else " ".join(f"{b:02X}" for b in chunk)

        # Pad hex section for alignment
        expected_hex_len = width * 3 + (1 if width > 1 else 0)
        hex_str = hex_str.ljust(expected_hex_len)

        # ASCII part
        ascii_str = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)

        lines.append(f"  {addr:0{addr_width}X}  {hex_str} |{ascii_str}|")

    return "\n".join(lines)


# =============================================================================
# File output with atomic write
# =============================================================================

def write_output_atomic(
    data: bytes,
    output_path: Path,
    overwrite: bool = False,
    keep_partial: bool = False,
    logger: Optional[logging.Logger] = None
) -> None:
    """
    Write data to file atomically using a .partial intermediate file.

    The partial file is written first, then renamed to the final path.
    This prevents corrupt output if the process is interrupted.
    """
    log = logger or logging.getLogger("memreader")
    partial_path = output_path.with_suffix(output_path.suffix + ".partial")

    # Check existing files
    if output_path.exists() and not overwrite:
        raise MemReaderError(f"Output file already exists: {output_path}")

    if partial_path.exists():
        if overwrite:
            partial_path.unlink()
        else:
            raise MemReaderError(f"Partial file exists: {partial_path}")

    # Ensure parent directory exists
    output_path.parent.mkdir(parents=True, exist_ok=True)

    try:
        with partial_path.open("wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())

        # Atomic rename
        if overwrite and output_path.exists():
            os.replace(partial_path, output_path)
        else:
            os.rename(partial_path, output_path)

        log.info("Written %d bytes to %s", len(data), output_path)

    except BaseException:
        if partial_path.exists():
            if keep_partial:
                log.warning("Partial output retained at: %s", partial_path)
            else:
                try:
                    partial_path.unlink()
                except OSError as cleanup_err:
                    log.warning("Could not remove partial file: %s", cleanup_err)
        raise


def write_output_streamed(
    client: MemReaderClient,
    pid: int,
    address: int,
    size: int,
    output_path: Path,
    chunk_size: int = DRIVER_MAX_READ_SIZE,
    overwrite: bool = False,
    keep_partial: bool = False,
    logger: Optional[logging.Logger] = None
) -> int:
    """
    Stream memory reads directly to disk without holding everything in RAM.
    Suitable for very large reads (hundreds of MiB).

    Returns total bytes written.
    """
    log = logger or logging.getLogger("memreader")
    partial_path = output_path.with_suffix(output_path.suffix + ".partial")

    if output_path.exists() and not overwrite:
        raise MemReaderError(f"Output file already exists: {output_path}")

    if partial_path.exists():
        if overwrite:
            partial_path.unlink()
        else:
            raise MemReaderError(f"Partial file exists: {partial_path}")

    output_path.parent.mkdir(parents=True, exist_ok=True)

    completed = 0

    try:
        with partial_path.open("wb") as f:
            while completed < size:
                remaining = size - completed
                request_size = min(chunk_size, remaining)
                current_address = address + completed

                data = client.read_memory(pid, current_address, request_size)
                f.write(data)
                completed += len(data)

                pct = (completed / size) * 100
                log.info(
                    "Streamed %d / %d bytes (%.1f%%) to %s",
                    completed, size, pct, partial_path.name
                )

                if len(data) < request_size:
                    log.warning(
                        "Short read at 0x%X (%d < %d) — stopping stream",
                        current_address, len(data), request_size
                    )
                    break

            f.flush()
            os.fsync(f.fileno())

        # Atomic finalize
        if overwrite and output_path.exists():
            os.replace(partial_path, output_path)
        else:
            os.rename(partial_path, output_path)

        log.info("Stream complete: %d bytes written to %s", completed, output_path)

    except BaseException:
        if partial_path.exists():
            if keep_partial:
                log.warning("Partial output retained: %s (%d bytes)", partial_path, completed)
            else:
                try:
                    partial_path.unlink()
                except OSError as err:
                    log.warning("Could not clean partial: %s", err)
        raise

    return completed


# =============================================================================
# CLI
# =============================================================================

def build_parser() -> argparse.ArgumentParser:
    """Construct the argument parser."""
    parser = argparse.ArgumentParser(
        prog="memreader",
        description=(
            "Read live process memory via the MemReader kernel driver.\n"
            "Requires Administrator privileges and the driver to be loaded."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  %(prog)s read 1234 0x7FF600000000 4096
  %(prog)s read 1234 0x7FF600000000 64KiB -o region.bin
  %(prog)s read 1234 0x7FF600000000 128MiB -o heap.bin --stream
  %(prog)s info
  %(prog)s dump 1234 0x7FF600000000 256

Config file (~/.memreader.json):
  {"chunk_size": "1MiB", "output_dir": "C:\\\\Dumps", "verbose": true}
        """
    )

    parser.add_argument(
        "--config", type=Path, default=None,
        help="Path to JSON config file"
    )
    parser.add_argument(
        "--device", type=str, default=DEVICE_PATH,
        help=f"Driver device path (default: {DEVICE_PATH})"
    )
    parser.add_argument(
        "-v", "--verbose", action="store_true", default=False,
        help="Enable verbose output"
    )
    parser.add_argument(
        "--debug", action="store_true", default=False,
        help="Enable debug-level output"
    )
    parser.add_argument(
        "--json-logs", action="store_true", default=False,
        help="Output logs as JSON lines"
    )

    subparsers = parser.add_subparsers(dest="command", help="Command to execute")

    # --- read command ---
    read_parser = subparsers.add_parser(
        "read", help="Read memory from a process"
    )
    read_parser.add_argument("pid", type=parse_pid, help="Target process ID")
    read_parser.add_argument("address", type=parse_address, help="Virtual address (hex)")
    read_parser.add_argument("size", type=parse_size, help="Bytes to read (e.g. 4096, 64KiB)")
    read_parser.add_argument(
        "-o", "--output", type=Path, default=None,
        help="Output file path (.bin)"
    )
    read_parser.add_argument(
        "--output-dir", type=Path, default=None,
        help="Directory for auto-named output files"
    )
    read_parser.add_argument(
        "--chunk-size", type=parse_size, default=DRIVER_MAX_READ_SIZE,
        help=f"Bytes per IOCTL chunk (default: {DRIVER_MAX_READ_SIZE})"
    )
    read_parser.add_argument(
        "--stream", action="store_true", default=False,
        help="Stream directly to disk (for very large reads)"
    )
    read_parser.add_argument(
        "--overwrite", action="store_true", default=False,
        help="Overwrite existing output file"
    )
    read_parser.add_argument(
        "--keep-partial", action="store_true", default=False,
        help="Keep .partial file on failure"
    )

    # --- dump command (hex dump to stdout) ---
    dump_parser = subparsers.add_parser(
        "dump", help="Hex dump memory to stdout"
    )
    dump_parser.add_argument("pid", type=parse_pid, help="Target process ID")
    dump_parser.add_argument("address", type=parse_address, help="Virtual address (hex)")
    dump_parser.add_argument(
        "size", type=parse_size, nargs="?", default="256",
        help="Bytes to read (default: 256)"
    )
    dump_parser.add_argument(
        "--width", type=int, default=16, choices=[8, 16, 32],
        help="Bytes per hex dump line (default: 16)"
    )

    # --- info command ---
    subparsers.add_parser(
        "info", help="Query driver version and capabilities"
    )

    return parser


def auto_output_path(pid: int, address: int, size: int,
                     output_dir: Optional[Path] = None) -> Path:
    """Generate an automatic output filename."""
    directory = output_dir or Path.cwd()
    filename = f"pid{pid}_0x{address:016X}_{size}.bin"
    return directory / filename


def cmd_info(args: argparse.Namespace, logger: logging.Logger) -> int:
    """Handle the 'info' command."""
    with MemReaderClient(device_path=args.device, logger=logger) as client:
        info = client.query_info()

    if args.json_logs:
        print(json.dumps(info, indent=2))
    else:
        print(f"  Driver Version : {info['version']}")
        print(f"  Max Read Size  : {info['max_read_size']:,} bytes ({info['max_read_size'] // 1024 // 1024} MiB)")
        print(f"  SID Check      : {'enabled' if info['features']['sid_check'] else 'disabled'}")
        print(f"  Session Check  : {'enabled' if info['features']['session_check'] else 'disabled'}")

    return 0


def cmd_dump(args: argparse.Namespace, logger: logging.Logger) -> int:
    """Handle the 'dump' command — hex dump to stdout."""
    size = args.size if isinstance(args.size, int) else parse_size(args.size)

    with MemReaderClient(device_path=args.device, logger=logger) as client:
        data = client.read_memory_chunked(
            pid=args.pid,
            address=args.address,
            size=size,
            chunk_size=DRIVER_MAX_READ_SIZE,
        )

    print(f"\n  PID {args.pid} @ 0x{args.address:016X} — {len(data)} bytes\n")
    print(hexdump(data, base_address=args.address, width=args.width))
    print()

    return 0


def cmd_read(args: argparse.Namespace, logger: logging.Logger) -> int:
    """Handle the 'read' command — read to file."""
    # Determine output path
    if args.output is not None:
        output_path = args.output.resolve()
    else:
        output_path = auto_output_path(
            args.pid, args.address, args.size, args.output_dir
        ).resolve()

    chunk_size = min(args.chunk_size, DRIVER_MAX_READ_SIZE)

    logger.info(
        "Reading %d bytes from PID %d at 0x%X -> %s (chunk=%d)",
        args.size, args.pid, args.address, output_path, chunk_size
    )

    start_time = time.perf_counter()

    with MemReaderClient(device_path=args.device, logger=logger) as client:
        if args.stream:
            # Stream mode: write directly to disk per chunk
            total_written = write_output_streamed(
                client=client,
                pid=args.pid,
                address=args.address,
                size=args.size,
                output_path=output_path,
                chunk_size=chunk_size,
                overwrite=args.overwrite,
                keep_partial=args.keep_partial,
                logger=logger
            )
        else:
            # Buffered mode: read all into memory, then write atomically
            data = client.read_memory_chunked(
                pid=args.pid,
                address=args.address,
                size=args.size,
                chunk_size=chunk_size,
            )
            write_output_atomic(
                data=data,
                output_path=output_path,
                overwrite=args.overwrite,
                keep_partial=args.keep_partial,
                logger=logger
            )
            total_written = len(data)

    elapsed = time.perf_counter() - start_time
    rate = total_written / elapsed if elapsed > 0 else 0

    result = {
        "output": str(output_path),
        "pid": args.pid,
        "address": f"0x{args.address:016X}",
        "bytes_read": total_written,
        "elapsed_seconds": round(elapsed, 3),
        "rate_mbps": round(rate / (1024 * 1024), 2),
    }

    if args.json_logs:
        print(json.dumps(result))
    else:
        print(f"\n  Output  : {output_path}")
        print(f"  Read    : {total_written:,} bytes from PID {args.pid}")
        print(f"  Address : 0x{args.address:016X}")
        print(f"  Time    : {elapsed:.3f}s ({rate / (1024*1024):.2f} MiB/s)")
        print()

    return 0


def main(argv: Optional[Sequence[str]] = None) -> int:
    """Entry point."""
    if not IS_WINDOWS:
        print("Error: MemReader client requires Windows.", file=sys.stderr)
        return 1

    parser = build_parser()
    args = parser.parse_args(argv)

    # Load config and apply defaults
    config = load_config(args.config)
    if config.get("verbose") and not args.verbose:
        args.verbose = True
    if config.get("debug") and not args.debug:
        args.debug = True
    if config.get("json_logs") and not args.json_logs:
        args.json_logs = True
    if config.get("device") and args.device == DEVICE_PATH:
        args.device = config["device"]

    logger = setup_logging(
        verbose=args.verbose,
        debug=args.debug,
        json_output=args.json_logs
    )

    if args.command is None:
        parser.print_help()
        return 0

    try:
        if args.command == "info":
            return cmd_info(args, logger)
        elif args.command == "dump":
            return cmd_dump(args, logger)
        elif args.command == "read":
            return cmd_read(args, logger)
        else:
            parser.print_help()
            return 0

    except KeyboardInterrupt:
        logger.error("Operation interrupted by user")
        return 130
    except DriverNotLoadedError as exc:
        logger.error("%s", exc)
        print("\nDriver is not loaded. Run:", file=sys.stderr)
        print("  sc.exe start MemReader", file=sys.stderr)
        return 2
    except AccessDeniedError as exc:
        logger.error("%s", exc)
        print("\nEnsure you are running as Administrator and the target", file=sys.stderr)
        print("process is owned by you, in your session, and not protected.", file=sys.stderr)
        return 3
    except (MemReaderError, OSError) as exc:
        logger.error("%s", exc)
        return 1
    except Exception:
        logger.exception("Unexpected error")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
