import ctypes
import ctypes.wintypes as wt
import struct
import sys

pid = int(sys.argv[1])
k32 = ctypes.WinDLL('kernel32', use_last_error=True)
ntdll = ctypes.WinDLL('ntdll')

PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
PROCESS_VM_READ = 0x0010

class PROCESS_BASIC_INFORMATION(ctypes.Structure):
    _fields_ = [
        ('Reserved1', ctypes.c_void_p),
        ('PebBaseAddress', ctypes.c_void_p),
        ('Reserved2', ctypes.c_void_p * 2),
        ('UniqueProcessId', ctypes.c_void_p),
        ('Reserved3', ctypes.c_void_p),
    ]

class UNICODE_STRING(ctypes.Structure):
    _fields_ = [
        ('Length', ctypes.c_ushort),
        ('MaximumLength', ctypes.c_ushort),
        ('Buffer', ctypes.c_void_p),
    ]

k32.OpenProcess.argtypes = [ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32]
k32.OpenProcess.restype = ctypes.c_void_p
k32.ReadProcessMemory.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
k32.ReadProcessMemory.restype = ctypes.c_int
k32.CloseHandle.argtypes = [ctypes.c_void_p]
k32.CloseHandle.restype = ctypes.c_int
ntdll.NtQueryInformationProcess.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_void_p, ctypes.c_uint32, ctypes.POINTER(ctypes.c_uint32)]
ntdll.NtQueryInformationProcess.restype = ctypes.c_long

def read(handle, address, size):
    if not address:
        raise RuntimeError('null address')
    buf = ctypes.create_string_buffer(size)
    got = ctypes.c_size_t()
    ok = k32.ReadProcessMemory(handle, ctypes.c_void_p(address), buf, size, ctypes.byref(got))
    if not ok or got.value != size:
        err = ctypes.get_last_error()
        raise RuntimeError(f'read 0x{address:x}+0x{size:x} failed ({err}), got {got.value}')
    return buf.raw

def u16(data, off):
    return struct.unpack_from('<H', data, off)[0]

def ptr(data, off):
    return struct.unpack_from('<Q', data, off)[0]

def wide(handle, us_addr):
    us_raw = read(handle, us_addr, ctypes.sizeof(UNICODE_STRING))
    length = struct.unpack_from('<H', us_raw, 0)[0]
    maximum_length = struct.unpack_from('<H', us_raw, 2)[0]
    buffer = struct.unpack_from('<Q', us_raw, 8)[0]
    if length == 0:
        return '', buffer
    raw = read(handle, buffer, length)
    return raw.decode('utf-16le', errors='replace'), buffer

h = k32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ, False, pid)
if not h:
    raise OSError(ctypes.get_last_error())
try:
    pbi = PROCESS_BASIC_INFORMATION()
    returned = ctypes.c_uint32()
    status = ntdll.NtQueryInformationProcess(h, 0, ctypes.byref(pbi), ctypes.sizeof(pbi), ctypes.byref(returned))
    if status:
        raise OSError(f'NtQueryInformationProcess status=0x{status & 0xffffffff:08x}')
    print(f'pid={pid} pbi_returned={returned.value} peb=0x{(pbi.PebBaseAddress or 0):x}')
    peb = pbi.PebBaseAddress
    peb_raw = read(h, peb, 0x20)
    ldr = ptr(peb_raw, 0x18)
    print(f'ldr=0x{ldr:x}')
    ldr_raw = read(h, ldr, 0x40)
    mem_head = ldr + 0x20
    link = ptr(ldr_raw, 0x20)
    print(f'in_memory_order_head=0x{mem_head:x} first=0x{link:x}')
    rows=[]
    count=0
    seen=set()
    while link and link != mem_head and count < 2000:
        if link in seen:
            print('cycle detected')
            break
        seen.add(link)
        entry = link - 0x10
        raw = read(h, entry, 0x70)
        dll_base = ptr(raw, 0x30)
        ep = ptr(raw, 0x38)
        size = struct.unpack_from('<I', raw, 0x40)[0]
        full, full_buf = wide(h, entry + 0x48)
        base, base_buf = wide(h, entry + 0x58)
        rows.append((count, entry, link, dll_base, size, ep, base, full))
        count += 1
        link = struct.unpack_from('<Q', raw, 0x18)[0]
    print(f'module_count={count}')
    for row in rows:
        idx, entry, link, dll_base, size, ep, base, full = row
        mark = ' EOS' if 'eossdk' in base.lower() or 'eossdk' in full.lower() else ''
        print(f'{idx:04d} entry=0x{entry:x} link=0x{link:x} base=0x{dll_base:x} size=0x{size:x} ep=0x{ep:x} name="{base}" full="{full}"{mark}')
finally:
    k32.CloseHandle(h)
