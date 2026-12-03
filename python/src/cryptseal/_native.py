import ctypes as c
from functools import lru_cache
from pathlib import Path
import sys
from ._abi_values import REPORT_FIELDS


class Report(c.Structure):
    _fields_ = [(name, c.c_uint32) for name in REPORT_FIELDS]


class Buffer(c.Structure):
    _fields_ = [("data", c.c_void_p), ("size", c.c_size_t)]


@lru_cache(maxsize=1)
def library() -> c.CDLL:
    directory = Path(__file__).resolve().parent
    if sys.platform == "win32":
        lib = c.CDLL(str(directory / "cryptseal.dll"), winmode=0x900)
    elif sys.platform == "darwin":
        lib = c.CDLL(str(directory / "libcryptseal.dylib"))
    else:
        lib = c.CDLL(str(directory / "libcryptseal.so"))

    from ._ctypes_api import bind
    bind(lib, Report, Buffer)
    return lib
