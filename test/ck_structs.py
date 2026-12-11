"""
ctypes mirrors of PKCS#11 types and CK_ULONG packing, shared by the tests
and by test/softhsm_pqc_probe.py.

No relative import here: the probe runs as a script (python
test/softhsm_pqc_probe.py) and imports this module from its directory.
"""

import ctypes
import struct
import sys

# pylint: disable=too-few-public-methods

# pkcs11.h packs the PKCS#11 structures to 1 byte on Windows
WINDOWS = sys.platform == "win32"


def ck_ulong(*values):
    """CK_ULONG (array) bytes: native size and byte order"""
    return struct.pack(f"{len(values)}L", *values)


class CK_VERSION(ctypes.Structure):
    """CK_VERSION"""

    if WINDOWS:
        _pack_ = 1
    _fields_ = [("major", ctypes.c_ubyte), ("minor", ctypes.c_ubyte)]


class CK_INTERFACE(ctypes.Structure):
    """CK_INTERFACE"""

    if WINDOWS:
        _pack_ = 1
    _fields_ = [
        ("pInterfaceName", ctypes.c_char_p),
        ("pFunctionList", ctypes.c_void_p),
        ("flags", ctypes.c_ulong),
    ]


class CK_ATTRIBUTE(ctypes.Structure):
    """CK_ATTRIBUTE"""

    if WINDOWS:
        _pack_ = 1
    _fields_ = [
        ("type", ctypes.c_ulong),
        ("pValue", ctypes.c_void_p),
        ("ulValueLen", ctypes.c_ulong),
    ]
