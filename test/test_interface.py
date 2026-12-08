# pylint: disable=missing-module-docstring
# pylint: disable=missing-class-docstring
# pylint: disable=missing-function-docstring

import ctypes
import gc
import os
import tempfile
import unittest

from PyKCS11 import PyKCS11

from .fake_pkcs11.build import build_fake_module
from .softhsm_pqc_probe import CK_INTERFACE, CK_VERSION


def module_interface_version(libname):
    """
    version of the interface returned by the module's own
    C_GetInterface(NULL, NULL, ...), read with ctypes, or None
    """
    dll = ctypes.CDLL(libname)
    if not hasattr(dll, "C_GetInterface"):
        return None
    interface = ctypes.POINTER(CK_INTERFACE)()
    rv = dll.C_GetInterface(None, None, ctypes.byref(interface), 0)
    if rv != PyKCS11.CKR_OK or not interface:
        return None
    version = ctypes.cast(
        interface.contents.pFunctionList, ctypes.POINTER(CK_VERSION)
    ).contents
    if version.major < 3:
        return None
    return (version.major, version.minor)


class CapturedStdout:
    """capture what the C code writes to file descriptor 1"""

    def __init__(self):
        self.text = ""
        self._file = None
        self._saved = None

    def __enter__(self):
        self._file = tempfile.TemporaryFile()
        self._saved = os.dup(1)
        os.dup2(self._file.fileno(), 1)
        return self

    def __exit__(self, *args):
        os.dup2(self._saved, 1)
        os.close(self._saved)
        self._file.seek(0)
        self.text = self._file.read().decode("utf-8", "replace")
        self._file.close()


class TestInterface(unittest.TestCase):
    """PKCS#11 3.x interface on the module under test (PYKCS11LIB)"""

    def setUp(self):
        self.libname = os.environ["PYKCS11LIB"]
        self.pkcs11 = PyKCS11.PyKCS11Lib()
        self.pkcs11.load(self.libname)

    def tearDown(self):
        del self.pkcs11
        gc.collect()

    def test_getInterfaceVersion(self):
        expected = module_interface_version(self.libname)
        self.assertEqual(self.pkcs11.getInterfaceVersion(), expected)
        if os.environ.get("PYKCS11_EXPECT_PQC") == "1":
            self.assertEqual(self.pkcs11.getInterfaceVersion(), (3, 2))

    def test_getInterfaceList(self):
        dll = ctypes.CDLL(self.libname)
        if not hasattr(dll, "C_GetInterfaceList"):
            with self.assertRaises(PyKCS11.PyKCS11Error) as cm:
                self.pkcs11.getInterfaceList()
            self.assertEqual(cm.exception.value, PyKCS11.CKR_FUNCTION_NOT_SUPPORTED)
            return

        interfaces = self.pkcs11.getInterfaceList()
        self.assertGreater(len(interfaces), 0)
        for name, version, flags in interfaces:
            self.assertIsInstance(name, str)
            self.assertIsInstance(version, tuple)
            self.assertIsInstance(flags, int)
        version = self.pkcs11.getInterfaceVersion()
        if version is not None:
            self.assertIn("PKCS 11", [name for name, _, _ in interfaces])
            self.assertIn(
                version, [v for name, v, _ in interfaces if name == "PKCS 11"]
            )

    def test_shared_library_same_interface(self):
        # a second PyKCS11Lib on the same file reuses the loaded library
        # (CPKCS11Lib::Duplicate) and must see the same interface
        other = PyKCS11.PyKCS11Lib()
        other.load(self.libname)
        self.assertEqual(other.getInterfaceVersion(), self.pkcs11.getInterfaceVersion())
        del other
        gc.collect()
        # the first instance is still usable
        self.pkcs11.getSlotList()

    def test_not_loaded(self):
        lib = PyKCS11.PyKCS11Lib()
        self.assertIsNone(lib.getInterfaceVersion())


class TestInterfaceFake(unittest.TestCase):
    """PKCS#11 3.x interface on the fake module variants"""

    def load_fake(self, variant):
        path = build_fake_module(variant)
        if path is None:
            self.skipTest("the fake PKCS#11 module cannot be built here")
        lib = PyKCS11.PyKCS11Lib()
        lib.load(path)
        return lib

    def unload(self, lib):
        del lib
        gc.collect()

    def test_interface_3_2(self):
        lib = self.load_fake("default")
        self.assertEqual(lib.getInterfaceVersion(), (3, 2))
        self.assertEqual(
            lib.getInterfaceList(),
            [("PKCS 11", (3, 2), PyKCS11.LowLevel.CKF_INTERFACE_FORK_SAFE)],
        )
        self.unload(lib)

    def test_only_240(self):
        # module without C_GetInterface: loads as before, no 3.x interface
        lib = self.load_fake("only_240")
        self.assertIsNone(lib.getInterfaceVersion())
        with self.assertRaises(PyKCS11.PyKCS11Error) as cm:
            lib.getInterfaceList()
        self.assertEqual(cm.exception.value, PyKCS11.CKR_FUNCTION_NOT_SUPPORTED)
        self.assertEqual(lib.getSlotList(), [1])
        self.unload(lib)

    def test_interface_fails(self):
        # C_GetInterface exported but failing: load still succeeds
        lib = self.load_fake("interface_fails")
        self.assertIsNone(lib.getInterfaceVersion())
        with self.assertRaises(PyKCS11.PyKCS11Error) as cm:
            lib.getInterfaceList()
        self.assertEqual(cm.exception.value, PyKCS11.CKR_GENERAL_ERROR)
        self.assertEqual(lib.getSlotList(), [1])
        self.unload(lib)

    def test_only_240_load_is_silent(self):
        # the optional C_GetInterface lookup must not print an error
        path = build_fake_module("only_240")
        if path is None:
            self.skipTest("the fake PKCS#11 module cannot be built here")
        with CapturedStdout() as out:
            lib = PyKCS11.PyKCS11Lib()
            lib.load(path)
            self.unload(lib)
        self.assertNotIn("C_GetInterface", out.text)


if __name__ == "__main__":
    unittest.main()
