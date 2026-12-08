# pylint: disable=missing-module-docstring
# pylint: disable=missing-class-docstring
# pylint: disable=missing-function-docstring

import ctypes
import gc
import unittest

from PyKCS11 import PyKCS11

from .fake_pkcs11.build import build_fake_module
from .softhsm_pqc_probe import CK_INTERFACE, CK_VERSION


class FakeModule:
    """access the test hooks of a built fake module"""

    def __init__(self, path):
        self.path = path
        self.dll = ctypes.CDLL(path)

    def counters(self):
        calls_240 = ctypes.c_ulong()
        calls_32 = ctypes.c_ulong()
        self.dll.fake_pkcs11_get_counters(
            ctypes.byref(calls_240), ctypes.byref(calls_32)
        )
        return calls_240.value, calls_32.value

    def reset_counters(self):
        self.dll.fake_pkcs11_reset_counters()


class TestFakeModule(unittest.TestCase):
    def fake(self, variant):
        path = build_fake_module(variant)
        if path is None:
            self.skipTest("the fake PKCS#11 module cannot be built here")
        return FakeModule(path)

    def use_existing_api(self, lib):
        """call existing PyKCS11Lib and Session methods"""
        info = lib.getInfo()
        self.assertEqual(info.libraryDescription, "fake PKCS#11 module".ljust(32))
        slots = lib.getSlotList(tokenPresent=True)
        self.assertEqual(slots, [1])
        lib.getSlotInfo(slots[0])
        lib.getTokenInfo(slots[0])
        self.assertEqual(lib.getMechanismList(slots[0]), [])
        session = lib.openSession(slots[0], PyKCS11.CKF_SERIAL_SESSION)
        session.closeSession()
        lib.closeAllSessions(slots[0])

    def test_fake_offers_interface_3_2(self):
        # self test of the fake module itself, independent of PyKCS11
        fake = self.fake("default")
        interface = ctypes.POINTER(CK_INTERFACE)()
        rv = fake.dll.C_GetInterface(None, None, ctypes.byref(interface), 0)
        self.assertEqual(rv, PyKCS11.CKR_OK)
        self.assertEqual(interface.contents.pInterfaceName, b"PKCS 11")
        version = ctypes.cast(
            interface.contents.pFunctionList, ctypes.POINTER(CK_VERSION)
        ).contents
        self.assertEqual((version.major, version.minor), (3, 2))

    def test_fake_counts_calls_per_list(self):
        # self test: a call through the 3.2 list is counted as such, so
        # check_existing_calls_use_240_list() can detect a switch of list
        fake = self.fake("default")
        interface = ctypes.POINTER(CK_INTERFACE)()
        rv = fake.dll.C_GetInterface(None, None, ctypes.byref(interface), 0)
        self.assertEqual(rv, PyKCS11.CKR_OK)

        # CK_FUNCTION_LIST_3_2 starts with CK_VERSION, then C_Initialize,
        # C_Finalize, C_GetInfo... as pointer-aligned function pointers
        pointers = ctypes.cast(
            interface.contents.pFunctionList, ctypes.POINTER(ctypes.c_void_p)
        )
        prototype = ctypes.CFUNCTYPE(ctypes.c_ulong, ctypes.c_void_p)
        c_get_info = prototype(pointers[3])

        fake.reset_counters()
        # NULL argument: the call fails without side effects, but is counted
        self.assertIn(
            c_get_info(None),
            (PyKCS11.CKR_CRYPTOKI_NOT_INITIALIZED, PyKCS11.CKR_ARGUMENTS_BAD),
        )
        self.assertEqual(fake.counters(), (0, 1))

    def test_fake_only_240_has_no_interface(self):
        fake = self.fake("only_240")
        self.assertFalse(hasattr(fake.dll, "C_GetInterface"))
        self.assertFalse(hasattr(fake.dll, "C_GetInterfaceList"))

    def test_fake_interface_fails(self):
        fake = self.fake("interface_fails")
        interface = ctypes.POINTER(CK_INTERFACE)()
        rv = fake.dll.C_GetInterface(None, None, ctypes.byref(interface), 0)
        self.assertEqual(rv, PyKCS11.CKR_GENERAL_ERROR)

    def check_existing_calls_use_240_list(self, variant):
        fake = self.fake(variant)
        fake.reset_counters()

        lib = PyKCS11.PyKCS11Lib()
        lib.load(fake.path)
        self.use_existing_api(lib)
        del lib
        gc.collect()

        calls_240, calls_32 = fake.counters()
        # C_Initialize, the calls above and C_Finalize
        self.assertGreater(calls_240, 0)
        # existing PyKCS11 calls never go through the 3.x function list
        self.assertEqual(calls_32, 0)

    def test_existing_calls_use_240_list(self):
        self.check_existing_calls_use_240_list("default")

    def test_existing_calls_use_240_list_only_240(self):
        self.check_existing_calls_use_240_list("only_240")

    def test_existing_calls_use_240_list_interface_fails(self):
        self.check_existing_calls_use_240_list("interface_fails")


if __name__ == "__main__":
    unittest.main()
