"""
Test case bases shared by the PKCS#11 3.x tests.

- FakeModuleTestCase: a session on the fake PKCS#11 module
  (test/fake_pkcs11), skipped where it cannot be built.
- TokenTestCase: a logged in R/W session on the first token of the module
  in PYKCS11LIB, skipped when the token lacks a required mechanism.
"""

import ctypes
import gc
import sys
import unittest

from PyKCS11 import PyKCS11

from .fake_pkcs11.build import build_fake_module

# SoftHSM2 2.5.0 for Windows (the Windows workflow) returns another
# CKA_ALLOWED_MECHANISMS value than the one set, and dumpit.py ended with
# STATUS_HEAP_CORRUPTION when reading it: do not read the attribute there
ALLOWED_MECHANISMS_BROKEN = sys.platform == "win32"
ALLOWED_MECHANISMS_REASON = (
    "SoftHSM2 for Windows returns a wrong CKA_ALLOWED_MECHANISMS value"
)


class FakeModuleTestCase(unittest.TestCase):
    """a session on the fake PKCS#11 module, variant in ``variant``"""

    variant = "default"

    def setUp(self):
        path = build_fake_module(self.variant)
        if path is None:
            self.skipTest("the fake PKCS#11 module cannot be built here")
        # the test hooks of the module (fake_pkcs11_*)
        self.dll = ctypes.CDLL(path)
        self.pkcs11 = PyKCS11.PyKCS11Lib()
        self.pkcs11.load(path)
        self.session = self.pkcs11.openSession(1, PyKCS11.CKF_SERIAL_SESSION)

    def tearDown(self):
        self.session.closeSession()
        del self.session
        del self.pkcs11
        gc.collect()

    def counters(self):
        """calls through the 2.40 list and through the 3.2 list"""
        calls_240 = ctypes.c_ulong()
        calls_32 = ctypes.c_ulong()
        self.dll.fake_pkcs11_get_counters(
            ctypes.byref(calls_240), ctypes.byref(calls_32)
        )
        return calls_240.value, calls_32.value


class TokenTestCase(unittest.TestCase):
    """a logged in R/W session on the first token, PIN 1234"""

    # mechanism names the test case needs, skipped if one is missing
    required_mechanisms = ()

    def setUp(self):
        self.pkcs11 = PyKCS11.PyKCS11Lib()
        self.pkcs11.load()
        self.slot = self.pkcs11.getSlotList(tokenPresent=True)[0]
        self.mechanisms = self.pkcs11.getMechanismList(self.slot)
        for mechanism in self.required_mechanisms:
            if mechanism not in self.mechanisms:
                # tearDown() is not called when setUp() skips: unload here,
                # or test_load.py sees the library still loaded
                del self.pkcs11
                gc.collect()
                self.skipTest(f"{mechanism} is not supported by the token")
        self.session = self.pkcs11.openSession(
            self.slot, PyKCS11.CKF_SERIAL_SESSION | PyKCS11.CKF_RW_SESSION
        )
        self.session.login("1234")

    def tearDown(self):
        self.session.logout()
        self.session.closeSession()
        del self.session
        del self.pkcs11
        gc.collect()

    def require_mechanisms(self, *mechanisms):
        """skip the test if the token lacks one of the mechanisms"""
        for mechanism in mechanisms:
            if mechanism not in self.mechanisms:
                self.skipTest(f"{mechanism} is not supported by the token")

    def pqc_keypair(  # pylint: disable=too-many-arguments,too-many-positional-arguments
        self, key_type, param_set, mechanism, pub=(), prv=(), token=False
    ):
        """
        key pair of a key type with a CKA_PARAMETER_SET (ML-DSA, SLH-DSA,
        ML-KEM, XMSS...), with the pub and prv attributes added; a session
        key pair unless token is True
        """
        token = PyKCS11.CK_TRUE if token else PyKCS11.CK_FALSE
        return self.session.generateKeyPair(
            [
                (PyKCS11.CKA_CLASS, PyKCS11.CKO_PUBLIC_KEY),
                (PyKCS11.CKA_KEY_TYPE, key_type),
                (PyKCS11.CKA_TOKEN, token),
                (PyKCS11.CKA_PARAMETER_SET, param_set),
                *pub,
            ],
            [
                (PyKCS11.CKA_CLASS, PyKCS11.CKO_PRIVATE_KEY),
                (PyKCS11.CKA_KEY_TYPE, key_type),
                (PyKCS11.CKA_TOKEN, token),
                *prv,
            ],
            mechanism,
        )


def handle(value):
    """CK_OBJECT_HANDLE with the given value"""
    h = PyKCS11.LowLevel.CK_OBJECT_HANDLE()
    h.assign(value)
    return h
