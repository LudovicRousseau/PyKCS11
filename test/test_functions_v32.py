# pylint: disable=missing-module-docstring
# pylint: disable=missing-class-docstring
# pylint: disable=missing-function-docstring

import ctypes
import gc
import unittest

from PyKCS11 import PyKCS11

from .fake_pkcs11.build import build_fake_module

FAKE_UNWRAPPED_KEY = 0x103
FAKE_VALIDATION_FLAGS = 0x5

# FAKE_CALL_* in fake_pkcs11.c
CALL_VERIFY_SIGNATURE = 2
CALL_VERIFY_SIGNATURE_FINAL = 4
CALL_WRAP_KEY_AUTHENTICATED = 5
CALL_UNWRAP_KEY_AUTHENTICATED = 6
CALL_GET_SESSION_VALIDATION_FLAGS = 7
CALL_LOGIN_USER = 8
CALL_SESSION_CANCEL = 9

GCM = PyKCS11.Mechanism(PyKCS11.CKM_AES_GCM, None)
TEMPLATE = [
    (PyKCS11.CKA_CLASS, PyKCS11.CKO_SECRET_KEY),
    (PyKCS11.CKA_KEY_TYPE, PyKCS11.CKK_AES),
    (PyKCS11.CKA_TOKEN, PyKCS11.CK_FALSE),
]


class FAKE_LAST_CALL(ctypes.Structure):
    """FAKE_LAST_CALL in fake_pkcs11.c"""

    _fields_ = [
        ("function", ctypes.c_ulong),
        ("mechanism", ctypes.c_ulong),
        ("key1", ctypes.c_ulong),
        ("key2", ctypes.c_ulong),
        ("value", ctypes.c_ulong),
        ("a_len", ctypes.c_ulong),
        ("a", ctypes.c_ubyte * 256),
        ("b_len", ctypes.c_ulong),
        ("b", ctypes.c_ubyte * 256),
        ("attr_count", ctypes.c_ulong),
        ("attr_types", ctypes.c_ulong * 8),
        ("size_queries", ctypes.c_ulong),
    ]

    def bytes_a(self):
        return bytes(self.a[: self.a_len])

    def bytes_b(self):
        return bytes(self.b[: self.b_len])

    def attributes(self):
        return list(self.attr_types[: self.attr_count])


def handle(value):
    h = PyKCS11.LowLevel.CK_OBJECT_HANDLE()
    h.assign(value)
    return h


class FakeBase(unittest.TestCase):
    variant = "default"

    def setUp(self):
        path = build_fake_module(self.variant)
        if path is None:
            self.skipTest("the fake PKCS#11 module cannot be built here")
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
        calls_240 = ctypes.c_ulong()
        calls_32 = ctypes.c_ulong()
        self.dll.fake_pkcs11_get_counters(
            ctypes.byref(calls_240), ctypes.byref(calls_32)
        )
        return calls_240.value, calls_32.value

    def last_call(self):
        last = FAKE_LAST_CALL()
        self.dll.fake_pkcs11_last_call(ctypes.byref(last))
        return last

    def call_all(self):
        """call every new method once; return the PyKCS11Error values"""
        calls = (
            lambda: self.session.verifySignature(handle(1), b"data", b"good"),
            lambda: self.session.verifySignatureInit(GCM, handle(1), b"good"),
            lambda: self.session.verifySignatureUpdate(b"data"),
            self.session.verifySignatureFinal,
            lambda: self.session.wrapKeyAuthenticated(handle(1), handle(2), b"ad", GCM),
            lambda: self.session.unwrapKeyAuthenticated(
                handle(1), b"wrapped", TEMPLATE, b"ad", GCM
            ),
            self.session.getSessionValidationFlags,
            lambda: self.session.loginUser("1234", "user"),
            lambda: self.session.sessionCancel(PyKCS11.CKF_SIGN),
        )
        errors = []
        for call in calls:
            try:
                call()
            except PyKCS11.PyKCS11Error as e:
                errors.append(e.value)
            else:
                errors.append(None)
        return errors


class TestFunctionsV32Fake(FakeBase):
    """arguments as received by the module, checked with the fake module"""

    def test_verifySignature(self):
        mecha = PyKCS11.MechanismMLDSA
        self.assertTrue(
            self.session.verifySignature(handle(5), b"data", b"good", mecha)
        )
        last = self.last_call()
        self.assertEqual(last.function, CALL_VERIFY_SIGNATURE)
        self.assertEqual(last.mechanism, PyKCS11.CKM_ML_DSA)
        self.assertEqual(last.key1, 5)
        self.assertEqual(last.bytes_a(), b"good")
        self.assertEqual(last.bytes_b(), b"data")

        self.assertFalse(self.session.verifySignature(handle(5), b"data", b"bad"))
        self.assertEqual(self.last_call().mechanism, PyKCS11.CKM_RSA_PKCS)

    def test_verifySignature_error(self):
        # errors other than CKR_SIGNATURE_INVALID raise, as for verify()
        with self.assertRaises(PyKCS11.PyKCS11Error) as cm:
            self.session.verifySignature(handle(5), b"data", b"other")
        self.assertEqual(cm.exception.value, PyKCS11.CKR_DEVICE_ERROR)

    def test_verifySignature_empty(self):
        for data, signature in ((b"data", b""), (b"", b"good")):
            with self.assertRaises(PyKCS11.PyKCS11Error) as cm:
                self.session.verifySignature(handle(5), data, signature)
            self.assertEqual(cm.exception.value, PyKCS11.CKR_ARGUMENTS_BAD)

    def test_verifySignature_multipart(self):
        self.session.verifySignatureInit(PyKCS11.MechanismMLDSA, handle(6), b"good")
        self.session.verifySignatureUpdate(b"first ")
        self.session.verifySignatureUpdate([0x73, 0x65, 0x63, 0x6F, 0x6E, 0x64])
        self.assertTrue(self.session.verifySignatureFinal())
        last = self.last_call()
        self.assertEqual(last.function, CALL_VERIFY_SIGNATURE_FINAL)
        self.assertEqual(last.key1, 6)
        self.assertEqual(last.bytes_b(), b"first second")

        self.session.verifySignatureInit(PyKCS11.MechanismMLDSA, handle(6), b"bad")
        self.session.verifySignatureUpdate(b"data")
        self.assertFalse(self.session.verifySignatureFinal())

    def test_wrapKeyAuthenticated(self):
        before = self.last_call().size_queries
        wrapped = self.session.wrapKeyAuthenticated(
            handle(10), handle(11), b"associated data", GCM
        )
        self.assertIsInstance(wrapped, PyKCS11.ckbytelist)
        self.assertEqual(bytes(wrapped), b"fake wrapped key")
        last = self.last_call()
        self.assertEqual(last.function, CALL_WRAP_KEY_AUTHENTICATED)
        self.assertEqual(last.mechanism, PyKCS11.CKM_AES_GCM)
        self.assertEqual((last.key1, last.key2), (10, 11))
        self.assertEqual(last.bytes_b(), b"associated data")
        # one call with no buffer to get the size, as for wrapKey()
        self.assertEqual(last.size_queries, before + 1)

    def test_wrapKeyAuthenticated_no_associated_data(self):
        for associatedData in (b"", None):
            self.session.wrapKeyAuthenticated(
                handle(10), handle(11), associatedData, GCM
            )
            self.assertEqual(self.last_call().b_len, 0)

    def test_unwrapKeyAuthenticated(self):
        key = self.session.unwrapKeyAuthenticated(
            handle(12), b"wrapped", TEMPLATE, b"associated data", GCM
        )
        self.assertEqual(key.value(), FAKE_UNWRAPPED_KEY)
        last = self.last_call()
        self.assertEqual(last.function, CALL_UNWRAP_KEY_AUTHENTICATED)
        self.assertEqual(last.mechanism, PyKCS11.CKM_AES_GCM)
        self.assertEqual(last.key1, 12)
        self.assertEqual(last.bytes_a(), b"wrapped")
        self.assertEqual(last.bytes_b(), b"associated data")
        self.assertEqual(last.attributes(), [attr for attr, _ in TEMPLATE])

    def test_unwrapKeyAuthenticated_empty(self):
        with self.assertRaises(PyKCS11.PyKCS11Error) as cm:
            self.session.unwrapKeyAuthenticated(handle(12), b"", TEMPLATE, b"", GCM)
        self.assertEqual(cm.exception.value, PyKCS11.CKR_ARGUMENTS_BAD)

    def test_getSessionValidationFlags(self):
        self.assertEqual(
            self.session.getSessionValidationFlags(), FAKE_VALIDATION_FLAGS
        )
        last = self.last_call()
        self.assertEqual(last.function, CALL_GET_SESSION_VALIDATION_FLAGS)
        self.assertEqual(last.value, PyKCS11.CKS_LAST_VALIDATION_OK)
        with self.assertRaises(PyKCS11.PyKCS11Error) as cm:
            self.session.getSessionValidationFlags(2)
        self.assertEqual(cm.exception.value, PyKCS11.CKR_ARGUMENTS_BAD)

    def test_loginUser(self):
        self.session.loginUser("1234", "alice")
        last = self.last_call()
        self.assertEqual(last.function, CALL_LOGIN_USER)
        self.assertEqual(last.value, PyKCS11.CKU_USER)
        self.assertEqual(last.bytes_a(), b"1234")
        self.assertEqual(last.bytes_b(), b"alice")

        self.session.loginUser("5678", "b\u00e9atrice", PyKCS11.CKU_SO)
        last = self.last_call()
        self.assertEqual(last.value, PyKCS11.CKU_SO)
        self.assertEqual(last.bytes_b(), "b\u00e9atrice".encode())

    def test_loginUser_protected_path(self):
        # no PIN, as login(None)
        self.session.loginUser(None, "alice")
        self.assertEqual(self.last_call().a_len, 0)

    def test_sessionCancel(self):
        self.session.sessionCancel(PyKCS11.CKF_SIGN | PyKCS11.CKF_VERIFY)
        last = self.last_call()
        self.assertEqual(last.function, CALL_SESSION_CANCEL)
        self.assertEqual(last.value, PyKCS11.CKF_SIGN | PyKCS11.CKF_VERIFY)

    def test_uses_3x_list(self):
        self.dll.fake_pkcs11_reset_counters()
        self.assertEqual(self.call_all(), [None] * 9)
        calls_240, calls_32 = self.counters()
        # the new functions never go through the 2.40 function list
        self.assertEqual(calls_240, 0)
        # verifySignature (init, then verify) and wrapKeyAuthenticated (size,
        # then data) make two calls each
        self.assertEqual(calls_32, 11)


class TestFunctionsV32FakeOnly240(FakeBase):
    """module without C_GetInterface (PKCS#11 2.40 only)"""

    variant = "only_240"

    def test_not_supported(self):
        self.dll.fake_pkcs11_reset_counters()
        self.assertEqual(self.call_all(), [PyKCS11.CKR_FUNCTION_NOT_SUPPORTED] * 9)
        # the module was not called
        self.assertEqual(self.counters(), (0, 0))


class TestFunctionsV32(unittest.TestCase):
    """the new functions on the module under test (PYKCS11LIB)"""

    def setUp(self):
        self.pkcs11 = PyKCS11.PyKCS11Lib()
        self.pkcs11.load()
        self.slot = self.pkcs11.getSlotList(tokenPresent=True)[0]
        self.session = self.pkcs11.openSession(
            self.slot, PyKCS11.CKF_SERIAL_SESSION | PyKCS11.CKF_RW_SESSION
        )

    def tearDown(self):
        self.session.closeSession()
        del self.session
        del self.pkcs11
        gc.collect()

    def test_loginUser(self):
        if self.pkcs11.getInterfaceVersion() is None:
            with self.assertRaises(PyKCS11.PyKCS11Error) as cm:
                self.session.loginUser("1234", "user")
            self.assertEqual(cm.exception.value, PyKCS11.CKR_FUNCTION_NOT_SUPPORTED)
            return

        # SoftHSMv2 implements C_LoginUser as C_Login (user name ignored)
        self.session.loginUser("1234", "user")
        self.assertEqual(
            self.session.getSessionInfo().state, PyKCS11.CKS_RW_USER_FUNCTIONS
        )
        self.session.logout()

    def test_loginUser_wrong_pin(self):
        if self.pkcs11.getInterfaceVersion() is None:
            self.skipTest("the module offers no PKCS#11 3.x interface")
        with self.assertRaises(PyKCS11.PyKCS11Error) as cm:
            self.session.loginUser("0000", "user")
        self.assertEqual(cm.exception.value, PyKCS11.CKR_PIN_INCORRECT)

    def test_not_supported(self):
        # SoftHSMv2 (released and main at the pinned commit) does not
        # implement these functions: they return CKR_FUNCTION_NOT_SUPPORTED,
        # from the module (3.2 interface) or from PyKCS11 (no 3.x interface)
        self.session.login("1234")
        try:
            calls = (
                lambda: self.session.verifySignature(handle(1), b"d", b"s"),
                lambda: self.session.verifySignatureInit(
                    PyKCS11.MechanismMLDSA, handle(1), b"s"
                ),
                lambda: self.session.wrapKeyAuthenticated(
                    handle(1), handle(2), b"ad", GCM
                ),
                lambda: self.session.unwrapKeyAuthenticated(
                    handle(1), b"w", TEMPLATE, b"ad", GCM
                ),
                self.session.getSessionValidationFlags,
                lambda: self.session.sessionCancel(PyKCS11.CKF_SIGN),
            )
            for call in calls:
                with self.assertRaises(PyKCS11.PyKCS11Error) as cm:
                    call()
                self.assertEqual(cm.exception.value, PyKCS11.CKR_FUNCTION_NOT_SUPPORTED)
        finally:
            self.session.logout()


if __name__ == "__main__":
    unittest.main()
