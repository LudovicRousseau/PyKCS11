# pylint: disable=missing-module-docstring
# pylint: disable=missing-class-docstring
# pylint: disable=missing-function-docstring

import unittest

from PyKCS11 import PyKCS11

from .cases import FakeModuleTestCase, handle

AES_CBC = PyKCS11.Mechanism(PyKCS11.CKM_AES_CBC, b"\0" * 16)
TEMPLATE = [
    (PyKCS11.CKA_CLASS, PyKCS11.CKO_SECRET_KEY),
    (PyKCS11.CKA_KEY_TYPE, PyKCS11.CKK_AES),
]
BAD_SLOT = 99


class TestModuleErrors(FakeModuleTestCase):
    """
    a CK_RV error of the module is raised as PyKCS11Error with that CK_RV,
    by every method (checked with the fake module, which implements few
    functions: the others return CKR_FUNCTION_NOT_SUPPORTED)
    """

    def assertRaisesRV(self, rv, call, *args):  # pylint: disable=invalid-name
        with self.assertRaises(PyKCS11.PyKCS11Error) as cm:
            call(*args)
        self.assertEqual(cm.exception.value, rv, getattr(call, "__name__", call))

    def test_library_functions(self):
        lib = self.pkcs11
        for call, args in (
            (lib.getSlotInfo, (BAD_SLOT,)),
            (lib.getTokenInfo, (BAD_SLOT,)),
            (lib.openSession, (BAD_SLOT,)),
            (lib.closeAllSessions, (BAD_SLOT,)),
            (lib.getMechanismList, (BAD_SLOT,)),
        ):
            with self.subTest(call=call.__name__):
                self.assertRaisesRV(PyKCS11.CKR_SLOT_ID_INVALID, call, *args)
        for call, args in (
            (lib.initToken, (1, "1234", "label")),
            (lib.getMechanismInfo, (1, "CKM_AES_CBC")),
            (lib.waitForSlotEvent, ()),
        ):
            with self.subTest(call=call.__name__):
                self.assertRaisesRV(PyKCS11.CKR_FUNCTION_NOT_SUPPORTED, call, *args)

    def test_session_functions_not_supported(self):
        s = self.session
        key = handle(1)
        for call, args in (
            (s.getSessionInfo, ()),
            (s.logout, ()),
            (s.initPin, ("1234",)),
            (s.setPin, ("1234", "4321")),
            (s.createObject, (TEMPLATE,)),
            (s.destroyObject, (key,)),
            (s.digestSession, ()),
            (s.digest, (b"data",)),
            (s.verify, (key, b"data", b"signature")),
            (s.encrypt, (key, b"data", AES_CBC)),
            (s.encryptInit, (AES_CBC, key)),
            (s.encryptUpdate, (b"data",)),
            (s.encryptFinal, ()),
            (s.decrypt, (key, b"data", AES_CBC)),
            (s.decryptInit, (AES_CBC, key)),
            (s.decryptUpdate, (b"data",)),
            (s.decryptFinal, ()),
            (s.wrapKey, (key, key, AES_CBC)),
            (s.unwrapKey, (key, b"wrapped", TEMPLATE, AES_CBC)),
            (s.deriveKey, (key, TEMPLATE, AES_CBC)),
            (s.generateKey, (TEMPLATE,)),
            (s.findObjects, ()),
            (s.setAttributeValue, (key, TEMPLATE)),
            (s.seedRandom, (b"seed",)),
            (s.generateRandom, ()),
        ):
            with self.subTest(call=call.__name__):
                self.assertRaisesRV(PyKCS11.CKR_FUNCTION_NOT_SUPPORTED, call, *args)

    def test_session_functions_bad_handle(self):
        # a session handle the module does not know
        unknown = PyKCS11.LowLevel.CK_SESSION_HANDLE()
        unknown.assign(2)
        session = PyKCS11.Session(self.pkcs11, unknown)
        key = handle(1)
        for call, args in (
            (session.sign, (key, b"data")),
            (session.getAttributeValue, (key, [PyKCS11.CKA_CLASS])),
            (
                session.getAttributeValue_fragmented,
                (key, [PyKCS11.CKA_CLASS]),
            ),
            (session.encapsulateKey, (key, TEMPLATE)),
            (session.wrapKeyAuthenticated, (key, key, b"ad", AES_CBC)),
            (session.closeSession, ()),
        ):
            with self.subTest(call=call.__name__):
                self.assertRaisesRV(PyKCS11.CKR_SESSION_HANDLE_INVALID, call, *args)

    def test_token_info_unavailable(self):
        # CK_UNAVAILABLE_INFORMATION is returned as -1
        info = self.pkcs11.getTokenInfo(1)
        self.assertEqual(info.ulMaxSessionCount, -1)
        self.assertEqual(info.ulMaxRwSessionCount, -1)
        self.assertEqual(info.ulMaxPinLen, 32)

    def test_session_arguments(self):
        with self.assertRaises(TypeError):
            PyKCS11.Session(None, PyKCS11.LowLevel.CK_SESSION_HANDLE())
        with self.assertRaises(TypeError):
            PyKCS11.Session(self.pkcs11, handle(1))


if __name__ == "__main__":
    unittest.main()
