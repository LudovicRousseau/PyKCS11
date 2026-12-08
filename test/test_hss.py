# pylint: disable=missing-module-docstring
# pylint: disable=missing-class-docstring
# pylint: disable=missing-function-docstring

import ctypes
import gc
import unittest

from PyKCS11 import PyKCS11

from .fake_pkcs11.build import build_fake_module

# RFC 8554 type codes
LMS_SHA256_M32_H5 = 5
LMS_SHA256_M32_H10 = 6
LMOTS_SHA256_N32_W4 = 3
LMOTS_SHA256_N32_W8 = 4

FAKE_HSS_PUBLIC_KEY = 0x201
FAKE_HSS_PRIVATE_KEY = 0x202
FAKE_HSS_SIGNATURES = 2


def ulong_array(values):
    """CK_ULONG array attribute value (CKA_HSS_LMS_TYPES, ...)"""
    return bytes((ctypes.c_ulong * len(values))(*values))


def from_ulong_array(value):
    value = bytes(value)
    count = len(value) // ctypes.sizeof(ctypes.c_ulong)
    return list((ctypes.c_ulong * count).from_buffer_copy(value))


def public_template():
    return [
        (PyKCS11.CKA_CLASS, PyKCS11.CKO_PUBLIC_KEY),
        (PyKCS11.CKA_KEY_TYPE, PyKCS11.CKK_HSS),
        (PyKCS11.CKA_TOKEN, PyKCS11.CK_FALSE),
        (PyKCS11.CKA_VERIFY, PyKCS11.CK_TRUE),
    ]


def private_template(lms_types, lmots_types, levels=None):
    """the HSS scheme is given in the private key template (spec 6.65.4)"""
    return [
        (PyKCS11.CKA_CLASS, PyKCS11.CKO_PRIVATE_KEY),
        (PyKCS11.CKA_KEY_TYPE, PyKCS11.CKK_HSS),
        (PyKCS11.CKA_TOKEN, PyKCS11.CK_FALSE),
        (PyKCS11.CKA_SIGN, PyKCS11.CK_TRUE),
        # spec 6.65.3: an HSS private key must be sensitive, not
        # extractable and not copyable
        (PyKCS11.CKA_SENSITIVE, PyKCS11.CK_TRUE),
        (PyKCS11.CKA_EXTRACTABLE, PyKCS11.CK_FALSE),
        (PyKCS11.CKA_COPYABLE, PyKCS11.CK_FALSE),
        (PyKCS11.CKA_HSS_LEVELS, len(lms_types) if levels is None else levels),
        (PyKCS11.CKA_HSS_LMS_TYPES, ulong_array(lms_types)),
        (PyKCS11.CKA_HSS_LMOTS_TYPES, ulong_array(lmots_types)),
    ]


class TestHSSEncoding(unittest.TestCase):
    """mechanisms and attribute encoding, no PKCS#11 module needed"""

    def setUp(self):
        # a Session object only to reach the type tables and the encoder
        self.session = PyKCS11.Session(
            PyKCS11.PyKCS11Lib(), PyKCS11.LowLevel.CK_SESSION_HANDLE()
        )

    def encode(self, template):
        return self.session._template2ckattrlist(  # pylint: disable=protected-access
            template
        )

    def test_mechanism_defaults(self):
        native = PyKCS11.MechanismHSS.to_native()
        self.assertEqual(native.mechanism, PyKCS11.CKM_HSS)
        self.assertEqual(native.ulParameterLen, 0)
        native = PyKCS11.MechanismHSSGENERATEKEYPAIR.to_native()
        self.assertEqual(native.mechanism, PyKCS11.CKM_HSS_KEY_PAIR_GEN)
        self.assertEqual(native.ulParameterLen, 0)

    def test_constants(self):
        self.assertEqual(PyKCS11.CKK[PyKCS11.CKK_HSS], "CKK_HSS")
        self.assertEqual(PyKCS11.CKM[PyKCS11.CKM_HSS], "CKM_HSS")
        self.assertEqual(
            PyKCS11.CKM[PyKCS11.CKM_HSS_KEY_PAIR_GEN], "CKM_HSS_KEY_PAIR_GEN"
        )
        self.assertEqual(PyKCS11.CKR[PyKCS11.CKR_KEY_EXHAUSTED], "CKR_KEY_EXHAUSTED")

    def test_numeric_attributes(self):
        for attr in (
            PyKCS11.CKA_HSS_LEVELS,
            PyKCS11.CKA_HSS_LMS_TYPE,
            PyKCS11.CKA_HSS_LMOTS_TYPE,
            PyKCS11.CKA_HSS_KEYS_REMAINING,
        ):
            with self.subTest(attr=PyKCS11.CKA[attr]):
                self.assertTrue(self.session.isNum(attr))
                t = self.encode([(attr, 3)])
                self.assertTrue(t[0].IsNum())
                self.assertEqual(t[0].GetNum(), 3)

    def test_numeric_attribute_legacy_binary(self):
        # in PyKCS11 1.5.21 the only way to set these was a packed CK_ULONG
        packed = ulong_array([2])
        t = self.encode([(PyKCS11.CKA_HSS_LEVELS, packed)])
        self.assertEqual(bytes(t[0].GetBin()), packed)

    def test_type_arrays_are_binary(self):
        for attr in (PyKCS11.CKA_HSS_LMS_TYPES, PyKCS11.CKA_HSS_LMOTS_TYPES):
            with self.subTest(attr=PyKCS11.CKA[attr]):
                self.assertFalse(self.session.isNum(attr))
                self.assertTrue(self.session.isBin(attr))
                value = ulong_array([LMS_SHA256_M32_H10, LMS_SHA256_M32_H5])
                t = self.encode([(attr, value)])
                self.assertEqual(bytes(t[0].GetBin()), value)
                self.assertEqual(
                    from_ulong_array(t[0].GetBin()),
                    [LMS_SHA256_M32_H10, LMS_SHA256_M32_H5],
                )


class FakeHSSBase(unittest.TestCase):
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


class FAKE_HSS(ctypes.Structure):  # pylint: disable=too-few-public-methods
    """FAKE_HSS in fake_pkcs11.c"""

    _fields_ = [
        ("mechanism", ctypes.c_ulong),
        ("pub_count", ctypes.c_ulong),
        ("pub_types", ctypes.c_ulong * 16),
        ("priv_count", ctypes.c_ulong),
        ("priv_types", ctypes.c_ulong * 16),
        ("levels", ctypes.c_ulong),
        ("lms_types", ctypes.c_ulong * 8),
        ("lmots_types", ctypes.c_ulong * 8),
        ("keys_remaining", ctypes.c_ulong),
        ("signatures", ctypes.c_ulong),
    ]


class TestHSSFake(FakeHSSBase):
    """templates and attributes as seen by the module (fake module)"""

    LMS = [LMS_SHA256_M32_H10, LMS_SHA256_M32_H5]
    LMOTS = [LMOTS_SHA256_N32_W8, LMOTS_SHA256_N32_W4]

    def last_hss(self):
        hss = FAKE_HSS()
        self.dll.fake_pkcs11_last_hss(ctypes.byref(hss))
        return hss

    def keypair(self, lms=None, lmots=None, levels=None):
        return self.session.generateKeyPair(
            public_template(),
            private_template(lms or self.LMS, lmots or self.LMOTS, levels),
            PyKCS11.MechanismHSSGENERATEKEYPAIR,
        )

    def test_generate_template(self):
        pub, priv = self.keypair()
        self.assertEqual(pub.value(), FAKE_HSS_PUBLIC_KEY)
        self.assertEqual(priv.value(), FAKE_HSS_PRIVATE_KEY)

        hss = self.last_hss()
        self.assertEqual(hss.mechanism, PyKCS11.CKM_HSS_KEY_PAIR_GEN)
        self.assertEqual(
            list(hss.pub_types[: hss.pub_count]),
            [attr for attr, _ in public_template()],
        )
        self.assertEqual(
            list(hss.priv_types[: hss.priv_count]),
            [attr for attr, _ in private_template(self.LMS, self.LMOTS)],
        )
        # CKA_HSS_LEVELS is a CK_ULONG and the type lists are CK_ULONG
        # arrays: the fake module rejects any other length
        self.assertEqual(hss.levels, 2)
        self.assertEqual(list(hss.lms_types[:2]), self.LMS)
        self.assertEqual(list(hss.lmots_types[:2]), self.LMOTS)

    def test_generate_levels_mismatch(self):
        with self.assertRaises(PyKCS11.PyKCS11Error) as cm:
            self.keypair(levels=3)
        self.assertEqual(cm.exception.value, PyKCS11.CKR_TEMPLATE_INCONSISTENT)

    def test_generate_missing_levels(self):
        template = [
            attr
            for attr in private_template(self.LMS, self.LMOTS)
            if attr[0] != PyKCS11.CKA_HSS_LEVELS
        ]
        with self.assertRaises(PyKCS11.PyKCS11Error) as cm:
            self.session.generateKeyPair(
                public_template(), template, PyKCS11.MechanismHSSGENERATEKEYPAIR
            )
        self.assertEqual(cm.exception.value, PyKCS11.CKR_TEMPLATE_INCOMPLETE)

    def test_public_attributes(self):
        pub, _ = self.keypair()
        key_type, levels, lms, lmots, value = self.session.getAttributeValue(
            pub,
            [
                PyKCS11.CKA_KEY_TYPE,
                PyKCS11.CKA_HSS_LEVELS,
                PyKCS11.CKA_HSS_LMS_TYPE,
                PyKCS11.CKA_HSS_LMOTS_TYPE,
                PyKCS11.CKA_VALUE,
            ],
        )
        self.assertEqual(key_type, PyKCS11.CKK_HSS)
        # D-7: the HSS numeric attributes read back as int
        for v in (levels, lms, lmots):
            self.assertIsInstance(v, int)
        self.assertEqual(levels, 2)
        # the public key describes the top level tree
        self.assertEqual(lms, LMS_SHA256_M32_H10)
        self.assertEqual(lmots, LMOTS_SHA256_N32_W8)
        self.assertEqual(bytes(value), b"fake hss public key")

    def test_private_attributes(self):
        _, priv = self.keypair()
        levels, lms, lmots, remaining = self.session.getAttributeValue(
            priv,
            [
                PyKCS11.CKA_HSS_LEVELS,
                PyKCS11.CKA_HSS_LMS_TYPES,
                PyKCS11.CKA_HSS_LMOTS_TYPES,
                PyKCS11.CKA_HSS_KEYS_REMAINING,
            ],
        )
        self.assertEqual(levels, 2)
        self.assertEqual(from_ulong_array(lms), self.LMS)
        self.assertEqual(from_ulong_array(lmots), self.LMOTS)
        self.assertIsInstance(remaining, int)
        self.assertEqual(remaining, FAKE_HSS_SIGNATURES)

    def test_private_value_sensitive(self):
        _, priv = self.keypair()
        sensitive, extractable, copyable, value = self.session.getAttributeValue(
            priv,
            [
                PyKCS11.CKA_SENSITIVE,
                PyKCS11.CKA_EXTRACTABLE,
                PyKCS11.CKA_COPYABLE,
                PyKCS11.CKA_VALUE,
            ],
        )
        self.assertIs(sensitive, True)
        self.assertIs(extractable, False)
        self.assertIs(copyable, False)
        # CKR_ATTRIBUTE_SENSITIVE: getAttributeValue_fragmented gives None
        self.assertIsNone(value)

    def keys_remaining(self, priv):
        return self.session.getAttributeValue(priv, [PyKCS11.CKA_HSS_KEYS_REMAINING])[0]

    def test_sign_uses_one_time_keys(self):
        _, priv = self.keypair()
        for left in range(FAKE_HSS_SIGNATURES, 0, -1):
            self.assertEqual(self.keys_remaining(priv), left)
            signature = self.session.sign(priv, b"message", PyKCS11.MechanismHSS)
            self.assertEqual(bytes(signature), b"fake signature")
        self.assertEqual(self.keys_remaining(priv), 0)
        # one one-time key per signature, none for the size query
        self.assertEqual(self.last_hss().signatures, FAKE_HSS_SIGNATURES)

        with self.assertRaises(PyKCS11.PyKCS11Error) as cm:
            self.session.sign(priv, b"message", PyKCS11.MechanismHSS)
        self.assertEqual(cm.exception.value, PyKCS11.CKR_KEY_EXHAUSTED)
        self.assertEqual(str(cm.exception), "CKR_KEY_EXHAUSTED (0x00000203)")


class TestHSS(unittest.TestCase):
    """HSS on the token (skipped when the token has no HSS)"""

    def setUp(self):
        self.pkcs11 = PyKCS11.PyKCS11Lib()
        self.pkcs11.load()
        self.slot = self.pkcs11.getSlotList(tokenPresent=True)[0]
        mechanisms = self.pkcs11.getMechanismList(self.slot)
        for m in ("CKM_HSS_KEY_PAIR_GEN", "CKM_HSS"):
            if m not in mechanisms:
                del self.pkcs11
                gc.collect()
                self.skipTest(f"{m} is not supported by the token")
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

    def test_sign_verify(self):
        pub, priv = self.session.generateKeyPair(
            public_template(),
            private_template([LMS_SHA256_M32_H5], [LMOTS_SHA256_N32_W8]),
            PyKCS11.MechanismHSSGENERATEKEYPAIR,
        )
        try:
            remaining = self.session.getAttributeValue(
                priv, [PyKCS11.CKA_HSS_KEYS_REMAINING]
            )[0]
            self.assertIsInstance(remaining, int)
            data = b"stateful hash-based signature"
            signature = self.session.sign(priv, data, PyKCS11.MechanismHSS)
            self.assertTrue(
                self.session.verify(pub, data, signature, PyKCS11.MechanismHSS)
            )
            self.assertEqual(
                self.session.getAttributeValue(priv, [PyKCS11.CKA_HSS_KEYS_REMAINING])[
                    0
                ],
                remaining - 1,
            )
        finally:
            self.session.destroyObject(pub)
            self.session.destroyObject(priv)
