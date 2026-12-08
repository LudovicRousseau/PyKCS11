# pylint: disable=missing-module-docstring
# pylint: disable=missing-class-docstring
# pylint: disable=missing-function-docstring

import ctypes
import gc
import struct
import unittest

from PyKCS11 import PyKCS11

from .fake_pkcs11.build import build_fake_module
from .test_stateful_signatures import (
    LMOTS_SHA256_N32_W4,
    LMOTS_SHA256_N32_W8,
    LMS_SHA256_M32_H5,
    LMS_SHA256_M32_H10,
    XMSS_SHA2_10_256,
    private_template,
    public_template,
    xmss_private_template,
    xmss_public_template,
)


def ck_ulong(*values):
    """native CK_ULONG (array) bytes"""
    return struct.pack(f"{len(values)}L", *values)


ULONG_SIZE = ctypes.sizeof(ctypes.c_ulong)


class TestUnpack(unittest.TestCase):
    """unpack helpers, no PKCS#11 module needed"""

    def input_types(self, raw):
        # what getAttributeValue() returns (a tuple of bytes), a ckbytelist
        # and bytes
        return (tuple(raw), PyKCS11.ckbytelist(raw), raw)

    def assertUnpackError(self, func, *args):  # pylint: disable=invalid-name
        with self.assertRaises(PyKCS11.PyKCS11Error) as cm:
            func(*args)
        self.assertEqual(cm.exception.value, -3)

    def test_ulong(self):
        for value in self.input_types(ck_ulong(PyKCS11.CKP_ML_DSA_87)):
            with self.subTest(type=type(value)):
                self.assertEqual(PyKCS11.unpackUlong(value), PyKCS11.CKP_ML_DSA_87)
        self.assertEqual(PyKCS11.unpackUlong(ck_ulong(2**32 - 1)), 2**32 - 1)
        for bad in (b"", b"\x01", b"\x01" * (ULONG_SIZE + 1)):
            self.assertUnpackError(PyKCS11.unpackUlong, bad)

    def test_bool(self):
        self.assertIs(PyKCS11.unpackBool((1,)), True)
        self.assertIs(PyKCS11.unpackBool(b"\x00"), False)
        self.assertIs(PyKCS11.unpackBool(PyKCS11.ckbytelist(b"\x02")), True)
        for bad in (b"", b"\x01\x00"):
            self.assertUnpackError(PyKCS11.unpackBool, bad)

    def test_ulong_array(self):
        raw = ck_ulong(LMS_SHA256_M32_H10, LMS_SHA256_M32_H5)
        for value in self.input_types(raw):
            with self.subTest(type=type(value)):
                self.assertEqual(
                    PyKCS11.unpackUlongArray(value),
                    [LMS_SHA256_M32_H10, LMS_SHA256_M32_H5],
                )
        self.assertEqual(PyKCS11.unpackUlongArray(()), [])
        self.assertUnpackError(PyKCS11.unpackUlongArray, b"\x01" * (ULONG_SIZE + 1))

    def test_version(self):
        for value in self.input_types(b"\x03\x02"):
            with self.subTest(type=type(value)):
                self.assertEqual(PyKCS11.unpackVersion(value), (3, 2))
        for bad in (b"\x03", b"\x03\x02\x00"):
            self.assertUnpackError(PyKCS11.unpackVersion, bad)

    def test_utf8(self):
        raw = "modul\u00e9 1".encode()
        for value in self.input_types(raw):
            with self.subTest(type=type(value)):
                self.assertEqual(PyKCS11.unpackUtf8(value), "modul\u00e9 1")
        self.assertEqual(PyKCS11.unpackUtf8(()), "")
        self.assertUnpackError(PyKCS11.unpackUtf8, b"\xff")

    def test_pack_ulong_array(self):
        types = [LMS_SHA256_M32_H10, LMS_SHA256_M32_H5]
        for values in (types, tuple(types)):
            with self.subTest(type=type(values)):
                packed = PyKCS11.packUlongArray(values)
                self.assertIsInstance(packed, bytes)
                # native CK_ULONG layout, checked with ctypes
                self.assertEqual(packed, bytes((ctypes.c_ulong * 2)(*types)))
                self.assertEqual(PyKCS11.unpackUlongArray(packed), types)
        self.assertEqual(PyKCS11.packUlongArray([]), b"")
        self.assertEqual(
            PyKCS11.unpackUlongArray(PyKCS11.packUlongArray([2**32 - 1])),
            [2**32 - 1],
        )
        for bad in ([-1], [2 ** (8 * ULONG_SIZE)], [1.5], ["5"], [True], [None]):
            with self.subTest(bad=bad):
                self.assertUnpackError(PyKCS11.packUlongArray, bad)

    def test_pack_ulong_array_in_template(self):
        session = PyKCS11.Session(
            PyKCS11.PyKCS11Lib(), PyKCS11.LowLevel.CK_SESSION_HANDLE()
        )
        packed = PyKCS11.packUlongArray([6, 5])
        t = session._template2ckattrlist(  # pylint: disable=protected-access
            [(PyKCS11.CKA_HSS_LMS_TYPES, packed)]
        )
        self.assertEqual(bytes(t[0].GetBin()), packed)

    def test_attribute(self):
        unpack = PyKCS11.unpackAttribute
        for attr, raw, expected in (
            (PyKCS11.CKA_PARAMETER_SET, ck_ulong(2), 2),
            (PyKCS11.CKA_HSS_KEYS_REMAINING, ck_ulong(1000), 1000),
            (PyKCS11.CKA_TRUST_SERVER_AUTH, ck_ulong(1), 1),
            (PyKCS11.CKA_ENCAPSULATE, b"\x01", True),
            (PyKCS11.CKA_X2RATCHET_ISALICE, b"\x00", False),
            (PyKCS11.CKA_HSS_LMS_TYPES, ck_ulong(6, 5), [6, 5]),
            (PyKCS11.CKA_HSS_LMOTS_TYPES, ck_ulong(4), [4]),
            (
                PyKCS11.CKA_ALLOWED_MECHANISMS,
                ck_ulong(PyKCS11.CKM_ML_DSA, PyKCS11.CKM_ML_KEM),
                [PyKCS11.CKM_ML_DSA, PyKCS11.CKM_ML_KEM],
            ),
            (PyKCS11.CKA_VALIDATION_VERSION, b"\x03\x00", (3, 0)),
            (PyKCS11.CKA_UNIQUE_ID, b"id-1", "id-1"),
            (PyKCS11.CKA_VALIDATION_COUNTRY, b"NL", "NL"),
            (PyKCS11.CKA_VALIDATION_PROFILE, b"profile", "profile"),
        ):
            with self.subTest(attr=PyKCS11.CKA[attr]):
                self.assertEqual(unpack(attr, tuple(raw)), expected)
        # layout errors are reported
        self.assertUnpackError(unpack, PyKCS11.CKA_PARAMETER_SET, b"\x01")

    def test_attribute_unchanged(self):
        unpack = PyKCS11.unpackAttribute
        # unreadable attribute from getAttributeValue_fragmented()
        self.assertIsNone(unpack(PyKCS11.CKA_PARAMETER_SET, None))
        # values already converted by getAttributeValue()
        self.assertEqual(
            unpack(PyKCS11.CKA_CLASS, PyKCS11.CKO_PUBLIC_KEY), PyKCS11.CKO_PUBLIC_KEY
        )
        self.assertEqual(unpack(PyKCS11.CKA_LABEL, "label"), "label")
        # byte arrays and attribute lists stay binary
        for attr in (
            PyKCS11.CKA_VALUE,
            PyKCS11.CKA_SEED,
            PyKCS11.CKA_WRAP_TEMPLATE,
            PyKCS11.CKA_DERIVE_TEMPLATE,
        ):
            with self.subTest(attr=PyKCS11.CKA[attr]):
                self.assertEqual(unpack(attr, (1, 2, 3)), (1, 2, 3))

    def test_attribute_agrees_with_typed_v3(self):
        # unpackAttribute() gives what typedV3=True gives, for every
        # PKCS#11 3.x numeric and boolean attribute
        # pylint: disable=protected-access
        for attr in PyKCS11._V3_NUM_ATTRIBUTES:
            raw = tuple(ck_ulong(7))
            self.assertEqual(
                PyKCS11.unpackAttribute(attr, raw), PyKCS11._decodeV3(attr, raw)
            )
        for attr in PyKCS11._V3_BOOL_ATTRIBUTES:
            for raw in ((0,), (1,)):
                self.assertEqual(
                    PyKCS11.unpackAttribute(attr, raw), PyKCS11._decodeV3(attr, raw)
                )


class TestUnpackFake(unittest.TestCase):
    """values read through the fake module, then unpacked"""

    def setUp(self):
        path = build_fake_module("default")
        if path is None:
            self.skipTest("the fake PKCS#11 module cannot be built here")
        self.pkcs11 = PyKCS11.PyKCS11Lib()
        self.pkcs11.load(path)
        self.session = self.pkcs11.openSession(1, PyKCS11.CKF_SERIAL_SESSION)

    def tearDown(self):
        self.session.closeSession()
        del self.session
        del self.pkcs11
        gc.collect()

    def unpack_read(self, key, attrs):
        values = self.session.getAttributeValue(key, attrs)
        return [PyKCS11.unpackAttribute(a, v) for a, v in zip(attrs, values)]

    def test_hss_private_key(self):
        lms = [LMS_SHA256_M32_H10, LMS_SHA256_M32_H5]
        lmots = [LMOTS_SHA256_N32_W8, LMOTS_SHA256_N32_W4]
        _, priv = self.session.generateKeyPair(
            public_template(),
            private_template(lms, lmots),
            PyKCS11.MechanismHSSGENERATEKEYPAIR,
        )
        attrs = [
            PyKCS11.CKA_KEY_TYPE,
            PyKCS11.CKA_HSS_LEVELS,
            PyKCS11.CKA_HSS_LMS_TYPES,
            PyKCS11.CKA_HSS_LMOTS_TYPES,
            PyKCS11.CKA_HSS_KEYS_REMAINING,
            PyKCS11.CKA_SENSITIVE,
            PyKCS11.CKA_VALUE,  # sensitive: None
        ]
        self.assertEqual(
            self.unpack_read(priv, attrs),
            [PyKCS11.CKK_HSS, 2, lms, lmots, 2, True, None],
        )

    def test_xmss_public_key(self):
        pub, _ = self.session.generateKeyPair(
            xmss_public_template(PyKCS11.CKK_XMSS, XMSS_SHA2_10_256),
            xmss_private_template(PyKCS11.CKK_XMSS),
            PyKCS11.MechanismXMSSGENERATEKEYPAIR,
        )
        attrs = [PyKCS11.CKA_PARAMETER_SET, PyKCS11.CKA_VALUE]
        # CKA_VALUE is a byte array and stays binary
        self.assertEqual(
            self.unpack_read(pub, attrs),
            [XMSS_SHA2_10_256, tuple(b"fake stateful public key")],
        )
        # same result as typedV3=True for the numeric attribute
        self.assertEqual(
            self.unpack_read(pub, attrs)[0],
            self.session.getAttributeValue(pub, attrs[:1], typedV3=True)[0],
        )


class TestUnpackToken(unittest.TestCase):
    """CKA_ALLOWED_MECHANISMS read from the token, then unpacked"""

    def setUp(self):
        self.pkcs11 = PyKCS11.PyKCS11Lib()
        self.pkcs11.load()
        self.slot = self.pkcs11.getSlotList(tokenPresent=True)[0]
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

    def test_allowed_mechanisms(self):
        allowed = [PyKCS11.CKM_AES_CBC_PAD, PyKCS11.CKM_AES_KEY_WRAP_PAD]
        try:
            key = self.session.generateKey(
                [
                    (PyKCS11.CKA_CLASS, PyKCS11.CKO_SECRET_KEY),
                    (PyKCS11.CKA_KEY_TYPE, PyKCS11.CKK_AES),
                    (PyKCS11.CKA_TOKEN, PyKCS11.CK_FALSE),
                    (PyKCS11.CKA_VALUE_LEN, 32),
                    (
                        PyKCS11.CKA_ALLOWED_MECHANISMS,
                        PyKCS11.packUlongArray(allowed),
                    ),
                ]
            )
        except PyKCS11.PyKCS11Error as e:
            if e.value in (
                PyKCS11.CKR_ATTRIBUTE_TYPE_INVALID,
                PyKCS11.CKR_TEMPLATE_INCONSISTENT,
            ):
                self.skipTest(f"the token rejects CKA_ALLOWED_MECHANISMS: {e}")
            raise
        try:
            value = self.session.getAttributeValue(
                key, [PyKCS11.CKA_ALLOWED_MECHANISMS]
            )[0]
            if value is None:
                self.skipTest("the token does not return CKA_ALLOWED_MECHANISMS")
            # binary as in PyKCS11 1.5.21, unpacked by the helper
            self.assertEqual(bytes(value), ck_ulong(*allowed))
            self.assertEqual(
                PyKCS11.unpackAttribute(PyKCS11.CKA_ALLOWED_MECHANISMS, value),
                allowed,
            )
        finally:
            self.session.destroyObject(key)
