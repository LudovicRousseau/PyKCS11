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

# RFC 8391 parameter set codes (PKCS#11 3.2 defines no CKP_ names for them)
XMSS_SHA2_10_256 = 0x00000001
XMSS_SHA2_16_256 = 0x00000002
XMSSMT_SHA2_20_2_256 = 0x00000001
XMSSMT_SHA2_40_4_256 = 0x00000004

FAKE_STATEFUL_PUBLIC_KEY = 0x201
FAKE_STATEFUL_PRIVATE_KEY = 0x202
FAKE_STATEFUL_SIGNATURES = 2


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
        (PyKCS11.CKA_HSS_LMS_TYPES, PyKCS11.packUlongArray(lms_types)),
        (PyKCS11.CKA_HSS_LMOTS_TYPES, PyKCS11.packUlongArray(lmots_types)),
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
                # binary for the type queries, as in PyKCS11 1.5.21
                self.assertTrue(self.session.isBin(attr))
                # an int value is encoded as a CK_ULONG
                t = self.encode([(attr, 3)])
                self.assertEqual(bytes(t[0].GetBin()), ulong_array([3]))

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


class FakeStatefulBase(unittest.TestCase):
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

    def last_stateful(self):
        state = FAKE_STATEFUL()
        self.dll.fake_pkcs11_last_stateful(ctypes.byref(state))
        return state


class FAKE_STATEFUL(ctypes.Structure):  # pylint: disable=too-few-public-methods
    """FAKE_STATEFUL in fake_pkcs11.c"""

    _fields_ = [
        ("mechanism", ctypes.c_ulong),
        ("key_type", ctypes.c_ulong),
        ("pub_count", ctypes.c_ulong),
        ("pub_types", ctypes.c_ulong * 16),
        ("priv_count", ctypes.c_ulong),
        ("priv_types", ctypes.c_ulong * 16),
        ("levels", ctypes.c_ulong),
        ("lms_types", ctypes.c_ulong * 8),
        ("lmots_types", ctypes.c_ulong * 8),
        ("parameter_set", ctypes.c_ulong),
        ("keys_remaining", ctypes.c_ulong),
        ("signatures", ctypes.c_ulong),
    ]


class TestHSSFake(FakeStatefulBase):
    """templates and attributes as seen by the module (fake module)"""

    LMS = [LMS_SHA256_M32_H10, LMS_SHA256_M32_H5]
    LMOTS = [LMOTS_SHA256_N32_W8, LMOTS_SHA256_N32_W4]

    def keypair(self, lms=None, lmots=None, levels=None):
        return self.session.generateKeyPair(
            public_template(),
            private_template(lms or self.LMS, lmots or self.LMOTS, levels),
            PyKCS11.MechanismHSSGENERATEKEYPAIR,
        )

    def test_generate_template(self):
        pub, priv = self.keypair()
        self.assertEqual(pub.value(), FAKE_STATEFUL_PUBLIC_KEY)
        self.assertEqual(priv.value(), FAKE_STATEFUL_PRIVATE_KEY)

        hss = self.last_stateful()
        self.assertEqual(hss.mechanism, PyKCS11.CKM_HSS_KEY_PAIR_GEN)
        self.assertEqual(hss.key_type, PyKCS11.CKK_HSS)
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
            typedV3=True,
        )
        self.assertEqual(key_type, PyKCS11.CKK_HSS)
        # typedV3=True: the HSS numeric attributes read back as int
        for v in (levels, lms, lmots):
            self.assertIsInstance(v, int)
        self.assertEqual(levels, 2)
        # the public key describes the top level tree
        self.assertEqual(lms, LMS_SHA256_M32_H10)
        self.assertEqual(lmots, LMOTS_SHA256_N32_W8)
        self.assertEqual(bytes(value), b"fake stateful public key")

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
            typedV3=True,
        )
        self.assertEqual(levels, 2)
        # the CK_ULONG arrays stay binary data, in the native layout
        self.assertEqual(bytes(lms), ulong_array(self.LMS))
        self.assertEqual(bytes(lmots), ulong_array(self.LMOTS))
        self.assertEqual(from_ulong_array(lms), self.LMS)
        self.assertEqual(from_ulong_array(lmots), self.LMOTS)
        self.assertIsInstance(remaining, int)
        self.assertEqual(remaining, FAKE_STATEFUL_SIGNATURES)

    def test_read_types_match_type_tables(self):
        # by default isNum() means int, isBool() means bool and isBin()
        # means bytes, as in PyKCS11 1.5.21; typedV3=True decodes the
        # PKCS#11 3.x numeric attributes as int
        pub, priv = self.keypair()
        for key, attrs in (
            (
                pub,
                [
                    PyKCS11.CKA_KEY_TYPE,
                    PyKCS11.CKA_HSS_LEVELS,
                    PyKCS11.CKA_HSS_LMS_TYPE,
                    PyKCS11.CKA_HSS_LMOTS_TYPE,
                    PyKCS11.CKA_VALUE,
                ],
            ),
            (
                priv,
                [
                    PyKCS11.CKA_HSS_LEVELS,
                    PyKCS11.CKA_HSS_LMS_TYPES,
                    PyKCS11.CKA_HSS_LMOTS_TYPES,
                    PyKCS11.CKA_HSS_KEYS_REMAINING,
                    PyKCS11.CKA_SENSITIVE,
                ],
            ),
        ):
            for attr, value in zip(attrs, self.session.getAttributeValue(key, attrs)):
                with self.subTest(attr=PyKCS11.CKA[attr]):
                    if self.session.isBool(attr):
                        self.assertIsInstance(value, bool)
                    elif self.session.isNum(attr):
                        self.assertIsInstance(value, int)
                    else:
                        self.assertTrue(self.session.isBin(attr))
                        self.assertIsInstance(value, tuple)
                        self.assertTrue(all(0 <= b <= 255 for b in value))
            typed = self.session.getAttributeValue(key, attrs, typedV3=True)
            for attr, value in zip(attrs, typed):
                with self.subTest(attr=PyKCS11.CKA[attr], typedV3=True):
                    # pylint: disable=protected-access
                    if self.session.isBool(attr) or attr in (
                        PyKCS11._V3_BOOL_ATTRIBUTES
                    ):
                        self.assertIsInstance(value, bool)
                    elif self.session.isNum(attr) or attr in (
                        PyKCS11._V3_NUM_ATTRIBUTES
                    ):
                        self.assertIsInstance(value, int)
                    else:
                        self.assertIsInstance(value, tuple)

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
        return self.session.getAttributeValue(
            priv, [PyKCS11.CKA_HSS_KEYS_REMAINING], typedV3=True
        )[0]

    def test_sign_uses_one_time_keys(self):
        _, priv = self.keypair()
        for left in range(FAKE_STATEFUL_SIGNATURES, 0, -1):
            self.assertEqual(self.keys_remaining(priv), left)
            signature = self.session.sign(priv, b"message", PyKCS11.MechanismHSS)
            self.assertEqual(bytes(signature), b"fake signature")
        self.assertEqual(self.keys_remaining(priv), 0)
        # one one-time key per signature, none for the size query
        self.assertEqual(self.last_stateful().signatures, FAKE_STATEFUL_SIGNATURES)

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
                priv, [PyKCS11.CKA_HSS_KEYS_REMAINING], typedV3=True
            )[0]
            self.assertIsInstance(remaining, int)
            data = b"stateful hash-based signature"
            signature = self.session.sign(priv, data, PyKCS11.MechanismHSS)
            self.assertTrue(
                self.session.verify(pub, data, signature, PyKCS11.MechanismHSS)
            )
            self.assertEqual(
                self.session.getAttributeValue(
                    priv, [PyKCS11.CKA_HSS_KEYS_REMAINING], typedV3=True
                )[0],
                remaining - 1,
            )
        finally:
            self.session.destroyObject(pub)
            self.session.destroyObject(priv)


# XMSS and XMSS^MT: key pair generation mechanism, signature mechanism,
# key type and an RFC 8391 parameter set code
XMSS_FAMILIES = (
    (
        "XMSS",
        PyKCS11.MechanismXMSSGENERATEKEYPAIR,
        PyKCS11.MechanismXMSS,
        PyKCS11.CKK_XMSS,
        XMSS_SHA2_16_256,
    ),
    (
        "XMSSMT",
        PyKCS11.MechanismXMSSMTGENERATEKEYPAIR,
        PyKCS11.MechanismXMSSMT,
        PyKCS11.CKK_XMSSMT,
        XMSSMT_SHA2_40_4_256,
    ),
)


def xmss_public_template(key_type, parameter_set):
    return [
        (PyKCS11.CKA_CLASS, PyKCS11.CKO_PUBLIC_KEY),
        (PyKCS11.CKA_KEY_TYPE, key_type),
        (PyKCS11.CKA_TOKEN, PyKCS11.CK_FALSE),
        (PyKCS11.CKA_VERIFY, PyKCS11.CK_TRUE),
        (PyKCS11.CKA_PARAMETER_SET, parameter_set),
    ]


def xmss_private_template(key_type):
    return [
        (PyKCS11.CKA_CLASS, PyKCS11.CKO_PRIVATE_KEY),
        (PyKCS11.CKA_KEY_TYPE, key_type),
        (PyKCS11.CKA_TOKEN, PyKCS11.CK_FALSE),
        (PyKCS11.CKA_SIGN, PyKCS11.CK_TRUE),
        # spec 6.66.4 and 6.66.5: sensitive and not extractable
        (PyKCS11.CKA_SENSITIVE, PyKCS11.CK_TRUE),
        (PyKCS11.CKA_EXTRACTABLE, PyKCS11.CK_FALSE),
    ]


class TestXMSSEncoding(unittest.TestCase):
    """mechanisms and constants, no PKCS#11 module needed"""

    def test_mechanism_defaults(self):
        for mecha, expected in (
            (PyKCS11.MechanismXMSSGENERATEKEYPAIR, PyKCS11.CKM_XMSS_KEY_PAIR_GEN),
            (PyKCS11.MechanismXMSSMTGENERATEKEYPAIR, PyKCS11.CKM_XMSSMT_KEY_PAIR_GEN),
            (PyKCS11.MechanismXMSS, PyKCS11.CKM_XMSS),
            (PyKCS11.MechanismXMSSMT, PyKCS11.CKM_XMSSMT),
        ):
            with self.subTest(mechanism=PyKCS11.CKM[expected]):
                native = mecha.to_native()
                self.assertEqual(native.mechanism, expected)
                self.assertEqual(native.ulParameterLen, 0)

    def test_constants(self):
        self.assertEqual(PyKCS11.CKK[PyKCS11.CKK_XMSS], "CKK_XMSS")
        self.assertEqual(PyKCS11.CKK[PyKCS11.CKK_XMSSMT], "CKK_XMSSMT")

    def test_parameter_set_is_numeric(self):
        session = PyKCS11.Session(
            PyKCS11.PyKCS11Lib(), PyKCS11.LowLevel.CK_SESSION_HANDLE()
        )
        t = session._template2ckattrlist(  # pylint: disable=protected-access
            [(PyKCS11.CKA_PARAMETER_SET, XMSS_SHA2_10_256)]
        )
        self.assertEqual(bytes(t[0].GetBin()), ulong_array([XMSS_SHA2_10_256]))


class TestXMSSFake(FakeStatefulBase):
    """XMSS and XMSS^MT templates and attributes (fake module)"""

    def keypair(self, generate, key_type, parameter_set):
        return self.session.generateKeyPair(
            xmss_public_template(key_type, parameter_set),
            xmss_private_template(key_type),
            generate,
        )

    def test_generate_template(self):
        for name, generate, _, key_type, parameter_set in XMSS_FAMILIES:
            with self.subTest(family=name):
                pub, priv = self.keypair(generate, key_type, parameter_set)
                self.assertEqual(pub.value(), FAKE_STATEFUL_PUBLIC_KEY)
                self.assertEqual(priv.value(), FAKE_STATEFUL_PRIVATE_KEY)

                state = self.last_stateful()
                self.assertEqual(state.mechanism, generate.to_native().mechanism)
                self.assertEqual(state.key_type, key_type)
                self.assertEqual(
                    list(state.pub_types[: state.pub_count]),
                    [a for a, _ in xmss_public_template(key_type, parameter_set)],
                )
                self.assertEqual(
                    list(state.priv_types[: state.priv_count]),
                    [a for a, _ in xmss_private_template(key_type)],
                )
                # CKA_PARAMETER_SET reached the module as a CK_ULONG: the
                # fake module rejects any other length
                self.assertEqual(state.parameter_set, parameter_set)

    def test_generate_missing_parameter_set(self):
        template = xmss_public_template(PyKCS11.CKK_XMSS, XMSS_SHA2_10_256)[:-1]
        with self.assertRaises(PyKCS11.PyKCS11Error) as cm:
            self.session.generateKeyPair(
                template,
                xmss_private_template(PyKCS11.CKK_XMSS),
                PyKCS11.MechanismXMSSGENERATEKEYPAIR,
            )
        self.assertEqual(cm.exception.value, PyKCS11.CKR_TEMPLATE_INCOMPLETE)

    def test_generate_parameter_set_in_private_template(self):
        # spec 6.66.6: the parameter set comes from the public key template
        template = xmss_public_template(PyKCS11.CKK_XMSS, XMSS_SHA2_10_256)
        with self.assertRaises(PyKCS11.PyKCS11Error) as cm:
            self.session.generateKeyPair(
                template[:-1],
                xmss_private_template(PyKCS11.CKK_XMSS) + template[-1:],
                PyKCS11.MechanismXMSSGENERATEKEYPAIR,
            )
        self.assertEqual(cm.exception.value, PyKCS11.CKR_TEMPLATE_INCOMPLETE)

    def test_attributes(self):
        for name, generate, _, key_type, parameter_set in XMSS_FAMILIES:
            with self.subTest(family=name):
                pub, priv = self.keypair(generate, key_type, parameter_set)
                read_type, read_set, value = self.session.getAttributeValue(
                    pub,
                    [
                        PyKCS11.CKA_KEY_TYPE,
                        PyKCS11.CKA_PARAMETER_SET,
                        PyKCS11.CKA_VALUE,
                    ],
                    typedV3=True,
                )
                self.assertEqual(read_type, key_type)
                # typedV3=True: CKA_PARAMETER_SET reads back as int
                self.assertIsInstance(read_set, int)
                self.assertEqual(read_set, parameter_set)
                self.assertEqual(bytes(value), b"fake stateful public key")

                # the mechanism contributes CKA_PARAMETER_SET to the
                # private key (spec 6.66.6)
                priv_set, sensitive, extractable, priv_value = (
                    self.session.getAttributeValue(
                        priv,
                        [
                            PyKCS11.CKA_PARAMETER_SET,
                            PyKCS11.CKA_SENSITIVE,
                            PyKCS11.CKA_EXTRACTABLE,
                            PyKCS11.CKA_VALUE,
                        ],
                    )
                )
                # binary by default, as in PyKCS11 1.5.21
                self.assertEqual(bytes(priv_set), ulong_array([parameter_set]))
                self.assertIs(sensitive, True)
                self.assertIs(extractable, False)
                self.assertIsNone(priv_value)

    def test_hss_attributes_invalid(self):
        _, priv = self.keypair(
            PyKCS11.MechanismXMSSGENERATEKEYPAIR, PyKCS11.CKK_XMSS, XMSS_SHA2_10_256
        )
        # CKR_ATTRIBUTE_TYPE_INVALID: getAttributeValue_fragmented gives None,
        # and passes typedV3 on
        self.assertEqual(
            self.session.getAttributeValue(
                priv,
                [PyKCS11.CKA_HSS_LEVELS, PyKCS11.CKA_PARAMETER_SET],
                typedV3=True,
            ),
            [None, XMSS_SHA2_10_256],
        )
        self.assertEqual(
            self.session.getAttributeValue(
                priv, [PyKCS11.CKA_HSS_LEVELS, PyKCS11.CKA_PARAMETER_SET]
            ),
            [None, tuple(ulong_array([XMSS_SHA2_10_256]))],
        )

    def test_sign_uses_one_time_keys(self):
        for name, generate, sign, key_type, parameter_set in XMSS_FAMILIES:
            with self.subTest(family=name):
                _, priv = self.keypair(generate, key_type, parameter_set)
                for _ in range(FAKE_STATEFUL_SIGNATURES):
                    signature = self.session.sign(priv, b"message", sign)
                    self.assertEqual(bytes(signature), b"fake signature")
                self.assertEqual(
                    self.last_stateful().signatures, FAKE_STATEFUL_SIGNATURES
                )
                with self.assertRaises(PyKCS11.PyKCS11Error) as cm:
                    self.session.sign(priv, b"message", sign)
                self.assertEqual(cm.exception.value, PyKCS11.CKR_KEY_EXHAUSTED)

    def test_sign_mechanism_reaches_module(self):
        # the fake module checks the signature mechanism against the key
        # type, so a wrong default would show up here
        _, priv = self.keypair(
            PyKCS11.MechanismXMSSMTGENERATEKEYPAIR,
            PyKCS11.CKK_XMSSMT,
            XMSSMT_SHA2_20_2_256,
        )
        for mecha in (PyKCS11.MechanismXMSS, PyKCS11.MechanismHSS):
            with self.subTest(mechanism=PyKCS11.CKM[mecha.to_native().mechanism]):
                with self.assertRaises(PyKCS11.PyKCS11Error) as cm:
                    self.session.sign(priv, b"message", mecha)
                self.assertEqual(cm.exception.value, PyKCS11.CKR_KEY_TYPE_INCONSISTENT)
        self.session.sign(priv, b"message", PyKCS11.MechanismXMSSMT)
        self.assertEqual(self.last_stateful().signatures, 1)


class TestXMSS(unittest.TestCase):
    """XMSS and XMSS^MT on the token (skipped when the token has none)"""

    def setUp(self):
        self.pkcs11 = PyKCS11.PyKCS11Lib()
        self.pkcs11.load()
        self.slot = self.pkcs11.getSlotList(tokenPresent=True)[0]
        self.mechanisms = self.pkcs11.getMechanismList(self.slot)
        if not {"CKM_XMSS_KEY_PAIR_GEN", "CKM_XMSSMT_KEY_PAIR_GEN"} & set(
            self.mechanisms
        ):
            del self.pkcs11
            gc.collect()
            self.skipTest("XMSS and XMSS^MT are not supported by the token")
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
        # the smallest parameter sets: XMSS-SHA2_10_256, XMSSMT-SHA2_20/2_256
        for name, generate, sign, key_type, parameter_set in (
            XMSS_FAMILIES[0][:4] + (XMSS_SHA2_10_256,),
            XMSS_FAMILIES[1][:4] + (XMSSMT_SHA2_20_2_256,),
        ):
            gen_name = PyKCS11.CKM[generate.to_native().mechanism]
            sign_name = PyKCS11.CKM[sign.to_native().mechanism]
            with self.subTest(family=name):
                if gen_name not in self.mechanisms or sign_name not in self.mechanisms:
                    self.skipTest(f"{gen_name} or {sign_name} is not supported")
                pub, priv = self.session.generateKeyPair(
                    xmss_public_template(key_type, parameter_set),
                    xmss_private_template(key_type),
                    generate,
                )
                try:
                    data = b"stateful hash-based signature"
                    signature = self.session.sign(priv, data, sign)
                    self.assertTrue(self.session.verify(pub, data, signature, sign))
                finally:
                    self.session.destroyObject(pub)
                    self.session.destroyObject(priv)
