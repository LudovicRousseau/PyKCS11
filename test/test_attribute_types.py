# pylint: disable=missing-module-docstring
# pylint: disable=missing-class-docstring
# pylint: disable=missing-function-docstring

import ctypes
import gc
import struct
import unittest

from PyKCS11 import PyKCS11

# PKCS#11 3.x attributes that stay binary on purpose: byte arrays, CK_ULONG
# arrays, CK_VERSION and UTF-8 strings (strings may get typed later).
BINARY_ATTRIBUTES = (
    "CKA_UNIQUE_ID",
    "CKA_X2RATCHET_BAG",
    "CKA_X2RATCHET_CKR",
    "CKA_X2RATCHET_CKS",
    "CKA_X2RATCHET_DHP",
    "CKA_X2RATCHET_DHR",
    "CKA_X2RATCHET_DHS",
    "CKA_X2RATCHET_HKR",
    "CKA_X2RATCHET_HKS",
    "CKA_X2RATCHET_NHKR",
    "CKA_X2RATCHET_NHKS",
    "CKA_X2RATCHET_RK",
    "CKA_HSS_LMS_TYPES",
    "CKA_HSS_LMOTS_TYPES",
    "CKA_VALIDATION_VERSION",
    "CKA_VALIDATION_MODULE_ID",
    "CKA_VALIDATION_COUNTRY",
    "CKA_VALIDATION_CERTIFICATE_IDENTIFIER",
    "CKA_VALIDATION_CERTIFICATE_URI",
    "CKA_VALIDATION_VENDOR_URI",
    "CKA_VALIDATION_PROFILE",
    "CKA_HASH_OF_CERTIFICATE",
    "CKA_PUBLIC_CRC64_VALUE",
    "CKA_SEED",
    "CKA_ALLOWED_MECHANISMS",
)


def ck_ulong(value):
    return struct.pack("=L" if ctypes.sizeof(ctypes.c_ulong) == 4 else "=Q", value)


class CK_ATTRIBUTE(ctypes.Structure):  # pylint: disable=too-few-public-methods
    _fields_ = [
        ("type", ctypes.c_ulong),
        ("pValue", ctypes.c_void_p),
        ("ulValueLen", ctypes.c_ulong),
    ]


def v3_attribute_names():
    """CKA_ names added by PKCS#11 3.0 and 3.2"""
    names = []
    for name, value in vars(PyKCS11.LowLevel).items():
        if not name.startswith("CKA_") or name.endswith("_VENDOR_DEFINED"):
            continue
        if (value & 0xFFFF) >= 0x600 or name in (
            "CKA_UNIQUE_ID",
            "CKA_DERIVE_TEMPLATE",
        ):
            names.append(name)
    return names


class TestAttributeTypes(unittest.TestCase):
    """attribute type tables, no PKCS#11 module needed"""

    def setUp(self):
        # a Session object only to reach the type tables and the encoder
        self.session = PyKCS11.Session(
            PyKCS11.PyKCS11Lib(), PyKCS11.LowLevel.CK_SESSION_HANDLE()
        )

    def kinds(self, value):
        s = self.session
        return [
            kind
            for kind, check in (
                ("num", s.isNum),
                ("bool", s.isBool),
                ("string", s.isString),
                ("list", s.isAttributeList),
            )
            if check(value)
        ]

    def test_v3_attributes_classified(self):
        # every PyKCS11 3.x attribute has exactly one type in the encoding
        # tables, or is listed as binary on purpose
        # pylint: disable=protected-access
        tables = (
            ("num", PyKCS11._V3_NUM_ATTRIBUTES),
            ("bool", PyKCS11._V3_BOOL_ATTRIBUTES),
            ("list", PyKCS11._V3_ATTRIBUTE_LIST_ATTRIBUTES),
        )
        problems = []
        for name in v3_attribute_names():
            value = getattr(PyKCS11.LowLevel, name)
            kinds = [kind for kind, table in tables if value in table]
            if name in BINARY_ATTRIBUTES:
                if kinds:
                    problems.append(f"{name} is listed as binary but typed {kinds}")
            elif len(kinds) != 1:
                problems.append(f"{name} has types {kinds}")
        self.assertEqual(problems, [])

    def test_v3_attributes_binary_for_type_queries(self):
        # isNum()/isBool()/isString()/isAttributeList() answer as in
        # PyKCS11 1.5.21: every PyKCS11 3.x attribute is binary
        problems = []
        for name in v3_attribute_names():
            kinds = self.kinds(getattr(PyKCS11.LowLevel, name))
            if kinds:
                problems.append(f"{name} is typed {kinds}")
        self.assertEqual(problems, [])
        for name in v3_attribute_names():
            self.assertTrue(self.session.isBin(getattr(PyKCS11.LowLevel, name)), name)

    def test_python_and_cpp_tables_agree(self):
        problems = []
        attr = PyKCS11.LowLevel.CK_ATTRIBUTE_SMART()
        for name, value in vars(PyKCS11.LowLevel).items():
            if not name.startswith("CKA_"):
                continue
            attr.SetType(value)
            for python, cpp in (
                (self.session.isNum, attr.IsNum),
                (self.session.isBool, attr.IsBool),
                (self.session.isString, attr.IsString),
            ):
                if python(value) != cpp():
                    problems.append(f"{name}: {python.__name__} differs")
            if self.session.isAttributeList(value) != attr.IsAttributeList():
                problems.append(f"{name}: isAttributeList differs")
        self.assertEqual(problems, [])

    def encode(self, template):
        return self.session._template2ckattrlist(  # pylint: disable=protected-access
            template
        )

    def test_encode_num(self):
        t = self.encode([(PyKCS11.CKA_PARAMETER_SET, PyKCS11.CKP_ML_DSA_65)])
        self.assertEqual(bytes(t[0].GetBin()), ck_ulong(PyKCS11.CKP_ML_DSA_65))

    def test_decode(self):
        # pylint: disable=protected-access
        decode = PyKCS11._decodeV3
        packed = PyKCS11.ckbytelist(ck_ulong(PyKCS11.CKP_ML_DSA_65))
        self.assertEqual(
            decode(PyKCS11.CKA_PARAMETER_SET, packed), PyKCS11.CKP_ML_DSA_65
        )
        self.assertIs(decode(PyKCS11.CKA_ENCAPSULATE, (1,)), True)
        self.assertIs(decode(PyKCS11.CKA_ENCAPSULATE, (0,)), False)
        # wrong size: 0 and False, as GetNum() and GetBool() do
        self.assertEqual(decode(PyKCS11.CKA_PARAMETER_SET, (1, 2, 3)), 0)
        self.assertIs(decode(PyKCS11.CKA_ENCAPSULATE, (1, 0)), False)
        # other attributes are returned unchanged
        self.assertEqual(decode(PyKCS11.CKA_HSS_LMS_TYPES, (5,)), (5,))

    def test_encode_num_legacy_bytes(self):
        # the only form that worked before CKA_PARAMETER_SET was typed
        packed = ck_ulong(PyKCS11.CKP_ML_DSA_65)
        for value in (packed, PyKCS11.ckbytelist(packed), tuple(packed), list(packed)):
            t = self.encode([(PyKCS11.CKA_PARAMETER_SET, value)])
            self.assertEqual(bytes(t[0].GetBin()), packed, type(value))

    def test_encode_bool(self):
        for value, expected in (
            (PyKCS11.CK_TRUE, b"\x01"),
            (True, b"\x01"),
            (PyKCS11.CK_FALSE, b"\x00"),
            (b"\x01", b"\x01"),
        ):
            t = self.encode([(PyKCS11.CKA_ENCAPSULATE, value)])
            self.assertEqual(bytes(t[0].GetBin()), expected, value)

    def test_encode_attribute_list(self):
        template = [
            (PyKCS11.CKA_CLASS, PyKCS11.CKO_SECRET_KEY),
            (PyKCS11.CKA_KEY_TYPE, PyKCS11.CKK_GENERIC_SECRET),
        ]
        t = self.encode([(PyKCS11.CKA_ENCAPSULATE_TEMPLATE, template)])
        # encoded as an array of 2 CK_ATTRIBUTE structures
        self.assertEqual(t[0].GetLen(), 2 * ctypes.sizeof(CK_ATTRIBUTE))

    def test_encode_attribute_list_legacy_bytes(self):
        t = self.encode([(PyKCS11.CKA_ENCAPSULATE_TEMPLATE, b"\x01\x02")])
        self.assertEqual(bytes(t[0].GetBin()), b"\x01\x02")

    def test_existing_attributes_unchanged(self):
        t = self.encode(
            [
                (PyKCS11.CKA_CLASS, PyKCS11.CKO_PUBLIC_KEY),
                (PyKCS11.CKA_TOKEN, PyKCS11.CK_TRUE),
                (PyKCS11.CKA_LABEL, "label"),
                (PyKCS11.CKA_ID, b"\x01\x02"),
            ]
        )
        self.assertEqual(t[0].GetNum(), PyKCS11.CKO_PUBLIC_KEY)
        self.assertEqual(bytes(t[1].GetBin()), b"\x01")
        self.assertEqual(bytes(t[2].GetBin()), b"label")
        self.assertEqual(bytes(t[3].GetBin()), b"\x01\x02")


class TestAttributeTypesToken(unittest.TestCase):
    """PKCS#11 3.x attributes on the token (PQC module only)"""

    def setUp(self):
        self.pkcs11 = PyKCS11.PyKCS11Lib()
        self.pkcs11.load()
        self.slot = self.pkcs11.getSlotList(tokenPresent=True)[0]
        mechanisms = self.pkcs11.getMechanismList(self.slot)
        for m in ("CKM_ML_DSA_KEY_PAIR_GEN", "CKM_ML_KEM_KEY_PAIR_GEN"):
            if m not in mechanisms:
                # tearDown() is not called when setUp() skips: unload here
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

    def keypair(self, key_type, mechanism, param_set, pub=(), prv=()):
        pub_template = [
            (PyKCS11.CKA_CLASS, PyKCS11.CKO_PUBLIC_KEY),
            (PyKCS11.CKA_KEY_TYPE, key_type),
            (PyKCS11.CKA_TOKEN, PyKCS11.CK_FALSE),
            (PyKCS11.CKA_PARAMETER_SET, param_set),
            *pub,
        ]
        prv_template = [
            (PyKCS11.CKA_CLASS, PyKCS11.CKO_PRIVATE_KEY),
            (PyKCS11.CKA_KEY_TYPE, key_type),
            (PyKCS11.CKA_TOKEN, PyKCS11.CK_FALSE),
            *prv,
        ]
        return self.session.generateKeyPair(
            pub_template, prv_template, PyKCS11.Mechanism(mechanism, None)
        )

    def test_parameter_set_as_int(self):
        pub, _ = self.keypair(
            PyKCS11.CKK_ML_DSA,
            PyKCS11.CKM_ML_DSA_KEY_PAIR_GEN,
            PyKCS11.CKP_ML_DSA_65,
            pub=[(PyKCS11.CKA_VERIFY, PyKCS11.CK_TRUE)],
            prv=[(PyKCS11.CKA_SIGN, PyKCS11.CK_TRUE)],
        )
        value = self.session.getAttributeValue(
            pub, [PyKCS11.CKA_PARAMETER_SET], typedV3=True
        )
        self.assertEqual(value, [PyKCS11.CKP_ML_DSA_65])
        # binary by default, as in PyKCS11 1.5.21, and with allAsBinary
        for raw in (
            self.session.getAttributeValue(pub, [PyKCS11.CKA_PARAMETER_SET]),
            self.session.getAttributeValue(
                pub, [PyKCS11.CKA_PARAMETER_SET], allAsBinary=True
            ),
            self.session.getAttributeValue(
                pub, [PyKCS11.CKA_PARAMETER_SET], allAsBinary=True, typedV3=True
            ),
        ):
            self.assertEqual(bytes(raw[0]), ck_ulong(PyKCS11.CKP_ML_DSA_65))

    def test_parameter_set_as_packed_bytes(self):
        # the form used before CKA_PARAMETER_SET was typed still works
        pub, _ = self.keypair(
            PyKCS11.CKK_ML_DSA,
            PyKCS11.CKM_ML_DSA_KEY_PAIR_GEN,
            ck_ulong(PyKCS11.CKP_ML_DSA_44),
            pub=[(PyKCS11.CKA_VERIFY, PyKCS11.CK_TRUE)],
            prv=[(PyKCS11.CKA_SIGN, PyKCS11.CK_TRUE)],
        )
        value = self.session.getAttributeValue(pub, [PyKCS11.CKA_PARAMETER_SET])
        self.assertEqual(bytes(value[0]), ck_ulong(PyKCS11.CKP_ML_DSA_44))

    def test_encapsulate_decapsulate_bool(self):
        pub, prv = self.keypair(
            PyKCS11.CKK_ML_KEM,
            PyKCS11.CKM_ML_KEM_KEY_PAIR_GEN,
            PyKCS11.CKP_ML_KEM_768,
            pub=[(PyKCS11.CKA_ENCAPSULATE, PyKCS11.CK_TRUE)],
            prv=[(PyKCS11.CKA_DECAPSULATE, PyKCS11.CK_TRUE)],
        )
        self.assertEqual(
            self.session.getAttributeValue(
                pub, [PyKCS11.CKA_ENCAPSULATE, PyKCS11.CKA_PARAMETER_SET], typedV3=True
            ),
            [True, PyKCS11.CKP_ML_KEM_768],
        )
        self.assertEqual(
            self.session.getAttributeValue(
                prv, [PyKCS11.CKA_DECAPSULATE], typedV3=True
            ),
            [True],
        )
        # binary by default, as in PyKCS11 1.5.21
        self.assertEqual(
            self.session.getAttributeValue(prv, [PyKCS11.CKA_DECAPSULATE]), [(1,)]
        )

    def test_encapsulate_template_accepted(self):
        template = [
            (PyKCS11.CKA_CLASS, PyKCS11.CKO_SECRET_KEY),
            (PyKCS11.CKA_KEY_TYPE, PyKCS11.CKK_GENERIC_SECRET),
        ]
        try:
            self.keypair(
                PyKCS11.CKK_ML_KEM,
                PyKCS11.CKM_ML_KEM_KEY_PAIR_GEN,
                PyKCS11.CKP_ML_KEM_768,
                pub=[(PyKCS11.CKA_ENCAPSULATE_TEMPLATE, template)],
            )
        except PyKCS11.PyKCS11Error as e:
            if e.value in (
                PyKCS11.CKR_ATTRIBUTE_TYPE_INVALID,
                PyKCS11.CKR_TEMPLATE_INCONSISTENT,
            ):
                self.skipTest(f"the token does not accept the attribute: {e}")
            raise


if __name__ == "__main__":
    unittest.main()
