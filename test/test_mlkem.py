# pylint: disable=missing-module-docstring
# pylint: disable=missing-class-docstring
# pylint: disable=missing-function-docstring

import ctypes
import gc
import unittest

from PyKCS11 import PyKCS11

from .fake_pkcs11.build import build_fake_module

try:
    from cryptography.hazmat.primitives.asymmetric import mlkem
except ImportError:  # pragma: no cover - optional test dependency
    mlkem = None

# parameter set, ciphertext length, cryptography public key class (no
# ML-KEM-512 in cryptography 51)
PARAMETER_SETS = (
    (PyKCS11.CKP_ML_KEM_512, 768, None),
    (PyKCS11.CKP_ML_KEM_768, 1088, "MLKEM768PublicKey"),
    (PyKCS11.CKP_ML_KEM_1024, 1568, "MLKEM1024PublicKey"),
)

SECRET_TEMPLATE = [
    (PyKCS11.CKA_CLASS, PyKCS11.CKO_SECRET_KEY),
    (PyKCS11.CKA_KEY_TYPE, PyKCS11.CKK_GENERIC_SECRET),
    (PyKCS11.CKA_TOKEN, PyKCS11.CK_FALSE),
    (PyKCS11.CKA_SENSITIVE, PyKCS11.CK_FALSE),
    (PyKCS11.CKA_EXTRACTABLE, PyKCS11.CK_TRUE),
    (PyKCS11.CKA_VALUE_LEN, 32),
]

FAKE_ENCAPSULATED_KEY = 0x101
FAKE_DECAPSULATED_KEY = 0x102


def handle(value):
    h = PyKCS11.LowLevel.CK_OBJECT_HANDLE()
    h.assign(value)
    return h


class TestKEMMechanisms(unittest.TestCase):
    """mechanism objects, no PKCS#11 module needed"""

    def test_defaults(self):
        native = PyKCS11.MechanismMLKEM.to_native()
        self.assertEqual(native.mechanism, PyKCS11.CKM_ML_KEM)
        self.assertEqual(native.ulParameterLen, 0)
        native = PyKCS11.MechanismMLKEMGENERATEKEYPAIR.to_native()
        self.assertEqual(native.mechanism, PyKCS11.CKM_ML_KEM_KEY_PAIR_GEN)
        self.assertEqual(native.ulParameterLen, 0)


class FakeKEMBase(unittest.TestCase):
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


class TestKEMFake(FakeKEMBase):
    """arguments as received by the module, checked with the fake module"""

    def last_kem(self):
        mechanism = ctypes.c_ulong()
        key = ctypes.c_ulong()
        attr_count = ctypes.c_ulong()
        attr_types = (ctypes.c_ulong * 8)()
        ciphertext = (ctypes.c_ubyte * 64)()
        ciphertext_len = ctypes.c_ulong()
        size_queries = ctypes.c_ulong()
        self.dll.fake_pkcs11_last_kem(
            ctypes.byref(mechanism),
            ctypes.byref(key),
            ctypes.byref(attr_count),
            attr_types,
            ciphertext,
            ctypes.byref(ciphertext_len),
            ctypes.byref(size_queries),
        )
        return {
            "mechanism": mechanism.value,
            "key": key.value,
            "attr_types": list(attr_types[: attr_count.value]),
            "ciphertext": bytes(ciphertext[: ciphertext_len.value]),
            "size_queries": size_queries.value,
        }

    def test_encapsulate(self):
        before = self.last_kem()["size_queries"]
        ciphertext, key = self.session.encapsulateKey(handle(7), SECRET_TEMPLATE)
        self.assertIsInstance(ciphertext, PyKCS11.ckbytelist)
        self.assertEqual(bytes(ciphertext), b"fake ciphertext")
        self.assertEqual(key.value(), FAKE_ENCAPSULATED_KEY)

        last = self.last_kem()
        self.assertEqual(last["mechanism"], PyKCS11.CKM_ML_KEM)
        self.assertEqual(last["key"], 7)
        self.assertEqual(last["attr_types"], [attr for attr, _ in SECRET_TEMPLATE])
        # one call with no buffer to get the ciphertext size, as for sign()
        self.assertEqual(last["size_queries"], before + 1)

    def test_decapsulate(self):
        key = self.session.decapsulateKey(
            handle(8), b"some ciphertext", SECRET_TEMPLATE[:2]
        )
        self.assertEqual(key.value(), FAKE_DECAPSULATED_KEY)

        last = self.last_kem()
        self.assertEqual(last["mechanism"], PyKCS11.CKM_ML_KEM)
        self.assertEqual(last["key"], 8)
        self.assertEqual(last["attr_types"], [PyKCS11.CKA_CLASS, PyKCS11.CKA_KEY_TYPE])
        self.assertEqual(last["ciphertext"], b"some ciphertext")

    def test_other_mechanism(self):
        mecha = PyKCS11.Mechanism(PyKCS11.CKM_VENDOR_DEFINED + 1, None)
        self.session.encapsulateKey(handle(7), SECRET_TEMPLATE, mecha)
        self.assertEqual(self.last_kem()["mechanism"], PyKCS11.CKM_VENDOR_DEFINED + 1)
        self.session.decapsulateKey(handle(8), b"c", SECRET_TEMPLATE, mecha)
        self.assertEqual(self.last_kem()["mechanism"], PyKCS11.CKM_VENDOR_DEFINED + 1)

    def test_empty_ciphertext(self):
        with self.assertRaises(PyKCS11.PyKCS11Error) as cm:
            self.session.decapsulateKey(handle(8), b"", SECRET_TEMPLATE)
        self.assertEqual(cm.exception.value, PyKCS11.CKR_ARGUMENTS_BAD)

    def test_uses_32_list(self):
        self.dll.fake_pkcs11_reset_counters()
        self.session.encapsulateKey(handle(7), SECRET_TEMPLATE)
        self.session.decapsulateKey(handle(8), b"c", SECRET_TEMPLATE)
        # two encapsulate calls (size, then data) and one decapsulate call
        self.assertEqual(self.counters(), (0, 3))


class TestKEMFakeOnly240(FakeKEMBase):
    """module without C_GetInterface (PKCS#11 2.40 only)"""

    variant = "only_240"

    def test_not_supported(self):
        self.dll.fake_pkcs11_reset_counters()
        with self.assertRaises(PyKCS11.PyKCS11Error) as cm:
            self.session.encapsulateKey(handle(7), SECRET_TEMPLATE)
        self.assertEqual(cm.exception.value, PyKCS11.CKR_FUNCTION_NOT_SUPPORTED)
        with self.assertRaises(PyKCS11.PyKCS11Error) as cm:
            self.session.decapsulateKey(handle(8), b"c", SECRET_TEMPLATE)
        self.assertEqual(cm.exception.value, PyKCS11.CKR_FUNCTION_NOT_SUPPORTED)
        # the module was not called
        self.assertEqual(self.counters(), (0, 0))


class TestMLKEM(unittest.TestCase):
    """ML-KEM on the token"""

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

    def require_mlkem(self):
        mechanisms = self.pkcs11.getMechanismList(self.slot)
        for m in ("CKM_ML_KEM_KEY_PAIR_GEN", "CKM_ML_KEM"):
            if m not in mechanisms:
                self.skipTest(f"{m} is not supported by the token")
        if self.pkcs11.getInterfaceVersion() is None:
            self.skipTest("the module offers no PKCS#11 3.x interface")

    def keypair(self, param_set):
        return self.session.generateKeyPair(
            [
                (PyKCS11.CKA_CLASS, PyKCS11.CKO_PUBLIC_KEY),
                (PyKCS11.CKA_KEY_TYPE, PyKCS11.CKK_ML_KEM),
                (PyKCS11.CKA_TOKEN, PyKCS11.CK_FALSE),
                (PyKCS11.CKA_ENCAPSULATE, PyKCS11.CK_TRUE),
                (PyKCS11.CKA_PARAMETER_SET, param_set),
            ],
            [
                (PyKCS11.CKA_CLASS, PyKCS11.CKO_PRIVATE_KEY),
                (PyKCS11.CKA_KEY_TYPE, PyKCS11.CKK_ML_KEM),
                (PyKCS11.CKA_TOKEN, PyKCS11.CK_FALSE),
                (PyKCS11.CKA_DECAPSULATE, PyKCS11.CK_TRUE),
            ],
            PyKCS11.MechanismMLKEMGENERATEKEYPAIR,
        )

    def value(self, key):
        return bytes(self.session.getAttributeValue(key, [PyKCS11.CKA_VALUE])[0])

    def test_not_supported_without_interface(self):
        if self.pkcs11.getInterfaceVersion() is not None:
            self.skipTest("the module offers a PKCS#11 3.x interface")
        with self.assertRaises(PyKCS11.PyKCS11Error) as cm:
            self.session.encapsulateKey(handle(1), SECRET_TEMPLATE)
        self.assertEqual(cm.exception.value, PyKCS11.CKR_FUNCTION_NOT_SUPPORTED)
        with self.assertRaises(PyKCS11.PyKCS11Error) as cm:
            self.session.decapsulateKey(handle(1), b"c", SECRET_TEMPLATE)
        self.assertEqual(cm.exception.value, PyKCS11.CKR_FUNCTION_NOT_SUPPORTED)

    def test_encapsulate_decapsulate(self):
        self.require_mlkem()
        for param_set, length, _ in PARAMETER_SETS:
            with self.subTest(param_set=param_set):
                pub, prv = self.keypair(param_set)
                ciphertext, key1 = self.session.encapsulateKey(pub, SECRET_TEMPLATE)
                self.assertEqual(len(ciphertext), length)
                key2 = self.session.decapsulateKey(prv, ciphertext, SECRET_TEMPLATE)
                secret = self.value(key1)
                self.assertEqual(len(secret), 32)
                self.assertEqual(self.value(key2), secret)

    def test_implicit_rejection(self):
        self.require_mlkem()
        pub, _ = self.keypair(PyKCS11.CKP_ML_KEM_768)
        _, other_prv = self.keypair(PyKCS11.CKP_ML_KEM_768)
        ciphertext, key1 = self.session.encapsulateKey(pub, SECRET_TEMPLATE)
        # no error, but another secret
        key2 = self.session.decapsulateKey(other_prv, ciphertext, SECRET_TEMPLATE)
        self.assertNotEqual(self.value(key2), self.value(key1))

    def test_template(self):
        self.require_mlkem()
        pub, prv = self.keypair(PyKCS11.CKP_ML_KEM_768)
        template = [
            (PyKCS11.CKA_CLASS, PyKCS11.CKO_SECRET_KEY),
            (PyKCS11.CKA_KEY_TYPE, PyKCS11.CKK_AES),
            (PyKCS11.CKA_TOKEN, PyKCS11.CK_FALSE),
            (PyKCS11.CKA_SENSITIVE, PyKCS11.CK_FALSE),
            (PyKCS11.CKA_EXTRACTABLE, PyKCS11.CK_TRUE),
            (PyKCS11.CKA_VALUE_LEN, 16),
            (PyKCS11.CKA_LABEL, "ML-KEM secret"),
        ]
        ciphertext, key1 = self.session.encapsulateKey(pub, template)
        key2 = self.session.decapsulateKey(prv, ciphertext, template)
        for key in (key1, key2):
            key_type, value_len, label = self.session.getAttributeValue(
                key, [PyKCS11.CKA_KEY_TYPE, PyKCS11.CKA_VALUE_LEN, PyKCS11.CKA_LABEL]
            )
            self.assertEqual(key_type, PyKCS11.CKK_AES)
            self.assertEqual(value_len, 16)
            self.assertEqual(label, "ML-KEM secret")
        self.assertEqual(len(self.value(key1)), 16)
        self.assertEqual(self.value(key2), self.value(key1))

    def test_cryptography_encapsulate(self):
        # encapsulate with an independent implementation, decapsulate on the
        # token
        self.require_mlkem()
        if mlkem is None:
            self.skipTest("cryptography with ML-KEM is not installed")
        for param_set, _, class_name in PARAMETER_SETS:
            if class_name is None:
                continue
            with self.subTest(param_set=param_set):
                pub, prv = self.keypair(param_set)
                public_key = getattr(mlkem, class_name).from_public_bytes(
                    self.value(pub)
                )
                secret, ciphertext = public_key.encapsulate()
                key = self.session.decapsulateKey(prv, ciphertext, SECRET_TEMPLATE)
                self.assertEqual(self.value(key), secret)


if __name__ == "__main__":
    unittest.main()
