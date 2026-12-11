# pylint: disable=missing-module-docstring
# pylint: disable=missing-class-docstring
# pylint: disable=missing-function-docstring

import ctypes
import unittest

from PyKCS11 import PyKCS11

from .cases import FakeModuleTestCase, TokenTestCase, handle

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


class TestKEMMechanisms(unittest.TestCase):
    """mechanism objects, no PKCS#11 module needed"""

    def test_defaults(self):
        native = PyKCS11.MechanismMLKEM.to_native()
        self.assertEqual(native.mechanism, PyKCS11.CKM_ML_KEM)
        self.assertEqual(native.ulParameterLen, 0)
        native = PyKCS11.MechanismMLKEMGENERATEKEYPAIR.to_native()
        self.assertEqual(native.mechanism, PyKCS11.CKM_ML_KEM_KEY_PAIR_GEN)
        self.assertEqual(native.ulParameterLen, 0)


class TestKEMFake(FakeModuleTestCase):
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


class TestKEMFakeOnly240(FakeModuleTestCase):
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


class TestMLKEM(TokenTestCase):
    """ML-KEM on the token"""

    def require_mlkem(self):
        self.require_mechanisms("CKM_ML_KEM_KEY_PAIR_GEN", "CKM_ML_KEM")
        if self.pkcs11.getInterfaceVersion() is None:
            self.skipTest("the module offers no PKCS#11 3.x interface")

    def keypair(self, param_set):
        return self.pqc_keypair(
            PyKCS11.CKK_ML_KEM,
            param_set,
            PyKCS11.MechanismMLKEMGENERATEKEYPAIR,
            pub=[(PyKCS11.CKA_ENCAPSULATE, PyKCS11.CK_TRUE)],
            prv=[(PyKCS11.CKA_DECAPSULATE, PyKCS11.CK_TRUE)],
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
