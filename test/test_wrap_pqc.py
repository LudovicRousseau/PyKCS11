# pylint: disable=missing-module-docstring
# pylint: disable=missing-class-docstring
# pylint: disable=missing-function-docstring

import gc
import unittest

from PyKCS11 import PyKCS11

DATA = b"PyKCS11 PQC key wrap test"

WRAP_MECHANISM = PyKCS11.Mechanism(PyKCS11.CKM_AES_KEY_WRAP_PAD, None)

SECRET_TEMPLATE = [
    (PyKCS11.CKA_CLASS, PyKCS11.CKO_SECRET_KEY),
    (PyKCS11.CKA_KEY_TYPE, PyKCS11.CKK_GENERIC_SECRET),
    (PyKCS11.CKA_TOKEN, PyKCS11.CK_FALSE),
    (PyKCS11.CKA_SENSITIVE, PyKCS11.CK_FALSE),
    (PyKCS11.CKA_EXTRACTABLE, PyKCS11.CK_TRUE),
    (PyKCS11.CKA_VALUE_LEN, 32),
]


class TestWrapPQC(unittest.TestCase):
    """wrap and unwrap PQC private keys with the 2.40 C_WrapKey/C_UnwrapKey"""

    def setUp(self):
        self.pkcs11 = PyKCS11.PyKCS11Lib()
        self.pkcs11.load()
        self.slot = self.pkcs11.getSlotList(tokenPresent=True)[0]
        self.mechanisms = self.pkcs11.getMechanismList(self.slot)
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

    def require(self, *mechanisms):
        for m in ("CKM_AES_KEY_GEN", "CKM_AES_KEY_WRAP_PAD") + mechanisms:
            if m not in self.mechanisms:
                self.skipTest(f"{m} is not supported by the token")

    def kek(self):
        return self.session.generateKey(
            [
                (PyKCS11.CKA_CLASS, PyKCS11.CKO_SECRET_KEY),
                (PyKCS11.CKA_KEY_TYPE, PyKCS11.CKK_AES),
                (PyKCS11.CKA_VALUE_LEN, 32),
                (PyKCS11.CKA_TOKEN, PyKCS11.CK_FALSE),
                (PyKCS11.CKA_WRAP, PyKCS11.CK_TRUE),
                (PyKCS11.CKA_UNWRAP, PyKCS11.CK_TRUE),
            ]
        )

    def keypair(
        self, key_type, param_set, mecha, pub_usage, prv_usage, extractable=True
    ):
        return self.session.generateKeyPair(
            [
                (PyKCS11.CKA_CLASS, PyKCS11.CKO_PUBLIC_KEY),
                (PyKCS11.CKA_KEY_TYPE, key_type),
                (PyKCS11.CKA_TOKEN, PyKCS11.CK_FALSE),
                (pub_usage, PyKCS11.CK_TRUE),
                (PyKCS11.CKA_PARAMETER_SET, param_set),
            ],
            [
                (PyKCS11.CKA_CLASS, PyKCS11.CKO_PRIVATE_KEY),
                (PyKCS11.CKA_KEY_TYPE, key_type),
                (PyKCS11.CKA_TOKEN, PyKCS11.CK_FALSE),
                (PyKCS11.CKA_SENSITIVE, PyKCS11.CK_TRUE),
                (
                    PyKCS11.CKA_EXTRACTABLE,
                    PyKCS11.CK_TRUE if extractable else PyKCS11.CK_FALSE,
                ),
                (prv_usage, PyKCS11.CK_TRUE),
            ],
            mecha,
        )

    def wrap_unwrap(self, prv, key_type, usage):
        """wrap prv, unwrap it as a new sensitive private key"""
        param_set = self.session.getAttributeValue(prv, [PyKCS11.CKA_PARAMETER_SET])[0]
        kek = self.kek()
        wrapped = self.session.wrapKey(kek, prv, WRAP_MECHANISM)
        self.assertGreater(len(wrapped), 0)
        unwrapped = self.session.unwrapKey(
            kek,
            wrapped,
            [
                (PyKCS11.CKA_CLASS, PyKCS11.CKO_PRIVATE_KEY),
                (PyKCS11.CKA_KEY_TYPE, key_type),
                (PyKCS11.CKA_TOKEN, PyKCS11.CK_FALSE),
                (PyKCS11.CKA_SENSITIVE, PyKCS11.CK_TRUE),
                (usage, PyKCS11.CK_TRUE),
            ],
            WRAP_MECHANISM,
        )
        self.assertEqual(
            self.session.getAttributeValue(unwrapped, [PyKCS11.CKA_KEY_TYPE])[0],
            key_type,
        )
        # the parameter set comes from the wrapped key, not from the template
        self.assertEqual(
            self.session.getAttributeValue(unwrapped, [PyKCS11.CKA_PARAMETER_SET])[0],
            param_set,
        )
        return unwrapped

    def check_signature_key(self, key_type, param_sets, keygen, sign_mecha):
        # deterministic signing gives the same signature with the same key
        deterministic = PyKCS11.Mechanism(sign_mecha, None)
        if sign_mecha == PyKCS11.CKM_ML_DSA:
            deterministic = PyKCS11.ML_DSA_Mechanism(
                hedgeVariant=PyKCS11.CKH_DETERMINISTIC_REQUIRED
            )
        elif sign_mecha == PyKCS11.CKM_SLH_DSA:
            deterministic = PyKCS11.SLH_DSA_Mechanism(
                hedgeVariant=PyKCS11.CKH_DETERMINISTIC_REQUIRED
            )
        for param_set in param_sets:
            with self.subTest(param_set=param_set):
                pub, prv = self.keypair(
                    key_type,
                    param_set,
                    keygen,
                    PyKCS11.CKA_VERIFY,
                    PyKCS11.CKA_SIGN,
                )
                unwrapped = self.wrap_unwrap(prv, key_type, PyKCS11.CKA_SIGN)
                signature = self.session.sign(unwrapped, DATA, deterministic)
                self.assertTrue(
                    self.session.verify(pub, DATA, signature, deterministic)
                )
                self.assertEqual(
                    bytes(signature),
                    bytes(self.session.sign(prv, DATA, deterministic)),
                )

    def test_ml_dsa(self):
        self.require("CKM_ML_DSA_KEY_PAIR_GEN", "CKM_ML_DSA")
        self.check_signature_key(
            PyKCS11.CKK_ML_DSA,
            (PyKCS11.CKP_ML_DSA_44, PyKCS11.CKP_ML_DSA_65, PyKCS11.CKP_ML_DSA_87),
            PyKCS11.MechanismMLDSAGENERATEKEYPAIR,
            PyKCS11.CKM_ML_DSA,
        )

    def test_slh_dsa(self):
        self.require("CKM_SLH_DSA_KEY_PAIR_GEN", "CKM_SLH_DSA")
        self.check_signature_key(
            PyKCS11.CKK_SLH_DSA,
            (PyKCS11.CKP_SLH_DSA_SHA2_128F, PyKCS11.CKP_SLH_DSA_SHAKE_128F),
            PyKCS11.MechanismSLHDSAGENERATEKEYPAIR,
            PyKCS11.CKM_SLH_DSA,
        )

    def test_ml_kem(self):
        self.require("CKM_ML_KEM_KEY_PAIR_GEN", "CKM_ML_KEM")
        if self.pkcs11.getInterfaceVersion() is None:
            self.skipTest("the module offers no PKCS#11 3.x interface")
        for param_set in (
            PyKCS11.CKP_ML_KEM_512,
            PyKCS11.CKP_ML_KEM_768,
            PyKCS11.CKP_ML_KEM_1024,
        ):
            with self.subTest(param_set=param_set):
                pub, prv = self.keypair(
                    PyKCS11.CKK_ML_KEM,
                    param_set,
                    PyKCS11.MechanismMLKEMGENERATEKEYPAIR,
                    PyKCS11.CKA_ENCAPSULATE,
                    PyKCS11.CKA_DECAPSULATE,
                )
                unwrapped = self.wrap_unwrap(
                    prv, PyKCS11.CKK_ML_KEM, PyKCS11.CKA_DECAPSULATE
                )
                ciphertext, key1 = self.session.encapsulateKey(pub, SECRET_TEMPLATE)
                key2 = self.session.decapsulateKey(
                    unwrapped, ciphertext, SECRET_TEMPLATE
                )
                value1, value2 = (
                    bytes(self.session.getAttributeValue(k, [PyKCS11.CKA_VALUE])[0])
                    for k in (key1, key2)
                )
                self.assertEqual(value2, value1)

    def test_not_extractable(self):
        self.require("CKM_ML_DSA_KEY_PAIR_GEN")
        _, prv = self.keypair(
            PyKCS11.CKK_ML_DSA,
            PyKCS11.CKP_ML_DSA_44,
            PyKCS11.MechanismMLDSAGENERATEKEYPAIR,
            PyKCS11.CKA_VERIFY,
            PyKCS11.CKA_SIGN,
            extractable=False,
        )
        with self.assertRaises(PyKCS11.PyKCS11Error) as cm:
            self.session.wrapKey(self.kek(), prv, WRAP_MECHANISM)
        self.assertEqual(cm.exception.value, PyKCS11.CKR_KEY_UNEXTRACTABLE)

    def test_wrong_kek(self):
        self.require("CKM_ML_DSA_KEY_PAIR_GEN")
        _, prv = self.keypair(
            PyKCS11.CKK_ML_DSA,
            PyKCS11.CKP_ML_DSA_44,
            PyKCS11.MechanismMLDSAGENERATEKEYPAIR,
            PyKCS11.CKA_VERIFY,
            PyKCS11.CKA_SIGN,
        )
        wrapped = self.session.wrapKey(self.kek(), prv, WRAP_MECHANISM)
        with self.assertRaises(PyKCS11.PyKCS11Error):
            self.session.unwrapKey(
                self.kek(),
                wrapped,
                [
                    (PyKCS11.CKA_CLASS, PyKCS11.CKO_PRIVATE_KEY),
                    (PyKCS11.CKA_KEY_TYPE, PyKCS11.CKK_ML_DSA),
                    (PyKCS11.CKA_TOKEN, PyKCS11.CK_FALSE),
                ],
                WRAP_MECHANISM,
            )


if __name__ == "__main__":
    unittest.main()
