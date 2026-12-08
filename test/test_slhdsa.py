# pylint: disable=missing-module-docstring
# pylint: disable=missing-class-docstring
# pylint: disable=missing-function-docstring
# pylint: disable=duplicate-code

import gc
import unittest

from PyKCS11 import PyKCS11

DATA = b"PyKCS11 SLH-DSA test"


class TestSLHDSA(unittest.TestCase):
    """SLH-DSA on the token (PQC module only)"""

    def setUp(self):
        self.pkcs11 = PyKCS11.PyKCS11Lib()
        self.pkcs11.load()
        slot = self.pkcs11.getSlotList(tokenPresent=True)[0]
        mechanisms = self.pkcs11.getMechanismList(slot)
        for m in ("CKM_SLH_DSA_KEY_PAIR_GEN", "CKM_SLH_DSA"):
            if m not in mechanisms:
                # tearDown() is not called when setUp() skips: unload here
                del self.pkcs11
                gc.collect()
                self.skipTest(f"{m} is not supported by the token")
        self.session = self.pkcs11.openSession(
            slot, PyKCS11.CKF_SERIAL_SESSION | PyKCS11.CKF_RW_SESSION
        )
        self.session.login("1234")

    def tearDown(self):
        self.session.logout()
        self.session.closeSession()
        del self.session
        del self.pkcs11
        gc.collect()

    def keypair(self, param_set):
        return self.session.generateKeyPair(
            [
                (PyKCS11.CKA_CLASS, PyKCS11.CKO_PUBLIC_KEY),
                (PyKCS11.CKA_KEY_TYPE, PyKCS11.CKK_SLH_DSA),
                (PyKCS11.CKA_TOKEN, PyKCS11.CK_FALSE),
                (PyKCS11.CKA_VERIFY, PyKCS11.CK_TRUE),
                (PyKCS11.CKA_PARAMETER_SET, param_set),
            ],
            [
                (PyKCS11.CKA_CLASS, PyKCS11.CKO_PRIVATE_KEY),
                (PyKCS11.CKA_KEY_TYPE, PyKCS11.CKK_SLH_DSA),
                (PyKCS11.CKA_TOKEN, PyKCS11.CK_FALSE),
                (PyKCS11.CKA_SIGN, PyKCS11.CK_TRUE),
            ],
            PyKCS11.MechanismSLHDSAGENERATEKEYPAIR,
        )

    def test_sign_verify_no_parameter(self):
        # the small "s" variants are slow to sign; the fast "f" variant of
        # the same security level is enough here
        for param_set, length in (
            (PyKCS11.CKP_SLH_DSA_SHA2_128F, 17088),
            (PyKCS11.CKP_SLH_DSA_SHAKE_128F, 17088),
        ):
            with self.subTest(param_set=param_set):
                pub, prv = self.keypair(param_set)
                signature = self.session.sign(prv, DATA, PyKCS11.MechanismSLHDSA)
                self.assertEqual(len(signature), length)
                self.assertTrue(
                    self.session.verify(pub, DATA, signature, PyKCS11.MechanismSLHDSA)
                )
                self.assertFalse(
                    self.session.verify(
                        pub, DATA + b"!", signature, PyKCS11.MechanismSLHDSA
                    )
                )

    def test_context(self):
        pub, prv = self.keypair(PyKCS11.CKP_SLH_DSA_SHA2_128F)
        mecha = PyKCS11.SLH_DSA_Mechanism(contextData=b"PyKCS11 context")
        signature = self.session.sign(prv, DATA, mecha)
        self.assertTrue(self.session.verify(pub, DATA, signature, mecha))
        other = PyKCS11.SLH_DSA_Mechanism(contextData=b"other context")
        self.assertFalse(self.session.verify(pub, DATA, signature, other))
        self.assertFalse(
            self.session.verify(pub, DATA, signature, PyKCS11.MechanismSLHDSA)
        )

    def test_deterministic(self):
        _, prv = self.keypair(PyKCS11.CKP_SLH_DSA_SHA2_128F)
        mecha = PyKCS11.SLH_DSA_Mechanism(
            hedgeVariant=PyKCS11.CKH_DETERMINISTIC_REQUIRED
        )
        self.assertEqual(
            bytes(self.session.sign(prv, DATA, mecha)),
            bytes(self.session.sign(prv, DATA, mecha)),
        )


if __name__ == "__main__":
    unittest.main()
