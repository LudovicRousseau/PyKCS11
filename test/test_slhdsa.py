# pylint: disable=missing-module-docstring
# pylint: disable=missing-class-docstring
# pylint: disable=missing-function-docstring

import unittest

from PyKCS11 import PyKCS11

from .cases import TokenTestCase

DATA = b"PyKCS11 SLH-DSA test"


class TestSLHDSA(TokenTestCase):
    """SLH-DSA on the token (PQC module only)"""

    required_mechanisms = ("CKM_SLH_DSA_KEY_PAIR_GEN", "CKM_SLH_DSA")

    def keypair(self, param_set):
        return self.pqc_keypair(
            PyKCS11.CKK_SLH_DSA,
            param_set,
            PyKCS11.MechanismSLHDSAGENERATEKEYPAIR,
            pub=[(PyKCS11.CKA_VERIFY, PyKCS11.CK_TRUE)],
            prv=[(PyKCS11.CKA_SIGN, PyKCS11.CK_TRUE)],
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
