# pylint: disable=missing-module-docstring
# pylint: disable=missing-class-docstring
# pylint: disable=missing-function-docstring

import unittest

import PyKCS11


class TestConstantsV32(unittest.TestCase):
    def test_CKH_reverse_lookup(self):
        # hardware feature types keep their reverse lookup
        self.assertEqual(PyKCS11.CKH[1], "CKH_MONOTONIC_COUNTER")
        self.assertEqual(PyKCS11.CKH[2], "CKH_CLOCK")
        self.assertEqual(PyKCS11.CKH[3], "CKH_USER_INTERFACE")

    def test_CKH_hedge_names_kept(self):
        # name entries of the hedge variants stay in CKH (compatibility)
        self.assertEqual(PyKCS11.CKH["CKH_HEDGE_PREFERRED"], 0)
        self.assertEqual(PyKCS11.CKH["CKH_HEDGE_REQUIRED"], 1)
        self.assertEqual(PyKCS11.CKH["CKH_DETERMINISTIC_REQUIRED"], 2)
        # no collision for value 0, so its reverse entry stays too
        self.assertEqual(PyKCS11.CKH[0], "CKH_HEDGE_PREFERRED")

    def test_CKH_HEDGE(self):
        self.assertEqual(PyKCS11.CKH_HEDGE[0], "CKH_HEDGE_PREFERRED")
        self.assertEqual(PyKCS11.CKH_HEDGE[1], "CKH_HEDGE_REQUIRED")
        self.assertEqual(PyKCS11.CKH_HEDGE[2], "CKH_DETERMINISTIC_REQUIRED")
        self.assertEqual(PyKCS11.CKH_HEDGE["CKH_HEDGE_REQUIRED"], 1)

    def test_CKS_reverse_lookup(self):
        # session states keep their reverse lookup (CK_SESSION_INFO.state2text)
        self.assertEqual(PyKCS11.CKS[0], "CKS_RO_PUBLIC_SESSION")
        self.assertEqual(PyKCS11.CKS[1], "CKS_RO_USER_FUNCTIONS")
        self.assertEqual(PyKCS11.CKS[4], "CKS_RW_SO_FUNCTIONS")
        # the name entry of the validation flags type stays (compatibility)
        self.assertEqual(PyKCS11.CKS["CKS_LAST_VALIDATION_OK"], 1)
        info = PyKCS11.CK_SESSION_INFO()
        info.state = PyKCS11.CKS_RO_USER_FUNCTIONS
        self.assertEqual(info.state2text(), "CKS_RO_USER_FUNCTIONS")

    def test_CKS_VALIDATION(self):
        self.assertEqual(PyKCS11.CKS_VALIDATION[1], "CKS_LAST_VALIDATION_OK")
        self.assertEqual(PyKCS11.CKS_VALIDATION["CKS_LAST_VALIDATION_OK"], 1)

    def test_CKP_names(self):
        self.assertEqual(PyKCS11.CKP_ML_DSA_44, 1)
        self.assertEqual(PyKCS11.CKP_ML_KEM_1024, 3)
        self.assertEqual(PyKCS11.CKP_SLH_DSA_SHAKE_256F, 12)

    def test_CKP_families(self):
        families = {
            "CKP_ML_DSA": "CKP_ML_DSA_",
            "CKP_ML_KEM": "CKP_ML_KEM_",
            "CKP_SLH_DSA": "CKP_SLH_DSA_",
            "CKP_PKCS5_PRF": "CKP_PKCS5_PBKD2_",
        }
        for family, prefix in families.items():
            d = getattr(PyKCS11, family)
            names = [k for k in d if isinstance(k, str)]
            self.assertGreater(len(names), 0, family)
            for name in names:
                self.assertTrue(name.startswith(prefix), name)
                # the reverse lookup stays in the family
                self.assertEqual(d[d[name]], name)
        self.assertEqual(PyKCS11.CKP_ML_DSA[2], "CKP_ML_DSA_65")
        self.assertEqual(PyKCS11.CKP_ML_KEM[2], "CKP_ML_KEM_768")
        self.assertEqual(PyKCS11.CKP_PROFILE[1], "CKP_BASELINE_PROVIDER")

    def test_no_flat_CKP_dict(self):
        # CKP_ values collide across families, so there is no CKP dict
        self.assertFalse(hasattr(PyKCS11, "CKP"))


if __name__ == "__main__":
    unittest.main()
