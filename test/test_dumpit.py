# pylint: disable=missing-module-docstring
# pylint: disable=missing-class-docstring
# pylint: disable=missing-function-docstring

import gc
import os
import subprocess
import sys
import unittest

from PyKCS11 import PyKCS11

DUMPIT = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "..", "samples", "dumpit.py"
)
LABEL = "test_dumpit"
ALLOWED = [PyKCS11.CKM_AES_CBC_PAD, PyKCS11.CKM_AES_KEY_WRAP_PAD]


class TestDumpit(unittest.TestCase):
    """samples/dumpit.py on token objects created for the test"""

    def setUp(self):
        self.pkcs11 = PyKCS11.PyKCS11Lib()
        self.pkcs11.load()
        self.slot = self.pkcs11.getSlotList(tokenPresent=True)[0]
        self.session = self.pkcs11.openSession(
            self.slot, PyKCS11.CKF_SERIAL_SESSION | PyKCS11.CKF_RW_SESSION
        )
        self.session.login("1234")
        # objects left by an interrupted run
        self.destroy_objects()

    def tearDown(self):
        self.destroy_objects()
        self.session.logout()
        self.session.closeSession()
        del self.session
        del self.pkcs11
        gc.collect()

    def destroy_objects(self):
        for obj in self.session.findObjects([(PyKCS11.CKA_LABEL, LABEL)]):
            self.session.destroyObject(obj)

    def create_aes_key(self):
        try:
            self.session.generateKey(
                [
                    (PyKCS11.CKA_CLASS, PyKCS11.CKO_SECRET_KEY),
                    (PyKCS11.CKA_KEY_TYPE, PyKCS11.CKK_AES),
                    (PyKCS11.CKA_TOKEN, PyKCS11.CK_TRUE),
                    (PyKCS11.CKA_LABEL, LABEL),
                    (PyKCS11.CKA_VALUE_LEN, 32),
                    (
                        PyKCS11.CKA_ALLOWED_MECHANISMS,
                        PyKCS11.packUlongArray(ALLOWED),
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

    def create_mldsa_key_pair(self):
        self.session.generateKeyPair(
            [
                (PyKCS11.CKA_CLASS, PyKCS11.CKO_PUBLIC_KEY),
                (PyKCS11.CKA_KEY_TYPE, PyKCS11.CKK_ML_DSA),
                (PyKCS11.CKA_TOKEN, PyKCS11.CK_TRUE),
                (PyKCS11.CKA_LABEL, LABEL),
                (PyKCS11.CKA_VERIFY, PyKCS11.CK_TRUE),
                (PyKCS11.CKA_PARAMETER_SET, PyKCS11.CKP_ML_DSA_65),
            ],
            [
                (PyKCS11.CKA_CLASS, PyKCS11.CKO_PRIVATE_KEY),
                (PyKCS11.CKA_KEY_TYPE, PyKCS11.CKK_ML_DSA),
                (PyKCS11.CKA_TOKEN, PyKCS11.CK_TRUE),
                (PyKCS11.CKA_LABEL, LABEL),
                (PyKCS11.CKA_SIGN, PyKCS11.CK_TRUE),
            ],
            PyKCS11.MechanismMLDSAGENERATEKEYPAIR,
        )

    def dumpit(self):
        """run dumpit.py on the first slot with a token, return its output"""
        # -s 0: the slot list index, as getSlotList(tokenPresent=True)[0].
        # The module comes from PYKCS11LIB, inherited by the child process.
        result = subprocess.run(
            [sys.executable, DUMPIT, "-p", "1234", "-s", "0"],
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        return result.stdout

    @staticmethod
    def objects(output):
        """attribute lines of each object dumped, per object"""
        sections = output.split("==================== Object:")[1:]
        return [[line.strip() for line in section.splitlines()] for section in sections]

    def our_objects(self, output):
        return [o for o in self.objects(output) if f"CKA_LABEL: {LABEL}" in o]

    def test_allowed_mechanisms(self):
        self.create_aes_key()
        (key,) = self.our_objects(self.dumpit())
        self.assertIn("CKA_KEY_TYPE: CKK_AES (31)", key)
        # CKA_ALLOWED_MECHANISMS is read as binary data and unpacked by
        # PyKCS11.unpackAttribute(): mechanism names, not a hex dump
        self.assertIn(
            "CKA_ALLOWED_MECHANISMS: CKM_AES_CBC_PAD, CKM_AES_KEY_WRAP_PAD", key
        )
        self.assertIn("CKA_VALUE_LEN: 32", key)

    def test_parameter_set(self):
        if "CKM_ML_DSA_KEY_PAIR_GEN" not in self.pkcs11.getMechanismList(self.slot):
            self.skipTest("CKM_ML_DSA_KEY_PAIR_GEN is not supported by the token")
        self.create_mldsa_key_pair()
        keys = self.our_objects(self.dumpit())
        self.assertEqual(len(keys), 2)
        for key in keys:
            self.assertIn("CKA_KEY_TYPE: CKK_ML_DSA (74)", key)
            # CKA_PARAMETER_SET is read as binary data and unpacked, then
            # named with the CKP_ML_DSA dict
            self.assertIn("CKA_PARAMETER_SET: CKP_ML_DSA_65 (2)", key)
        # the sensitive private key value is not dumped
        private = [k for k in keys if "CKA_CLASS: CKO_PRIVATE_KEY (3)" in k]
        self.assertEqual(len(private), 1)
        self.assertFalse([line for line in private[0] if line.startswith("CKA_VALUE:")])


if __name__ == "__main__":
    unittest.main()
