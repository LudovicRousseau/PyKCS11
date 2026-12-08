# pylint: disable=missing-module-docstring
# pylint: disable=missing-class-docstring
# pylint: disable=missing-function-docstring

import ctypes
import gc
import unittest

from PyKCS11 import PyKCS11

from .fake_pkcs11.build import build_fake_module

try:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric import mldsa
except ImportError:  # pragma: no cover - optional test dependency
    mldsa = None

DATA = b"PyKCS11 ML-DSA test"

PARAMETER_SETS = (
    (PyKCS11.CKP_ML_DSA_44, 2420, "MLDSA44PublicKey"),
    (PyKCS11.CKP_ML_DSA_65, 3309, "MLDSA65PublicKey"),
    (PyKCS11.CKP_ML_DSA_87, 4627, "MLDSA87PublicKey"),
)


class TestSignContextMechanisms(unittest.TestCase):
    """mechanism objects, no PKCS#11 module needed"""

    def test_no_parameter(self):
        for mecha in (
            PyKCS11.ML_DSA_Mechanism(),
            PyKCS11.SLH_DSA_Mechanism(),
            PyKCS11.MechanismMLDSA,
            PyKCS11.MechanismSLHDSA,
        ):
            native = mecha.to_native()
            self.assertEqual(native.ulParameterLen, 0)
        self.assertEqual(
            PyKCS11.ML_DSA_Mechanism().to_native().mechanism, PyKCS11.CKM_ML_DSA
        )
        self.assertEqual(
            PyKCS11.SLH_DSA_Mechanism().to_native().mechanism, PyKCS11.CKM_SLH_DSA
        )

    def test_context_parameter(self):
        mecha = PyKCS11.ML_DSA_Mechanism(contextData=b"ctx")
        native = mecha.to_native()
        self.assertEqual(
            native.ulParameterLen, PyKCS11.LowLevel.CK_SIGN_ADDITIONAL_CONTEXT_LENGTH
        )

    def test_hedge_only_parameter(self):
        mecha = PyKCS11.ML_DSA_Mechanism(hedgeVariant=PyKCS11.CKH_HEDGE_REQUIRED)
        self.assertEqual(
            mecha.to_native().ulParameterLen,
            PyKCS11.LowLevel.CK_SIGN_ADDITIONAL_CONTEXT_LENGTH,
        )

    def test_hash_parameter(self):
        mecha = PyKCS11.HASH_ML_DSA_Mechanism(PyKCS11.CKM_SHA256)
        native = mecha.to_native()
        self.assertEqual(native.mechanism, PyKCS11.CKM_HASH_ML_DSA)
        self.assertEqual(
            native.ulParameterLen,
            PyKCS11.LowLevel.CK_HASH_SIGN_ADDITIONAL_CONTEXT_LENGTH,
        )
        mecha = PyKCS11.HASH_SLH_DSA_Mechanism(PyKCS11.CKM_SHA256)
        self.assertEqual(mecha.to_native().mechanism, PyKCS11.CKM_HASH_SLH_DSA)

    def test_context_length_limit(self):
        PyKCS11.ML_DSA_Mechanism(contextData=b"x" * 255)
        for cls in (PyKCS11.ML_DSA_Mechanism, PyKCS11.SLH_DSA_Mechanism):
            with self.assertRaises(PyKCS11.PyKCS11Error) as cm:
                cls(contextData=b"x" * 256)
            self.assertEqual(cm.exception.value, PyKCS11.CKR_ARGUMENTS_BAD)
        with self.assertRaises(PyKCS11.PyKCS11Error) as cm:
            PyKCS11.HASH_ML_DSA_Mechanism(PyKCS11.CKM_SHA256, contextData=b"x" * 256)
        self.assertEqual(cm.exception.value, PyKCS11.CKR_ARGUMENTS_BAD)


class TestSignContextFake(unittest.TestCase):
    """parameters as received by the module, checked with the fake module"""

    def setUp(self):
        path = build_fake_module("default")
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

    def last_sign_init(self):
        mechanism = ctypes.c_ulong()
        param_len = ctypes.c_ulong()
        hedge = ctypes.c_ulong()
        context = (ctypes.c_ubyte * 256)()
        context_len = ctypes.c_ulong()
        hash_alg = ctypes.c_ulong()
        self.dll.fake_pkcs11_last_sign_init(
            ctypes.byref(mechanism),
            ctypes.byref(param_len),
            ctypes.byref(hedge),
            context,
            ctypes.byref(context_len),
            ctypes.byref(hash_alg),
        )
        return (
            mechanism.value,
            param_len.value,
            hedge.value,
            bytes(context[: context_len.value]),
            hash_alg.value,
        )

    def sign(self, mecha):
        key = PyKCS11.LowLevel.CK_OBJECT_HANDLE()
        signature = self.session.sign(key, DATA, mecha)
        self.assertEqual(bytes(signature), b"fake signature")
        return self.last_sign_init()

    def test_ml_dsa_context(self):
        mechanism, param_len, hedge, context, hash_alg = self.sign(
            PyKCS11.ML_DSA_Mechanism(
                hedgeVariant=PyKCS11.CKH_DETERMINISTIC_REQUIRED, contextData=b"ctx"
            )
        )
        self.assertEqual(mechanism, PyKCS11.CKM_ML_DSA)
        self.assertEqual(param_len, PyKCS11.LowLevel.CK_SIGN_ADDITIONAL_CONTEXT_LENGTH)
        self.assertEqual(hedge, PyKCS11.CKH_DETERMINISTIC_REQUIRED)
        self.assertEqual(context, b"ctx")
        self.assertEqual(hash_alg, 0)

    def test_ml_dsa_no_parameter(self):
        mechanism, param_len, _, _, _ = self.sign(PyKCS11.MechanismMLDSA)
        self.assertEqual(mechanism, PyKCS11.CKM_ML_DSA)
        self.assertEqual(param_len, 0)

    def test_hash_ml_dsa(self):
        mechanism, param_len, hedge, context, hash_alg = self.sign(
            PyKCS11.HASH_ML_DSA_Mechanism(
                PyKCS11.CKM_SHA512,
                hedgeVariant=PyKCS11.CKH_HEDGE_REQUIRED,
                contextData=b"context",
            )
        )
        self.assertEqual(mechanism, PyKCS11.CKM_HASH_ML_DSA)
        self.assertEqual(
            param_len, PyKCS11.LowLevel.CK_HASH_SIGN_ADDITIONAL_CONTEXT_LENGTH
        )
        self.assertEqual(hedge, PyKCS11.CKH_HEDGE_REQUIRED)
        self.assertEqual(context, b"context")
        self.assertEqual(hash_alg, PyKCS11.CKM_SHA512)

    def test_hash_slh_dsa_defaults(self):
        mechanism, _, hedge, context, hash_alg = self.sign(
            PyKCS11.HASH_SLH_DSA_Mechanism(PyKCS11.CKM_SHA256)
        )
        self.assertEqual(mechanism, PyKCS11.CKM_HASH_SLH_DSA)
        self.assertEqual(hedge, PyKCS11.CKH_HEDGE_PREFERRED)
        self.assertEqual(context, b"")
        self.assertEqual(hash_alg, PyKCS11.CKM_SHA256)

    def test_implied_hash_variant(self):
        mechanism, param_len, _, context, _ = self.sign(
            PyKCS11.ML_DSA_Mechanism(PyKCS11.CKM_HASH_ML_DSA_SHA256, contextData=b"c")
        )
        self.assertEqual(mechanism, PyKCS11.CKM_HASH_ML_DSA_SHA256)
        self.assertEqual(param_len, PyKCS11.LowLevel.CK_SIGN_ADDITIONAL_CONTEXT_LENGTH)
        self.assertEqual(context, b"c")


class TestMLDSA(unittest.TestCase):
    """ML-DSA on the token (PQC module only)"""

    def setUp(self):
        self.pkcs11 = PyKCS11.PyKCS11Lib()
        self.pkcs11.load()
        slot = self.pkcs11.getSlotList(tokenPresent=True)[0]
        mechanisms = self.pkcs11.getMechanismList(slot)
        for m in ("CKM_ML_DSA_KEY_PAIR_GEN", "CKM_ML_DSA"):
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
                (PyKCS11.CKA_KEY_TYPE, PyKCS11.CKK_ML_DSA),
                (PyKCS11.CKA_TOKEN, PyKCS11.CK_FALSE),
                (PyKCS11.CKA_VERIFY, PyKCS11.CK_TRUE),
                (PyKCS11.CKA_PARAMETER_SET, param_set),
            ],
            [
                (PyKCS11.CKA_CLASS, PyKCS11.CKO_PRIVATE_KEY),
                (PyKCS11.CKA_KEY_TYPE, PyKCS11.CKK_ML_DSA),
                (PyKCS11.CKA_TOKEN, PyKCS11.CK_FALSE),
                (PyKCS11.CKA_SIGN, PyKCS11.CK_TRUE),
            ],
            PyKCS11.MechanismMLDSAGENERATEKEYPAIR,
        )

    def check_cryptography(self, pub, class_name, signature, context=None):
        if mldsa is None:
            return
        raw = bytes(self.session.getAttributeValue(pub, [PyKCS11.CKA_VALUE])[0])
        key = getattr(mldsa, class_name).from_public_bytes(raw)
        key.verify(bytes(signature), DATA, context)
        if context:
            with self.assertRaises(InvalidSignature):
                key.verify(bytes(signature), DATA, context + b"!")

    def test_sign_verify_no_parameter(self):
        for param_set, length, class_name in PARAMETER_SETS:
            with self.subTest(param_set=param_set):
                pub, prv = self.keypair(param_set)
                signature = self.session.sign(prv, DATA, PyKCS11.MechanismMLDSA)
                self.assertEqual(len(signature), length)
                self.assertTrue(
                    self.session.verify(pub, DATA, signature, PyKCS11.MechanismMLDSA)
                )
                self.assertFalse(
                    self.session.verify(
                        pub, DATA + b"!", signature, PyKCS11.MechanismMLDSA
                    )
                )
                self.check_cryptography(pub, class_name, signature)

    def test_context(self):
        pub, prv = self.keypair(PyKCS11.CKP_ML_DSA_65)
        mecha = PyKCS11.ML_DSA_Mechanism(contextData=b"PyKCS11 context")
        signature = self.session.sign(prv, DATA, mecha)
        self.assertTrue(self.session.verify(pub, DATA, signature, mecha))
        other = PyKCS11.ML_DSA_Mechanism(contextData=b"other context")
        self.assertFalse(self.session.verify(pub, DATA, signature, other))
        self.assertFalse(
            self.session.verify(pub, DATA, signature, PyKCS11.MechanismMLDSA)
        )
        self.check_cryptography(pub, "MLDSA65PublicKey", signature, b"PyKCS11 context")

    def test_context_max_length(self):
        pub, prv = self.keypair(PyKCS11.CKP_ML_DSA_44)
        mecha = PyKCS11.ML_DSA_Mechanism(contextData=bytes(range(255)))
        signature = self.session.sign(prv, DATA, mecha)
        self.assertTrue(self.session.verify(pub, DATA, signature, mecha))

    def test_deterministic(self):
        _, prv = self.keypair(PyKCS11.CKP_ML_DSA_44)
        mecha = PyKCS11.ML_DSA_Mechanism(
            hedgeVariant=PyKCS11.CKH_DETERMINISTIC_REQUIRED
        )
        self.assertEqual(
            bytes(self.session.sign(prv, DATA, mecha)),
            bytes(self.session.sign(prv, DATA, mecha)),
        )

    def test_hedged(self):
        pub, prv = self.keypair(PyKCS11.CKP_ML_DSA_44)
        mecha = PyKCS11.ML_DSA_Mechanism(hedgeVariant=PyKCS11.CKH_HEDGE_REQUIRED)
        signature1 = self.session.sign(prv, DATA, mecha)
        signature2 = self.session.sign(prv, DATA, mecha)
        self.assertNotEqual(bytes(signature1), bytes(signature2))
        self.assertTrue(self.session.verify(pub, DATA, signature1, mecha))
        self.assertTrue(self.session.verify(pub, DATA, signature2, mecha))

    def test_hash_ml_dsa(self):
        mechanisms = self.pkcs11.getMechanismList(
            self.pkcs11.getSlotList(tokenPresent=True)[0]
        )
        if "CKM_HASH_ML_DSA" not in mechanisms:
            self.skipTest("CKM_HASH_ML_DSA is not supported by the token")
        pub, prv = self.keypair(PyKCS11.CKP_ML_DSA_65)
        mecha = PyKCS11.HASH_ML_DSA_Mechanism(PyKCS11.CKM_SHA256, contextData=b"c")
        digest = bytes(self.session.digest(DATA, PyKCS11.Mechanism(PyKCS11.CKM_SHA256)))
        signature = self.session.sign(prv, digest, mecha)
        self.assertTrue(self.session.verify(pub, digest, signature, mecha))


if __name__ == "__main__":
    unittest.main()
