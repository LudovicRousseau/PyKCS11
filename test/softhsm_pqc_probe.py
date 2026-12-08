#!/usr/bin/env python3

"""
Probe a PKCS#11 module for the PKCS#11 v3.2 post-quantum features used by
the PyKCS11 test suite, using only the released PyKCS11 API (plus ctypes for
C_GetInterface, which PyKCS11 does not bind yet).

use:
    PYKCS11LIB=.../libsofthsm2.so SOFTHSM2_CONF=.../softhsm2.conf \\
        ./test/softhsm_pqc_probe.py

With PYKCS11_EXPECT_PQC=1 the script exits with status 1 when a required
PQC feature is missing, so a CI job cannot silently run without PQC.
"""

import ctypes
import os
import struct
import sys

import PyKCS11

PIN = "1234"
REQUIRED_MECHANISMS = (
    "CKM_ML_DSA_KEY_PAIR_GEN",
    "CKM_ML_DSA",
    "CKM_ML_KEM_KEY_PAIR_GEN",
    "CKM_ML_KEM",
    "CKM_SLH_DSA_KEY_PAIR_GEN",
    "CKM_SLH_DSA",
)


class CK_VERSION(ctypes.Structure):  # pylint: disable=too-few-public-methods
    """CK_VERSION"""

    _fields_ = [("major", ctypes.c_ubyte), ("minor", ctypes.c_ubyte)]


class CK_INTERFACE(ctypes.Structure):  # pylint: disable=too-few-public-methods
    """CK_INTERFACE"""

    _fields_ = [
        ("pInterfaceName", ctypes.c_char_p),
        ("pFunctionList", ctypes.c_void_p),
        ("flags", ctypes.c_ulong),
    ]


# CKA_ENCAPSULATE and CKA_DECAPSULATE are not yet in Session.isBool(), so pass
# the CK_BBOOL as one byte
CK_BBOOL_TRUE = b"\x01"


def ck_ulong(value):
    """pack a CK_ULONG in native byte order"""
    return struct.pack("=L" if ctypes.sizeof(ctypes.c_ulong) == 4 else "=Q", value)


class Probe:
    """run the checks and collect results"""

    def __init__(self, libname):
        self.libname = libname
        self.failures = []

    def report(self, name, ok, detail=""):
        """print one result line; remember failures"""
        print(f"[{'ok' if ok else 'FAIL'}] {name}" + (f": {detail}" if detail else ""))
        if not ok:
            self.failures.append(name)

    def check_interface(self):
        """C_GetInterface and C_GetFunctionList versions, via ctypes"""
        dll = ctypes.CDLL(self.libname)
        if not hasattr(dll, "C_GetInterface"):
            self.report("C_GetInterface exported", False)
            return
        interface = ctypes.POINTER(CK_INTERFACE)()
        rv = dll.C_GetInterface(None, None, ctypes.byref(interface), 0)
        if rv != PyKCS11.CKR_OK:
            self.report("C_GetInterface", False, f"rv=0x{rv:08X}")
            return
        version = ctypes.cast(
            interface.contents.pFunctionList, ctypes.POINTER(CK_VERSION)
        ).contents
        self.report(
            "C_GetInterface",
            (version.major, version.minor) >= (3, 2),
            f"{interface.contents.pInterfaceName!r} "
            f"{version.major}.{version.minor} flags={interface.contents.flags}",
        )
        function_list = ctypes.c_void_p()
        dll.C_GetFunctionList(ctypes.byref(function_list))
        version = ctypes.cast(function_list, ctypes.POINTER(CK_VERSION)).contents
        print(f"[info] C_GetFunctionList version {version.major}.{version.minor}")

    def keypair(self, session, key_type, param_set, mechanism, pub_usage, prv_usage):
        # pylint: disable=too-many-arguments,too-many-positional-arguments
        """generate a session key pair with CKA_PARAMETER_SET"""
        pub = [
            (PyKCS11.CKA_CLASS, PyKCS11.CKO_PUBLIC_KEY),
            (PyKCS11.CKA_KEY_TYPE, key_type),
            (PyKCS11.CKA_TOKEN, PyKCS11.CK_FALSE),
            (PyKCS11.CKA_PARAMETER_SET, ck_ulong(param_set)),
        ] + list(pub_usage)
        prv = [
            (PyKCS11.CKA_CLASS, PyKCS11.CKO_PRIVATE_KEY),
            (PyKCS11.CKA_KEY_TYPE, key_type),
            (PyKCS11.CKA_TOKEN, PyKCS11.CK_FALSE),
            (PyKCS11.CKA_SENSITIVE, PyKCS11.CK_TRUE),
            (PyKCS11.CKA_EXTRACTABLE, PyKCS11.CK_TRUE),
        ] + list(prv_usage)
        return session.generateKeyPair(pub, prv, PyKCS11.Mechanism(mechanism, None))

    def check_signature(self, session, name, key_type, param_set, keygen, mech):
        # pylint: disable=too-many-arguments,too-many-positional-arguments
        """keygen, sign and verify with a NULL mechanism parameter"""
        try:
            pub, prv = self.keypair(
                session,
                key_type,
                param_set,
                keygen,
                [(PyKCS11.CKA_VERIFY, PyKCS11.CK_TRUE)],
                [(PyKCS11.CKA_SIGN, PyKCS11.CK_TRUE)],
            )
            mecha = PyKCS11.Mechanism(mech, None)
            signature = session.sign(prv, b"PyKCS11 probe", mecha)
            ok = session.verify(pub, b"PyKCS11 probe", signature, mecha)
            self.report(name, ok, f"signature {len(signature)} bytes")
            return pub, prv
        except PyKCS11.PyKCS11Error as e:
            self.report(name, False, str(e))
            return None, None

    def check_wrap(self, session, prv):
        """wrap and unwrap an ML-DSA private key with AES key wrap with padding"""
        kek = session.generateKey(
            [
                (PyKCS11.CKA_CLASS, PyKCS11.CKO_SECRET_KEY),
                (PyKCS11.CKA_KEY_TYPE, PyKCS11.CKK_AES),
                (PyKCS11.CKA_VALUE_LEN, 32),
                (PyKCS11.CKA_TOKEN, PyKCS11.CK_FALSE),
                (PyKCS11.CKA_WRAP, PyKCS11.CK_TRUE),
                (PyKCS11.CKA_UNWRAP, PyKCS11.CK_TRUE),
            ]
        )
        mecha = PyKCS11.Mechanism(PyKCS11.CKM_AES_KEY_WRAP_PAD, None)
        try:
            wrapped = session.wrapKey(kek, prv, mecha)
            session.unwrapKey(
                kek,
                wrapped,
                [
                    (PyKCS11.CKA_CLASS, PyKCS11.CKO_PRIVATE_KEY),
                    (PyKCS11.CKA_KEY_TYPE, PyKCS11.CKK_ML_DSA),
                    (PyKCS11.CKA_TOKEN, PyKCS11.CK_FALSE),
                    (PyKCS11.CKA_SIGN, PyKCS11.CK_TRUE),
                ],
                mecha,
            )
            self.report("ML-DSA private key wrap/unwrap (AES_KEY_WRAP_PAD)", True)
        except PyKCS11.PyKCS11Error as e:
            self.report(
                "ML-DSA private key wrap/unwrap (AES_KEY_WRAP_PAD)", False, str(e)
            )

    def run(self):
        """run all checks"""
        self.check_interface()

        pkcs11 = PyKCS11.PyKCS11Lib()
        pkcs11.load(self.libname)
        info = pkcs11.getInfo()
        print(f"[info] cryptokiVersion {info.cryptokiVersion}")
        slot = pkcs11.getSlotList(tokenPresent=True)[0]
        mechanisms = pkcs11.getMechanismList(slot)
        for name in REQUIRED_MECHANISMS:
            self.report(f"mechanism {name}", name in mechanisms)
        if self.failures:
            return

        session = pkcs11.openSession(
            slot, PyKCS11.CKF_SERIAL_SESSION | PyKCS11.CKF_RW_SESSION
        )
        session.login(PIN)
        try:
            for param_set, name in (
                (PyKCS11.LowLevel.CKP_ML_DSA_44, "ML-DSA-44"),
                (PyKCS11.LowLevel.CKP_ML_DSA_65, "ML-DSA-65"),
                (PyKCS11.LowLevel.CKP_ML_DSA_87, "ML-DSA-87"),
            ):
                _, prv = self.check_signature(
                    session,
                    name,
                    PyKCS11.CKK_ML_DSA,
                    param_set,
                    PyKCS11.CKM_ML_DSA_KEY_PAIR_GEN,
                    PyKCS11.CKM_ML_DSA,
                )
            if prv is not None:
                self.check_wrap(session, prv)

            self.check_signature(
                session,
                "SLH-DSA-SHA2-128s",
                PyKCS11.CKK_SLH_DSA,
                PyKCS11.LowLevel.CKP_SLH_DSA_SHA2_128S,
                PyKCS11.CKM_SLH_DSA_KEY_PAIR_GEN,
                PyKCS11.CKM_SLH_DSA,
            )

            for param_set, name in (
                (PyKCS11.LowLevel.CKP_ML_KEM_512, "ML-KEM-512"),
                (PyKCS11.LowLevel.CKP_ML_KEM_768, "ML-KEM-768"),
                (PyKCS11.LowLevel.CKP_ML_KEM_1024, "ML-KEM-1024"),
            ):
                try:
                    self.keypair(
                        session,
                        PyKCS11.CKK_ML_KEM,
                        param_set,
                        PyKCS11.CKM_ML_KEM_KEY_PAIR_GEN,
                        [(PyKCS11.CKA_ENCAPSULATE, CK_BBOOL_TRUE)],
                        [(PyKCS11.CKA_DECAPSULATE, CK_BBOOL_TRUE)],
                    )
                    self.report(f"{name} key generation", True)
                except PyKCS11.PyKCS11Error as e:
                    self.report(f"{name} key generation", False, str(e))
        finally:
            session.logout()
            session.closeSession()


def main():
    """entry point"""
    libname = os.environ.get("PYKCS11LIB")
    if libname is None:
        print("set PYKCS11LIB to the PKCS#11 module to probe")
        return 2
    probe = Probe(libname)
    probe.run()
    if probe.failures:
        print(f"{len(probe.failures)} check(s) failed: {', '.join(probe.failures)}")
        if os.environ.get("PYKCS11_EXPECT_PQC") == "1":
            return 1
    else:
        print("all PQC checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
