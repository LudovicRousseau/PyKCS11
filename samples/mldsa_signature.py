#!/usr/bin/env python3

"""
#   ML-DSA (FIPS 204) key pair generation, signature and verification,
#   with a context string (PKCS#11 v3.2)
#
# This file is free software; you can redistribute it and/or modify it
# under the terms of the GNU General Public License as published by
# the Free Software Foundation; either version 2 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful, but
# WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
# General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program; if not, write to the Free Software
# Foundation, Inc., 51 Franklin St, Fifth Floor, Boston, MA  02110-1301 USA.
"""

import binascii

import PyKCS11

# pylint: disable=duplicate-code

pkcs11 = PyKCS11.PyKCS11Lib()
pkcs11.load()  # define environment variable PYKCS11LIB=YourPKCS11Lib

# get 1st slot
slot = pkcs11.getSlotList(tokenPresent=True)[0]

session = pkcs11.openSession(slot, PyKCS11.CKF_SERIAL_SESSION | PyKCS11.CKF_RW_SESSION)
session.login("1234")

pubTemplate = [
    (PyKCS11.CKA_CLASS, PyKCS11.CKO_PUBLIC_KEY),
    (PyKCS11.CKA_KEY_TYPE, PyKCS11.CKK_ML_DSA),
    (PyKCS11.CKA_TOKEN, PyKCS11.CK_FALSE),
    (PyKCS11.CKA_VERIFY, PyKCS11.CK_TRUE),
    (PyKCS11.CKA_PARAMETER_SET, PyKCS11.CKP_ML_DSA_65),
    (PyKCS11.CKA_LABEL, "ML-DSA-65 public key"),
]
privTemplate = [
    (PyKCS11.CKA_CLASS, PyKCS11.CKO_PRIVATE_KEY),
    (PyKCS11.CKA_KEY_TYPE, PyKCS11.CKK_ML_DSA),
    (PyKCS11.CKA_TOKEN, PyKCS11.CK_FALSE),
    (PyKCS11.CKA_SIGN, PyKCS11.CK_TRUE),
    (PyKCS11.CKA_LABEL, "ML-DSA-65 private key"),
]

pubKey, privKey = session.generateKeyPair(
    pubTemplate, privTemplate, PyKCS11.MechanismMLDSAGENERATEKEYPAIR
)
paramSet = session.getAttributeValue(pubKey, [PyKCS11.CKA_PARAMETER_SET], typedV3=True)[
    0
]
print("parameter set:", PyKCS11.CKP_ML_DSA[paramSet])

toSign = b"Hello world"

# the context string binds the signature to an application (at most 255 bytes)
mechanism = PyKCS11.ML_DSA_Mechanism(contextData=b"PyKCS11 sample")

signature = session.sign(privKey, toSign, mechanism)
print(
    f"\nsignature ({len(signature)} bytes): {binascii.hexlify(bytearray(signature))[:64]}..."
)

result = session.verify(pubKey, toSign, signature, mechanism)
print("\nVerified:", result)

# a different context does not verify
other = PyKCS11.ML_DSA_Mechanism(contextData=b"another application")
print(
    "Verified with another context:", session.verify(pubKey, toSign, signature, other)
)

# logout
session.logout()
session.closeSession()
