#!/usr/bin/env python3

"""
#   ML-KEM (FIPS 203) key pair generation, key encapsulation and
#   decapsulation (PKCS#11 v3.2)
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

# C_EncapsulateKey and C_DecapsulateKey need a PKCS#11 3.2 interface
print("PKCS#11 3.x interface:", pkcs11.getInterfaceVersion())

# get 1st slot
slot = pkcs11.getSlotList(tokenPresent=True)[0]

session = pkcs11.openSession(slot, PyKCS11.CKF_SERIAL_SESSION | PyKCS11.CKF_RW_SESSION)
session.login("1234")

pubTemplate = [
    (PyKCS11.CKA_CLASS, PyKCS11.CKO_PUBLIC_KEY),
    (PyKCS11.CKA_KEY_TYPE, PyKCS11.CKK_ML_KEM),
    (PyKCS11.CKA_TOKEN, PyKCS11.CK_FALSE),
    (PyKCS11.CKA_ENCAPSULATE, PyKCS11.CK_TRUE),
    (PyKCS11.CKA_PARAMETER_SET, PyKCS11.CKP_ML_KEM_768),
    (PyKCS11.CKA_LABEL, "ML-KEM-768 public key"),
]
privTemplate = [
    (PyKCS11.CKA_CLASS, PyKCS11.CKO_PRIVATE_KEY),
    (PyKCS11.CKA_KEY_TYPE, PyKCS11.CKK_ML_KEM),
    (PyKCS11.CKA_TOKEN, PyKCS11.CK_FALSE),
    (PyKCS11.CKA_DECAPSULATE, PyKCS11.CK_TRUE),
    (PyKCS11.CKA_LABEL, "ML-KEM-768 private key"),
]

pubKey, privKey = session.generateKeyPair(
    pubTemplate, privTemplate, PyKCS11.MechanismMLKEMGENERATEKEYPAIR
)
paramSet = session.getAttributeValue(pubKey, [PyKCS11.CKA_PARAMETER_SET], typedV3=True)[
    0
]
print("parameter set:", PyKCS11.CKP_ML_KEM[paramSet])

# the shared secret becomes an AES-256 key that stays in the token
secretTemplate = [
    (PyKCS11.CKA_CLASS, PyKCS11.CKO_SECRET_KEY),
    (PyKCS11.CKA_KEY_TYPE, PyKCS11.CKK_AES),
    (PyKCS11.CKA_TOKEN, PyKCS11.CK_FALSE),
    (PyKCS11.CKA_VALUE_LEN, 32),
    (PyKCS11.CKA_ENCRYPT, PyKCS11.CK_TRUE),
    (PyKCS11.CKA_DECRYPT, PyKCS11.CK_TRUE),
    (PyKCS11.CKA_SENSITIVE, PyKCS11.CK_TRUE),
    (PyKCS11.CKA_EXTRACTABLE, PyKCS11.CK_FALSE),
]

# sender side: encapsulate a new secret to the public key
ciphertext, senderKey = session.encapsulateKey(pubKey, secretTemplate)
print(
    f"\nciphertext ({len(ciphertext)} bytes): {binascii.hexlify(bytearray(ciphertext))[:64]}..."
)

# receiver side: recover the same secret from the ciphertext
receiverKey = session.decapsulateKey(privKey, ciphertext, secretTemplate)

# both keys are the same AES key: what one encrypts, the other decrypts
iv = bytes(session.generateRandom(16))
mechanism = PyKCS11.Mechanism(PyKCS11.CKM_AES_CBC_PAD, iv)
encrypted = session.encrypt(senderKey, b"Hello world", mechanism)
decrypted = session.decrypt(receiverKey, encrypted, mechanism)
print("\nDecrypted with the decapsulated key:", bytes(decrypted))

# logout
session.logout()
session.closeSession()
