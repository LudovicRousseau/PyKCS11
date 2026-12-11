PyKCS11 - PKCS#11 Wrapper for Python - Project Overview
=======================================================

Authors
=======

- Copyright (C) 2004 Midori (midori -- a-t -- paipai dot net)
- Copyright (C) 2006-2018 Ludovic Rousseau (ludovic.rousseau@free.fr)

Examples of code
================

Generate an RSA key pair
------------------------

```python
#!/usr/bin/env python3

import PyKCS11

# the key_id has to be the same for both objects
key_id = (0x22,)

P11_LIB="/opt/homebrew/lib/softhsm/libsofthsm2.so" # SoftHSM on macOS
pkcs11 = PyKCS11.PyKCS11Lib()
pkcs11.load(P11_LIB)

# get 1st slot
slot = pkcs11.getSlotList(tokenPresent=True)[0]

session = pkcs11.openSession(slot, PyKCS11.CKF_SERIAL_SESSION | PyKCS11.CKF_RW_SESSION)
session.login("1234")

pubTemplate = [
    (PyKCS11.CKA_CLASS, PyKCS11.CKO_PUBLIC_KEY),
    (PyKCS11.CKA_TOKEN, PyKCS11.CK_TRUE),
    (PyKCS11.CKA_PRIVATE, PyKCS11.CK_FALSE),
    (PyKCS11.CKA_MODULUS_BITS, 0x0400),
    (PyKCS11.CKA_PUBLIC_EXPONENT, (0x01, 0x00, 0x01)),
    (PyKCS11.CKA_ENCRYPT, PyKCS11.CK_TRUE),
    (PyKCS11.CKA_VERIFY, PyKCS11.CK_TRUE),
    (PyKCS11.CKA_VERIFY_RECOVER, PyKCS11.CK_TRUE),
    (PyKCS11.CKA_WRAP, PyKCS11.CK_TRUE),
    (PyKCS11.CKA_LABEL, "My Public Key"),
    (PyKCS11.CKA_ID, key_id),
]

privTemplate = [
    (PyKCS11.CKA_CLASS, PyKCS11.CKO_PRIVATE_KEY),
    (PyKCS11.CKA_TOKEN, PyKCS11.CK_TRUE),
    (PyKCS11.CKA_PRIVATE, PyKCS11.CK_TRUE),
    (PyKCS11.CKA_DECRYPT, PyKCS11.CK_TRUE),
    (PyKCS11.CKA_SIGN, PyKCS11.CK_TRUE),
    (PyKCS11.CKA_SIGN_RECOVER, PyKCS11.CK_TRUE),
    (PyKCS11.CKA_UNWRAP, PyKCS11.CK_TRUE),
    (PyKCS11.CKA_ID, key_id),
]

pubKey, privKey = session.generateKeyPair(pubTemplate, privTemplate)

# logout
session.logout()
session.closeSession()
```

Sign and check a signature
--------------------------

```python
#!/usr/bin/env python3

from PyKCS11 import (
    CKA_CLASS,
    CKF_RW_SESSION,
    CKF_SERIAL_SESSION,
    CKM_SHA256_RSA_PKCS,
    CKO_PRIVATE_KEY,
    CKO_PUBLIC_KEY,
    Mechanism,
    PyKCS11Lib,
)

P11_LIB="/opt/homebrew/lib/softhsm/libsofthsm2.so" # SoftHSM on macOS
pkcs11 = PyKCS11Lib()
pkcs11.load(P11_LIB)

# get 1st slot
slot = pkcs11.getSlotList(tokenPresent=True)[0]

session = pkcs11.openSession(slot, CKF_SERIAL_SESSION | CKF_RW_SESSION)
session.login("1234")

# message to sign
toSign = "Hello World!"

# signature mechanism
mechanism = Mechanism(CKM_SHA256_RSA_PKCS, None)

# find first private key and compute signature
privKey = session.findObjects([(CKA_CLASS, CKO_PRIVATE_KEY)])[0]
signature = session.sign(privKey, toSign, mechanism)
print(f"\nsignature: {signature}")

# find first public key and verify signature
pubKey = session.findObjects([(CKA_CLASS, CKO_PUBLIC_KEY)])[0]
result = session.verify(pubKey, toSign, signature, mechanism)
print("\nVerified:", result)

# logout
session.logout()
session.closeSession()
```

See more examples in the [samples/](samples/) directory.

PKCS#11 3.2 and post-quantum cryptography
=========================================

PyKCS11 uses the PKCS#11 3.x interface of a module when the module has one
(`C_GetInterface`), for the PKCS#11 3.x functions only. Every PKCS#11 2.40
function keeps using the `C_GetFunctionList` function list, and a PKCS#11
2.40 module works as before.

- `PyKCS11Lib.getInterfaceVersion()` and `getInterfaceList()`: the PKCS#11
  3.x interface used, and the interfaces the module offers.
- ML-DSA, HashML-DSA, SLH-DSA and HashSLH-DSA signatures, with a context
  string and hedging: `ML_DSA_Mechanism`, `HASH_ML_DSA_Mechanism`,
  `SLH_DSA_Mechanism`, `HASH_SLH_DSA_Mechanism`, and the
  `MechanismMLDSA*` / `MechanismSLHDSA*` defaults.
- ML-KEM: `Session.encapsulateKey()` and `Session.decapsulateKey()`.
- `Session.verifySignature()` and `verifySignatureInit()` / `Update()` /
  `Final()`, `wrapKeyAuthenticated()`, `unwrapKeyAuthenticated()`,
  `getSessionValidationFlags()`, `loginUser()` and `sessionCancel()`.
- Stateful hash-based signatures: `MechanismHSS*`, `MechanismXMSS*` and
  `MechanismXMSSMT*`. A stateful private key must never be copied, backed
  up and restored, or used from two tokens.
- Parameter set constants per family: `CKP_ML_DSA`, `CKP_ML_KEM`,
  `CKP_SLH_DSA` (for example `CKP_ML_DSA[CKP_ML_DSA_65]`).
- Attribute values: `CKA_PARAMETER_SET`, `CKA_ENCAPSULATE` and the other
  PKCS#11 3.x numeric and boolean attributes can be given as `int` / `bool`
  in a template. `getAttributeValue()` returns them as binary data, as in
  earlier versions, or as `int` / `bool` with `typedV3=True`.
  `unpackAttribute()`, `unpackUlong()`, `unpackBool()`,
  `unpackUlongArray()`, `unpackVersion()` and `unpackUtf8()` unpack binary
  values; `packUlongArray()` packs a `CK_ULONG` array such as
  `CKA_HSS_LMS_TYPES` for a template.

```python
#!/usr/bin/env python3

import PyKCS11

pkcs11 = PyKCS11.PyKCS11Lib()
pkcs11.load()  # PYKCS11LIB=YourPKCS11Lib
slot = pkcs11.getSlotList(tokenPresent=True)[0]
session = pkcs11.openSession(slot, PyKCS11.CKF_SERIAL_SESSION | PyKCS11.CKF_RW_SESSION)
session.login("1234")

pub, priv = session.generateKeyPair(
    [
        (PyKCS11.CKA_CLASS, PyKCS11.CKO_PUBLIC_KEY),
        (PyKCS11.CKA_KEY_TYPE, PyKCS11.CKK_ML_DSA),
        (PyKCS11.CKA_TOKEN, PyKCS11.CK_FALSE),
        (PyKCS11.CKA_VERIFY, PyKCS11.CK_TRUE),
        (PyKCS11.CKA_PARAMETER_SET, PyKCS11.CKP_ML_DSA_65),
    ],
    [
        (PyKCS11.CKA_CLASS, PyKCS11.CKO_PRIVATE_KEY),
        (PyKCS11.CKA_KEY_TYPE, PyKCS11.CKK_ML_DSA),
        (PyKCS11.CKA_TOKEN, PyKCS11.CK_FALSE),
        (PyKCS11.CKA_SIGN, PyKCS11.CK_TRUE),
    ],
    PyKCS11.MechanismMLDSAGENERATEKEYPAIR,
)
mechanism = PyKCS11.ML_DSA_Mechanism(contextData=b"my context")
signature = session.sign(priv, b"Hello World!", mechanism)
print("Verified:", session.verify(pub, b"Hello World!", signature, mechanism))

session.logout()
session.closeSession()
```

See also [samples/mldsa_signature.py](samples/mldsa_signature.py),
[samples/mlkem.py](samples/mlkem.py) and
[samples/getinterface.py](samples/getinterface.py).

Testing PQC with SoftHSM
------------------------

The SoftHSMv2 packages of the distributions do not have the post-quantum
mechanisms yet, so the tests that need them are skipped. To run them, build
SoftHSMv2 from the pinned `main` commit into a private prefix (OpenSSL 3.5
or later is needed) and create its test token:

    PREFIX=$PWD/softhsm-pqc test/build_softhsm_pqc.sh
    PREFIX=$PWD/softhsm-pqc test/reset_softHSM_pqc.sh
    export SOFTHSM2_CONF=$PWD/softhsm-pqc/softhsm2.conf
    export PYKCS11LIB=$PWD/softhsm-pqc/lib/softhsm/libsofthsm2.so  # .dylib on macOS
    make test

On macOS, set `OPENSSL_ROOT_DIR="$(brew --prefix openssl@3)"` for the build.
Nothing is installed system wide, and the system SoftHSM tokens are not
touched. The functions SoftHSM does not implement (for example
`verifySignature()` and HashML-DSA) are tested with a small fake PKCS#11
module in `test/fake_pkcs11/`, built with the C compiler when the tests run.

Licence
=======

 This file is free software; you can redistribute it and/or modify it
 under the terms of the GNU General Public License as published by
 the Free Software Foundation; either version 2 of the License, or
 (at your option) any later version.

 This program is distributed in the hope that it will be useful, but
 WITHOUT ANY WARRANTY; without even the implied warranty of
 MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 General Public License for more details.

 You should have received a copy of the GNU General Public License
 along with this program; if not, write to the Free Software
 Foundation, Inc., 51 Franklin St, Fifth Floor, Boston, MA  02110-1301 USA

Status
======

[![Coverage Status](https://coveralls.io/repos/github/LudovicRousseau/PyKCS11/badge.svg?branch=master)](https://coveralls.io/github/LudovicRousseau/PyKCS11?branch=master)

API
===
The API documentation is available at https://pkcs11wrap.sourceforge.io/api/

Installation
============

    pip install pykcs11

Unix build Howto
================
To build:

	python3 -m venv temp
	source temp/bin/activate
	pip3 install -r dev-requirements.txt
	make

To install in editable mode:

	make install

Windows build Howto
===================

Prerequisites

* Install python3 (and add "C:\Python34;C:\Python34\Scripts" to PATH
  environment variable)
* Install swig (and add swig install folder to PATH environment variable)
* Install Visual studio 2010 SDK

To install:

    nmake install
