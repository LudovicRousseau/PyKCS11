#!/usr/bin/env python3

"""
#   PKCS#11 3.x interface of a module and the PKCS#11 3.2 post-quantum
#   mechanisms of its first token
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

import PyKCS11

# PKCS#11 3.2 post-quantum mechanisms
PQC_MECHANISMS = (
    "CKM_ML_DSA_KEY_PAIR_GEN",
    "CKM_ML_DSA",
    "CKM_HASH_ML_DSA",
    "CKM_SLH_DSA_KEY_PAIR_GEN",
    "CKM_SLH_DSA",
    "CKM_ML_KEM_KEY_PAIR_GEN",
    "CKM_ML_KEM",
    "CKM_HSS_KEY_PAIR_GEN",
    "CKM_HSS",
    "CKM_XMSS_KEY_PAIR_GEN",
    "CKM_XMSS",
    "CKM_XMSSMT_KEY_PAIR_GEN",
    "CKM_XMSSMT",
)

pkcs11 = PyKCS11.PyKCS11Lib()
pkcs11.load()  # define environment variable PYKCS11LIB=YourPKCS11Lib

info = pkcs11.getInfo()
print("Library:", info.libraryDescription.strip())
major, minor = info.cryptokiVersion
print(f"C_GetInfo cryptokiVersion: {major}.{minor}")

# C_GetInterfaceList is only exported by PKCS#11 3.x modules
try:
    for name, version, flags in pkcs11.getInterfaceList():
        print(f"Interface: {name!r} {version[0]}.{version[1]} flags=0x{flags:X}")
except PyKCS11.PyKCS11Error as e:
    print("C_GetInterfaceList:", e)

# the interface PyKCS11 uses for the PKCS#11 3.x functions
# (encapsulateKey(), verifySignature(), loginUser()...). The 2.40
# functions always use the C_GetFunctionList list.
version = pkcs11.getInterfaceVersion()
if version is None:
    print("No PKCS#11 3.x interface: only the PKCS#11 2.40 functions work")
else:
    print(f"PKCS#11 3.x interface used: {version[0]}.{version[1]}")

slot = pkcs11.getSlotList(tokenPresent=True)[0]
mechanisms = pkcs11.getMechanismList(slot)
print(f"Post-quantum mechanisms of the token in slot {slot}:")
for mechanism in PQC_MECHANISMS:
    print(f"  {mechanism}: {'yes' if mechanism in mechanisms else 'no'}")
