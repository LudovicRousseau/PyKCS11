//   Copyright (C) 2004 Midori (midori -- a-t -- paipai dot net)
//   Copyright (C) 2008-2025 Ludovic Rousseau <ludovic.rousseau@free.fr>
//
// This file is free software; you can redistribute it and/or modify it
// under the terms of the GNU General Public License as published by
// the Free Software Foundation; either version 2 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful, but
// WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
// General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with this program; if not, write to the Free Software
// Foundation, Inc., 51 Franklin St, Fifth Floor, Boston, MA  02110-1301 USA.


#pragma once

#include "opensc/pkcs11.h"
#include "ck_attribute_smart.h"

#ifndef SWIG

	typedef CK_ATTRIBUTE CK_ATTRIBUTE_INTERNAL;
#ifdef WIN32
	#pragma warning(disable: 4800 4244)
#include <windows.h>
#endif
	#include <vector>

	using namespace std;

#endif

class CPKCS11Lib
{
#ifdef WIN32
	HMODULE m_hLib;
#else
	void *m_hLib;
#endif
	CK_FUNCTION_LIST* m_pFunc;
#ifndef SWIG
	// PKCS#11 3.x function lists from C_GetInterface, used only by the
	// 3.x functions. All 2.40 functions keep using m_pFunc from
	// C_GetFunctionList, whatever the module offers.
	CK_FUNCTION_LIST_3_0* m_pFunc30;
	CK_FUNCTION_LIST_3_2* m_pFunc32;
	CK_VERSION m_InterfaceVersion;
	CK_FLAGS m_InterfaceFlags;
	CK_C_GetInterfaceList m_pC_GetInterfaceList;

	void LoadInterface();
	void ResetInterface();
#endif

public:
	CPKCS11Lib(void);
	~CPKCS11Lib(void);
	CK_RV Load(const char* szLib);
	bool Unload();
	void Duplicate(CPKCS11Lib *ref);

	// version of the 3.x function list, CKR_FUNCTION_NOT_SUPPORTED if none
	CK_RV GetInterfaceVersion(CK_VERSION* pVersion);

	// names (each terminated by a NUL byte), versions (major << 8 | minor)
	// and flags of the interfaces offered by the module
	CK_RV C_GetInterfaceList(
		vector<unsigned char>& interfaceNames,
		vector<unsigned long>& interfaceVersions,
		vector<unsigned long>& interfaceFlags);

	CK_RV C_Initialize();
	CK_RV C_Finalize();
	CK_RV C_GetInfo(CK_INFO* pInfo);
	CK_RV C_GetSlotList(unsigned char tokenPresent, vector<unsigned long>& slotList);

	CK_RV C_GetSlotInfo(unsigned long slotID,CK_SLOT_INFO* pInfo);

	CK_RV C_GetTokenInfo(unsigned long slotID,CK_TOKEN_INFO* pInfo);

#ifdef SWIG
%apply (char *STRING, int LENGTH) { (char* pPin, unsigned long ulPinLen),
									(char* pOldPin, unsigned long ulOldLen),
									(char* pNewPin, unsigned long ulNewLen) };
%apply (char *STRING) { (char* pLabel) };

#endif
	CK_RV C_InitToken(unsigned long slotID,
		vector<unsigned char> pin,
		const char* pLabel);

	CK_RV C_InitPIN(
		CK_SESSION_HANDLE hSession,
		vector<unsigned char> pin);

	CK_RV C_SetPIN(
		CK_SESSION_HANDLE hSession,
		vector<unsigned char> OldPin,
		vector<unsigned char> NewPin);

	CK_RV C_OpenSession(
		unsigned long slotID,
		unsigned long flags,
		CK_SESSION_HANDLE& outhSession);

	CK_RV C_CloseSession(CK_SESSION_HANDLE hSession);

	CK_RV C_CloseAllSessions(unsigned long slotID);

	CK_RV C_GetSessionInfo(
		CK_SESSION_HANDLE hSession,
		CK_SESSION_INFO* pInfo);

	CK_RV C_Login(
		CK_SESSION_HANDLE hSession,
		unsigned long userType,
		vector<unsigned char> pin);
#ifdef SWIG
%clear (char* pPin, unsigned long ulPinLen),
	(char* pOldPin, unsigned long ulOldLen),
	(char* pNewPin, unsigned long ulNewLen) ;
%clear (char* pLabel);
#endif

	CK_RV C_Logout(CK_SESSION_HANDLE hSession);

	CK_RV C_CreateObject(
		CK_SESSION_HANDLE hSession,
		vector<CK_ATTRIBUTE_SMART> Template,
		CK_OBJECT_HANDLE& outhObject);

	CK_RV C_DestroyObject(
		CK_SESSION_HANDLE hSession,
		CK_OBJECT_HANDLE hObject);

	CK_RV C_GetObjectSize(
		CK_SESSION_HANDLE hSession,
		CK_OBJECT_HANDLE hObject,
		unsigned long* pulSize);

	CK_RV C_GetAttributeValue(
		CK_SESSION_HANDLE hSession,
		CK_OBJECT_HANDLE hObject,
		vector<CK_ATTRIBUTE_SMART> &Template);

	CK_RV C_SetAttributeValue(
		CK_SESSION_HANDLE hSession,
		CK_OBJECT_HANDLE hObject,
		vector<CK_ATTRIBUTE_SMART> Template);

	CK_RV C_FindObjectsInit(
		CK_SESSION_HANDLE hSession,
		vector<CK_ATTRIBUTE_SMART> &Template);

	CK_RV C_FindObjects(
		CK_SESSION_HANDLE hSession,
		vector<unsigned long> &objectsList);

	CK_RV C_FindObjectsFinal(CK_SESSION_HANDLE hSession);

	CK_RV C_EncryptInit(
		CK_SESSION_HANDLE hSession,
		CK_MECHANISM* pMechanism,
		CK_OBJECT_HANDLE hKey);

	CK_RV C_Encrypt(
		CK_SESSION_HANDLE hSession,
		vector<unsigned char> inData,
		vector<unsigned char> &outEncryptedData);

	CK_RV C_EncryptUpdate(
		CK_SESSION_HANDLE hSession,
		vector<unsigned char> inData,
		vector<unsigned char> &outEncryptedData);

	CK_RV C_EncryptFinal(
		CK_SESSION_HANDLE hSession,
		vector<unsigned char> &outEncryptedData);

	CK_RV C_DecryptInit(
		CK_SESSION_HANDLE hSession,
		CK_MECHANISM* pMechanism,
		CK_OBJECT_HANDLE hKey);

	CK_RV C_Decrypt(
		CK_SESSION_HANDLE hSession,
		vector<unsigned char> inEncryptedData,
		vector<unsigned char> &outData);

	CK_RV C_DecryptUpdate(
		CK_SESSION_HANDLE hSession,
		vector<unsigned char> inEncryptedData,
		vector<unsigned char> &outData);

	CK_RV C_DecryptFinal(
		CK_SESSION_HANDLE hSession,
		vector<unsigned char> &outData);

	CK_RV C_DigestInit(
		CK_SESSION_HANDLE hSession,
		CK_MECHANISM* pMechanism);

	CK_RV C_Digest(
		CK_SESSION_HANDLE hSession,
		vector<unsigned char> inData,
		vector<unsigned char> &outDigest);

	CK_RV C_DigestUpdate(
		CK_SESSION_HANDLE hSession,
		vector<unsigned char> inData);

	CK_RV C_DigestKey(
		CK_SESSION_HANDLE hSession,
		CK_OBJECT_HANDLE hKey);

	CK_RV C_DigestFinal(
		CK_SESSION_HANDLE hSession,
		vector<unsigned char> &outDigest);

	CK_RV C_SignInit(
		CK_SESSION_HANDLE hSession,
		CK_MECHANISM* pMechanism,
		CK_OBJECT_HANDLE hKey);

	CK_RV C_Sign(
		CK_SESSION_HANDLE hSession,
		vector<unsigned char> inData,
		vector<unsigned char> &outSignature);

	CK_RV C_SignUpdate(
		CK_SESSION_HANDLE hSession,
		vector<unsigned char> inData);

	CK_RV C_SignFinal(
		CK_SESSION_HANDLE hSession,
		vector<unsigned char> &outSignature);

	CK_RV C_VerifyInit(
		CK_SESSION_HANDLE hSession,
		CK_MECHANISM* pMechanism,
		CK_OBJECT_HANDLE hKey);

	CK_RV C_Verify(
		CK_SESSION_HANDLE hSession,
		vector<unsigned char> inData,
		vector<unsigned char> inSignature);

	CK_RV C_VerifyUpdate(
		CK_SESSION_HANDLE hSession,
		vector<unsigned char> inData);

	CK_RV C_VerifyFinal(
		CK_SESSION_HANDLE hSession,
		vector<unsigned char> inSignature);

	CK_RV C_GenerateKey(
		CK_SESSION_HANDLE hSession,
		CK_MECHANISM* pMechanism,
		vector<CK_ATTRIBUTE_SMART> Template,
		CK_OBJECT_HANDLE & outhKey);

	CK_RV C_GenerateKeyPair(
		CK_SESSION_HANDLE hSession,
		CK_MECHANISM* pMechanism,
		vector<CK_ATTRIBUTE_SMART> PublicKeyTemplate,
		vector<CK_ATTRIBUTE_SMART> PrivateKeyTemplate,
		CK_OBJECT_HANDLE& outhPublicKey,
		CK_OBJECT_HANDLE& outhPrivateKey );

	CK_RV C_WrapKey(
		CK_SESSION_HANDLE hSession,
		CK_MECHANISM* pMechanism,
		CK_OBJECT_HANDLE hWrappingKey,
		CK_OBJECT_HANDLE hKey,
		vector<unsigned char> &WrappedKey);

	CK_RV C_UnwrapKey(
		CK_SESSION_HANDLE hSession,
		CK_MECHANISM* pMechanism,
		CK_OBJECT_HANDLE hUnwrappingKey,
		vector<unsigned char> WrappedKey,
		vector<CK_ATTRIBUTE_SMART> Template,
		CK_OBJECT_HANDLE & outhKey);

    CK_RV C_DeriveKey(
        CK_SESSION_HANDLE hSession,
        CK_MECHANISM *pMechanism,
        CK_OBJECT_HANDLE hBaseKey,
        vector<CK_ATTRIBUTE_SMART> Template,
        CK_OBJECT_HANDLE & outkey);

	CK_RV C_SeedRandom(
		CK_SESSION_HANDLE hSession,
		vector<unsigned char> Seed);

	CK_RV C_GenerateRandom(
		CK_SESSION_HANDLE hSession,
		vector<unsigned char> &RandomData);

	CK_RV C_WaitForSlotEvent(
		unsigned long flags,
		unsigned long * INOUT);

	CK_RV C_GetMechanismList(
		unsigned long slotID,
		vector<unsigned long> &mechanismList);

	CK_RV C_GetMechanismInfo(
		unsigned long slotID,
		unsigned long type,
		CK_MECHANISM_INFO* pInfo);

	// PKCS#11 3.2 functions. They use the 3.2 function list from
	// C_GetInterface and return CKR_FUNCTION_NOT_SUPPORTED when the
	// module offers no 3.2 interface.

	// call with an empty Ciphertext to get its size, as for C_WrapKey
	CK_RV C_EncapsulateKey(
		CK_SESSION_HANDLE hSession,
		CK_MECHANISM* pMechanism,
		CK_OBJECT_HANDLE hPublicKey,
		vector<CK_ATTRIBUTE_SMART> Template,
		vector<unsigned char> &Ciphertext,
		CK_OBJECT_HANDLE & outhKey);

	CK_RV C_DecapsulateKey(
		CK_SESSION_HANDLE hSession,
		CK_MECHANISM* pMechanism,
		CK_OBJECT_HANDLE hPrivateKey,
		vector<CK_ATTRIBUTE_SMART> Template,
		vector<unsigned char> Ciphertext,
		CK_OBJECT_HANDLE & outhKey);

	// signature given at init, result returned by C_VerifySignature or
	// C_VerifySignatureFinal
	CK_RV C_VerifySignatureInit(
		CK_SESSION_HANDLE hSession,
		CK_MECHANISM* pMechanism,
		CK_OBJECT_HANDLE hKey,
		vector<unsigned char> inSignature);

	CK_RV C_VerifySignature(
		CK_SESSION_HANDLE hSession,
		vector<unsigned char> inData);

	CK_RV C_VerifySignatureUpdate(
		CK_SESSION_HANDLE hSession,
		vector<unsigned char> inData);

	CK_RV C_VerifySignatureFinal(CK_SESSION_HANDLE hSession);

	// call with an empty WrappedKey to get its size, as for C_WrapKey
	CK_RV C_WrapKeyAuthenticated(
		CK_SESSION_HANDLE hSession,
		CK_MECHANISM* pMechanism,
		CK_OBJECT_HANDLE hWrappingKey,
		CK_OBJECT_HANDLE hKey,
		vector<unsigned char> AssociatedData,
		vector<unsigned char> &WrappedKey);

	CK_RV C_UnwrapKeyAuthenticated(
		CK_SESSION_HANDLE hSession,
		CK_MECHANISM* pMechanism,
		CK_OBJECT_HANDLE hUnwrappingKey,
		vector<unsigned char> WrappedKey,
		vector<CK_ATTRIBUTE_SMART> Template,
		vector<unsigned char> AssociatedData,
		CK_OBJECT_HANDLE & outhKey);

	CK_RV C_GetSessionValidationFlags(
		CK_SESSION_HANDLE hSession,
		unsigned long type,
		unsigned long * INOUT);

	// PKCS#11 3.0 functions, through the 3.0 (or 3.2) function list from
	// C_GetInterface; CKR_FUNCTION_NOT_SUPPORTED without a 3.x interface.
	CK_RV C_LoginUser(
		CK_SESSION_HANDLE hSession,
		unsigned long userType,
		vector<unsigned char> pin,
		vector<unsigned char> username);

	CK_RV C_SessionCancel(
		CK_SESSION_HANDLE hSession,
		unsigned long flags);

};
