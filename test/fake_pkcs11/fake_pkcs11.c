/*
 * Minimal fake PKCS#11 module for the PyKCS11 test suite.
 *
 * It implements no cryptography. It exists to test how PyKCS11 talks to a
 * module:
 * - which function list each PyKCS11 call goes through: every entry of the
 *   2.40 list (from C_GetFunctionList) and of the 3.2 list (from
 *   C_GetInterface) increments its own counter, readable with
 *   fake_pkcs11_get_counters();
 * - how PyKCS11 behaves with a module that has no C_GetInterface
 *   (FAKE_ONLY_240) or whose C_GetInterface fails (FAKE_INTERFACE_FAILS);
 * - which mechanism parameters PyKCS11 passes to C_SignInit, for
 *   mechanisms no PQC soft token implements yet (HashML-DSA...), read
 *   with fake_pkcs11_last_sign_init(). C_Sign returns "fake signature".
 *
 * Functions that are not implemented return CKR_FUNCTION_NOT_SUPPORTED.
 *
 * Build: see test/fake_pkcs11/build.py
 */

#include <stddef.h>
#include <string.h>

#include "pkcs11.h"

#define FAKE_SLOT_ID 1
#define FAKE_SESSION_HANDLE 1

static int initialized = 0;
static CK_ULONG calls_240 = 0;
static CK_ULONG calls_32 = 0;

/* ---------- implementations shared by both function lists ---------- */

static void pad(CK_UTF8CHAR *dst, size_t len, const char *src)
{
	size_t n = strlen(src);
	memset(dst, ' ', len);
	memcpy(dst, src, n < len ? n : len);
}

static CK_RV impl_Initialize(void *pInitArgs)
{
	(void)pInitArgs;
	if (initialized)
		return CKR_CRYPTOKI_ALREADY_INITIALIZED;
	initialized = 1;
	return CKR_OK;
}

static CK_RV impl_Finalize(void *pReserved)
{
	(void)pReserved;
	if (!initialized)
		return CKR_CRYPTOKI_NOT_INITIALIZED;
	initialized = 0;
	return CKR_OK;
}

static CK_RV impl_GetInfo(CK_INFO *pInfo)
{
	if (!initialized)
		return CKR_CRYPTOKI_NOT_INITIALIZED;
	if (pInfo == NULL)
		return CKR_ARGUMENTS_BAD;
	memset(pInfo, 0, sizeof(*pInfo));
	pInfo->cryptokiVersion.major = 3;
	pInfo->cryptokiVersion.minor = 2;
	pad(pInfo->manufacturerID, sizeof(pInfo->manufacturerID), "PyKCS11 test");
	pad(pInfo->libraryDescription, sizeof(pInfo->libraryDescription),
		"fake PKCS#11 module");
	pInfo->libraryVersion.major = 1;
	return CKR_OK;
}

static CK_RV impl_GetSlotList(CK_BBOOL tokenPresent, CK_SLOT_ID *pSlotList,
	CK_ULONG *pulCount)
{
	(void)tokenPresent;
	if (!initialized)
		return CKR_CRYPTOKI_NOT_INITIALIZED;
	if (pulCount == NULL)
		return CKR_ARGUMENTS_BAD;
	if (pSlotList == NULL)
	{
		*pulCount = 1;
		return CKR_OK;
	}
	if (*pulCount < 1)
	{
		*pulCount = 1;
		return CKR_BUFFER_TOO_SMALL;
	}
	pSlotList[0] = FAKE_SLOT_ID;
	*pulCount = 1;
	return CKR_OK;
}

static CK_RV impl_GetSlotInfo(CK_SLOT_ID slotID, CK_SLOT_INFO *pInfo)
{
	if (!initialized)
		return CKR_CRYPTOKI_NOT_INITIALIZED;
	if (slotID != FAKE_SLOT_ID)
		return CKR_SLOT_ID_INVALID;
	if (pInfo == NULL)
		return CKR_ARGUMENTS_BAD;
	memset(pInfo, 0, sizeof(*pInfo));
	pad(pInfo->slotDescription, sizeof(pInfo->slotDescription), "fake slot");
	pad(pInfo->manufacturerID, sizeof(pInfo->manufacturerID), "PyKCS11 test");
	pInfo->flags = CKF_TOKEN_PRESENT;
	return CKR_OK;
}

static CK_RV impl_GetTokenInfo(CK_SLOT_ID slotID, CK_TOKEN_INFO *pInfo)
{
	if (!initialized)
		return CKR_CRYPTOKI_NOT_INITIALIZED;
	if (slotID != FAKE_SLOT_ID)
		return CKR_SLOT_ID_INVALID;
	if (pInfo == NULL)
		return CKR_ARGUMENTS_BAD;
	memset(pInfo, 0, sizeof(*pInfo));
	pad(pInfo->label, sizeof(pInfo->label), "fake token");
	pad(pInfo->manufacturerID, sizeof(pInfo->manufacturerID), "PyKCS11 test");
	pad(pInfo->model, sizeof(pInfo->model), "fake");
	pad((CK_UTF8CHAR *)pInfo->serialNumber, sizeof(pInfo->serialNumber), "0001");
	pad((CK_UTF8CHAR *)pInfo->utcTime, sizeof(pInfo->utcTime), "");
	pInfo->flags = CKF_TOKEN_INITIALIZED;
	pInfo->ulMaxPinLen = 32;
	pInfo->ulMinPinLen = 4;
	return CKR_OK;
}

static CK_RV impl_GetMechanismList(CK_SLOT_ID slotID,
	CK_MECHANISM_TYPE *pMechanismList, CK_ULONG *pulCount)
{
	(void)pMechanismList;
	if (!initialized)
		return CKR_CRYPTOKI_NOT_INITIALIZED;
	if (slotID != FAKE_SLOT_ID)
		return CKR_SLOT_ID_INVALID;
	if (pulCount == NULL)
		return CKR_ARGUMENTS_BAD;
	*pulCount = 0;
	return CKR_OK;
}

static CK_RV impl_OpenSession(CK_SLOT_ID slotID, CK_FLAGS flags,
	void *pApplication, CK_NOTIFY Notify, CK_SESSION_HANDLE *phSession)
{
	(void)pApplication;
	(void)Notify;
	if (!initialized)
		return CKR_CRYPTOKI_NOT_INITIALIZED;
	if (slotID != FAKE_SLOT_ID)
		return CKR_SLOT_ID_INVALID;
	if (!(flags & CKF_SERIAL_SESSION))
		return CKR_SESSION_PARALLEL_NOT_SUPPORTED;
	if (phSession == NULL)
		return CKR_ARGUMENTS_BAD;
	*phSession = FAKE_SESSION_HANDLE;
	return CKR_OK;
}

static CK_RV impl_CloseSession(CK_SESSION_HANDLE hSession)
{
	if (!initialized)
		return CKR_CRYPTOKI_NOT_INITIALIZED;
	if (hSession != FAKE_SESSION_HANDLE)
		return CKR_SESSION_HANDLE_INVALID;
	return CKR_OK;
}

static CK_RV impl_CloseAllSessions(CK_SLOT_ID slotID)
{
	if (!initialized)
		return CKR_CRYPTOKI_NOT_INITIALIZED;
	if (slotID != FAKE_SLOT_ID)
		return CKR_SLOT_ID_INVALID;
	return CKR_OK;
}

/* Last mechanism given to C_SignInit, for the mechanism parameter tests.
 * CK_SIGN_ADDITIONAL_CONTEXT and CK_HASH_SIGN_ADDITIONAL_CONTEXT are
 * decoded field by field so a test can check what PyKCS11 passed. */
static CK_MECHANISM_TYPE last_mechanism = 0;
static CK_ULONG last_param_len = 0;
static CK_ULONG last_hedge = 0;
static CK_BYTE last_context[256];
static CK_ULONG last_context_len = 0;
static CK_ULONG last_hash = 0;

#define FAKE_SIGNATURE "fake signature"

static CK_RV impl_SignInit(CK_SESSION_HANDLE hSession, CK_MECHANISM *pMechanism,
	CK_OBJECT_HANDLE hKey)
{
	(void)hKey;
	if (!initialized)
		return CKR_CRYPTOKI_NOT_INITIALIZED;
	if (hSession != FAKE_SESSION_HANDLE)
		return CKR_SESSION_HANDLE_INVALID;
	if (pMechanism == NULL)
		return CKR_ARGUMENTS_BAD;

	last_mechanism = pMechanism->mechanism;
	last_param_len = pMechanism->ulParameterLen;
	last_hedge = 0;
	last_context_len = 0;
	last_hash = 0;

	if (pMechanism->pParameter
		&& (pMechanism->ulParameterLen == sizeof(CK_SIGN_ADDITIONAL_CONTEXT)
		|| pMechanism->ulParameterLen == sizeof(CK_HASH_SIGN_ADDITIONAL_CONTEXT)))
	{
		/* both structures start with hedgeVariant, pContext, ulContextLen */
		CK_SIGN_ADDITIONAL_CONTEXT *p = pMechanism->pParameter;
		last_hedge = p->hedgeVariant;
		last_context_len = p->ulContextLen;
		if (p->pContext && p->ulContextLen <= sizeof(last_context))
			memcpy(last_context, p->pContext, p->ulContextLen);
		if (pMechanism->ulParameterLen == sizeof(CK_HASH_SIGN_ADDITIONAL_CONTEXT))
			last_hash = ((CK_HASH_SIGN_ADDITIONAL_CONTEXT *)p)->hash;
	}
	return CKR_OK;
}

static CK_RV impl_Sign(CK_SESSION_HANDLE hSession, CK_BYTE *pData,
	CK_ULONG ulDataLen, CK_BYTE *pSignature, CK_ULONG *pulSignatureLen)
{
	(void)pData;
	(void)ulDataLen;
	if (!initialized)
		return CKR_CRYPTOKI_NOT_INITIALIZED;
	if (hSession != FAKE_SESSION_HANDLE)
		return CKR_SESSION_HANDLE_INVALID;
	if (pulSignatureLen == NULL)
		return CKR_ARGUMENTS_BAD;
	if (pSignature == NULL)
	{
		*pulSignatureLen = sizeof(FAKE_SIGNATURE) - 1;
		return CKR_OK;
	}
	if (*pulSignatureLen < sizeof(FAKE_SIGNATURE) - 1)
	{
		*pulSignatureLen = sizeof(FAKE_SIGNATURE) - 1;
		return CKR_BUFFER_TOO_SMALL;
	}
	memcpy(pSignature, FAKE_SIGNATURE, sizeof(FAKE_SIGNATURE) - 1);
	*pulSignatureLen = sizeof(FAKE_SIGNATURE) - 1;
	return CKR_OK;
}

/* ---------- one counting wrapper per list and function ---------- */

#define WRAP(name, counter, params, args) \
	static CK_RV counter##_##name params \
	{ \
		counter++; \
		return impl_##name args; \
	}

#define WRAP_BOTH(name, params, args) \
	WRAP(name, calls_240, params, args) \
	WRAP(name, calls_32, params, args)

WRAP_BOTH(Initialize, (void *a), (a))
WRAP_BOTH(Finalize, (void *a), (a))
WRAP_BOTH(GetInfo, (CK_INFO *a), (a))
WRAP_BOTH(GetSlotList, (CK_BBOOL a, CK_SLOT_ID *b, CK_ULONG *c), (a, b, c))
WRAP_BOTH(GetSlotInfo, (CK_SLOT_ID a, CK_SLOT_INFO *b), (a, b))
WRAP_BOTH(GetTokenInfo, (CK_SLOT_ID a, CK_TOKEN_INFO *b), (a, b))
WRAP_BOTH(GetMechanismList,
	(CK_SLOT_ID a, CK_MECHANISM_TYPE *b, CK_ULONG *c), (a, b, c))
WRAP_BOTH(OpenSession,
	(CK_SLOT_ID a, CK_FLAGS b, void *c, CK_NOTIFY d, CK_SESSION_HANDLE *e),
	(a, b, c, d, e))
WRAP_BOTH(CloseSession, (CK_SESSION_HANDLE a), (a))
WRAP_BOTH(CloseAllSessions, (CK_SLOT_ID a), (a))
WRAP_BOTH(SignInit,
	(CK_SESSION_HANDLE a, CK_MECHANISM *b, CK_OBJECT_HANDLE c), (a, b, c))
WRAP_BOTH(Sign,
	(CK_SESSION_HANDLE a, CK_BYTE *b, CK_ULONG c, CK_BYTE *d, CK_ULONG *e),
	(a, b, c, d, e))

/*
 * Every entry that is not implemented points to one of these. They are
 * called through a function pointer of another type; the arguments are
 * ignored and only CK_RV is returned, which works with the C calling
 * conventions of the platforms the test suite runs on (test only).
 */
static CK_RV calls_240_not_supported(void)
{
	calls_240++;
	return CKR_FUNCTION_NOT_SUPPORTED;
}

static CK_RV calls_32_not_supported(void)
{
	calls_32++;
	return CKR_FUNCTION_NOT_SUPPORTED;
}

/* ---------- function lists ---------- */

static CK_FUNCTION_LIST list_240;
static CK_FUNCTION_LIST_3_2 list_32;
static int lists_ready = 0;

static void fill_not_supported(void *list, size_t first, size_t size,
	CK_RV (*stub)(void))
{
	size_t offset;
	for (offset = first; offset + sizeof(stub) <= size; offset += sizeof(stub))
		memcpy((char *)list + offset, &stub, sizeof(stub));
}

#define SET_BOTH(name) \
	list_240.C_##name = calls_240_##name; \
	list_32.C_##name = calls_32_##name;

CK_RV C_GetFunctionList(CK_FUNCTION_LIST **ppFunctionList);

static void init_lists(void)
{
	if (lists_ready)
		return;

	fill_not_supported(&list_240, offsetof(CK_FUNCTION_LIST, C_Initialize),
		sizeof(list_240), calls_240_not_supported);
	fill_not_supported(&list_32, offsetof(CK_FUNCTION_LIST_3_2, C_Initialize),
		sizeof(list_32), calls_32_not_supported);

	list_240.version.major = 2;
	list_240.version.minor = 40;
	list_32.version.major = 3;
	list_32.version.minor = 2;

	SET_BOTH(Initialize)
	SET_BOTH(Finalize)
	SET_BOTH(GetInfo)
	SET_BOTH(GetSlotList)
	SET_BOTH(GetSlotInfo)
	SET_BOTH(GetTokenInfo)
	SET_BOTH(GetMechanismList)
	SET_BOTH(OpenSession)
	SET_BOTH(CloseSession)
	SET_BOTH(CloseAllSessions)
	SET_BOTH(SignInit)
	SET_BOTH(Sign)

	list_240.C_GetFunctionList = C_GetFunctionList;
	list_32.C_GetFunctionList = C_GetFunctionList;

	lists_ready = 1;
}

/* ---------- exported symbols ---------- */

CK_RV C_GetFunctionList(CK_FUNCTION_LIST **ppFunctionList)
{
	if (ppFunctionList == NULL)
		return CKR_ARGUMENTS_BAD;
	init_lists();
	*ppFunctionList = &list_240;
	return CKR_OK;
}

#ifndef FAKE_ONLY_240
#ifndef FAKE_INTERFACE_FAILS
static CK_INTERFACE interface_32 = {
	(CK_UTF8CHAR *)"PKCS 11", &list_32, CKF_INTERFACE_FORK_SAFE
};
#endif

CK_RV C_GetInterfaceList(CK_INTERFACE *pInterfacesList, CK_ULONG *pulCount)
{
#ifdef FAKE_INTERFACE_FAILS
	(void)pInterfacesList;
	(void)pulCount;
	return CKR_GENERAL_ERROR;
#else
	if (pulCount == NULL)
		return CKR_ARGUMENTS_BAD;
	init_lists();
	if (pInterfacesList == NULL)
	{
		*pulCount = 1;
		return CKR_OK;
	}
	if (*pulCount < 1)
	{
		*pulCount = 1;
		return CKR_BUFFER_TOO_SMALL;
	}
	pInterfacesList[0] = interface_32;
	*pulCount = 1;
	return CKR_OK;
#endif
}

CK_RV C_GetInterface(CK_UTF8CHAR *pInterfaceName, CK_VERSION *pVersion,
	CK_INTERFACE **ppInterface, CK_FLAGS flags)
{
#ifdef FAKE_INTERFACE_FAILS
	(void)pInterfaceName;
	(void)pVersion;
	(void)ppInterface;
	(void)flags;
	return CKR_GENERAL_ERROR;
#else
	if (ppInterface == NULL)
		return CKR_ARGUMENTS_BAD;
	if (pInterfaceName != NULL
		&& strcmp((const char *)pInterfaceName, "PKCS 11") != 0)
		return CKR_ARGUMENTS_BAD;
	if (pVersion != NULL && (pVersion->major != 3 || pVersion->minor != 2))
		return CKR_ARGUMENTS_BAD;
	if (flags & ~interface_32.flags)
		return CKR_ARGUMENTS_BAD;
	init_lists();
	*ppInterface = &interface_32;
	return CKR_OK;
#endif
}
#endif /* FAKE_ONLY_240 */

/* Test hooks, read with ctypes. */
void fake_pkcs11_get_counters(CK_ULONG *pCalls240, CK_ULONG *pCalls32)
{
	if (pCalls240)
		*pCalls240 = calls_240;
	if (pCalls32)
		*pCalls32 = calls_32;
}

void fake_pkcs11_reset_counters(void)
{
	calls_240 = 0;
	calls_32 = 0;
}

/* Test hook: what the last C_SignInit received. pContext must hold 256
 * bytes. */
void fake_pkcs11_last_sign_init(CK_MECHANISM_TYPE *pMechanism,
	CK_ULONG *pParamLen, CK_ULONG *pHedge, CK_BYTE *pContext,
	CK_ULONG *pContextLen, CK_ULONG *pHash)
{
	*pMechanism = last_mechanism;
	*pParamLen = last_param_len;
	*pHedge = last_hedge;
	*pContextLen = last_context_len;
	if (last_context_len <= sizeof(last_context))
		memcpy(pContext, last_context, last_context_len);
	*pHash = last_hash;
}
