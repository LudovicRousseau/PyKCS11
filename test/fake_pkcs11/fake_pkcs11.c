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
 * - what PyKCS11 passes to C_EncapsulateKey / C_DecapsulateKey (3.2 list
 *   only), read with fake_pkcs11_last_kem();
 * - what PyKCS11 passes to the other 3.x functions (3.2 list only), read
 *   with fake_pkcs11_last_call();
 * - how PyKCS11 generates and uses stateful hash-based signature keys
 *   (HSS, XMSS, XMSS^MT: C_GenerateKeyPair, C_GetAttributeValue and
 *   C_Sign), read with fake_pkcs11_last_stateful().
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
	/* PyKCS11 maps CK_UNAVAILABLE_INFORMATION to -1 */
	pInfo->ulMaxSessionCount = CK_UNAVAILABLE_INFORMATION;
	pInfo->ulMaxRwSessionCount = CK_UNAVAILABLE_INFORMATION;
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

/* Stateful hash-based signatures (HSS, XMSS, XMSS^MT). C_GenerateKeyPair
 * accepts CKM_HSS_KEY_PAIR_GEN, CKM_XMSS_KEY_PAIR_GEN and
 * CKM_XMSSMT_KEY_PAIR_GEN. It checks the scheme attributes the way a token
 * would, records the templates (read with fake_pkcs11_last_stateful()) and
 * creates FAKE_STATEFUL_PUBLIC_KEY and FAKE_STATEFUL_PRIVATE_KEY with
 * FAKE_STATEFUL_SIGNATURES one-time keys:
 * - HSS: CKA_HSS_LEVELS, CKA_HSS_LMS_TYPES and CKA_HSS_LMOTS_TYPES in the
 *   private key template (spec 6.65.4);
 * - XMSS, XMSS^MT: a CK_ULONG CKA_PARAMETER_SET in the public key
 *   template (spec 6.66.6 and 6.66.7). The spec names CKR_KEY_EXHAUSTED
 *   for HSS only; the fake module also returns it for XMSS keys.
 * Each C_Sign with the signature mechanism of the key type (CKM_HSS,
 * CKM_XMSS, CKM_XMSSMT) that returns a signature uses one one-time key;
 * C_Sign returns CKR_KEY_EXHAUSTED when none are left. C_GetAttributeValue
 * returns the attributes of the two keys. */
#define FAKE_STATEFUL_PUBLIC_KEY 0x201
#define FAKE_STATEFUL_PRIVATE_KEY 0x202
#define FAKE_STATEFUL_SIGNATURES 2
#define FAKE_HSS_MAX_LEVELS 8
#define FAKE_STATEFUL_MAX_ATTRS 16
#define FAKE_STATEFUL_PUBLIC_VALUE "fake stateful public key"

typedef struct {
	CK_MECHANISM_TYPE mechanism;    /* key pair generation mechanism */
	CK_KEY_TYPE key_type;
	CK_ULONG pub_count;
	CK_ATTRIBUTE_TYPE pub_types[FAKE_STATEFUL_MAX_ATTRS];
	CK_ULONG priv_count;
	CK_ATTRIBUTE_TYPE priv_types[FAKE_STATEFUL_MAX_ATTRS];
	CK_ULONG levels;                /* HSS only */
	CK_ULONG lms_types[FAKE_HSS_MAX_LEVELS];
	CK_ULONG lmots_types[FAKE_HSS_MAX_LEVELS];
	CK_ULONG parameter_set;         /* XMSS and XMSS^MT only */
	CK_ULONG keys_remaining;
	CK_ULONG signatures;            /* C_Sign calls that used a one-time key */
} FAKE_STATEFUL;

static FAKE_STATEFUL stateful;
static CK_OBJECT_HANDLE last_sign_key = 0;

/* key type that a stateful signature mechanism needs, 0 for others */
static CK_KEY_TYPE stateful_key_type(CK_MECHANISM_TYPE mechanism)
{
	switch (mechanism)
	{
	case CKM_HSS:
		return CKK_HSS;
	case CKM_XMSS:
		return CKK_XMSS;
	case CKM_XMSSMT:
		return CKK_XMSSMT;
	default:
		return 0;
	}
}

/* key type that a stateful key pair generation mechanism creates */
static CK_KEY_TYPE stateful_generated_key_type(CK_MECHANISM_TYPE mechanism)
{
	switch (mechanism)
	{
	case CKM_HSS_KEY_PAIR_GEN:
		return CKK_HSS;
	case CKM_XMSS_KEY_PAIR_GEN:
		return CKK_XMSS;
	case CKM_XMSSMT_KEY_PAIR_GEN:
		return CKK_XMSSMT;
	default:
		return 0;
	}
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
	if (!initialized)
		return CKR_CRYPTOKI_NOT_INITIALIZED;
	if (hSession != FAKE_SESSION_HANDLE)
		return CKR_SESSION_HANDLE_INVALID;
	if (pMechanism == NULL)
		return CKR_ARGUMENTS_BAD;

	last_sign_key = hKey;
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
	if (stateful_key_type(last_mechanism))
	{
		if (last_sign_key != FAKE_STATEFUL_PRIVATE_KEY || stateful.mechanism == 0)
			return CKR_KEY_HANDLE_INVALID;
		if (stateful.key_type != stateful_key_type(last_mechanism))
			return CKR_KEY_TYPE_INCONSISTENT;
		if (stateful.keys_remaining == 0)
			return CKR_KEY_EXHAUSTED;
	}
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
	if (stateful_key_type(last_mechanism))
	{
		stateful.keys_remaining--;
		stateful.signatures++;
	}
	return CKR_OK;
}

static CK_ATTRIBUTE *find_attribute(CK_ATTRIBUTE *pTemplate, CK_ULONG ulCount,
	CK_ATTRIBUTE_TYPE type)
{
	CK_ULONG i;
	for (i = 0; i < ulCount; i++)
		if (pTemplate[i].type == type)
			return &pTemplate[i];
	return NULL;
}

/* copy a CK_ULONG array attribute with one entry per level */
static CK_RV hss_levels_array(CK_ATTRIBUTE *pTemplate, CK_ULONG ulCount,
	CK_ATTRIBUTE_TYPE type, CK_ULONG *dst)
{
	CK_ATTRIBUTE *a = find_attribute(pTemplate, ulCount, type);
	if (a == NULL || a->pValue == NULL)
		return CKR_TEMPLATE_INCOMPLETE;
	if (a->ulValueLen != stateful.levels * sizeof(CK_ULONG))
		return CKR_TEMPLATE_INCONSISTENT;
	memcpy(dst, a->pValue, a->ulValueLen);
	return CKR_OK;
}

/* HSS: the scheme is given in the private key template (spec 6.65.4) */
static CK_RV hss_scheme(CK_ATTRIBUTE *pTemplate, CK_ULONG ulCount)
{
	CK_ATTRIBUTE *levels;
	CK_RV rv;

	levels = find_attribute(pTemplate, ulCount, CKA_HSS_LEVELS);
	if (levels == NULL || levels->pValue == NULL)
		return CKR_TEMPLATE_INCOMPLETE;
	if (levels->ulValueLen != sizeof(CK_ULONG))
		return CKR_ATTRIBUTE_VALUE_INVALID;
	stateful.levels = *(CK_ULONG *)levels->pValue;
	if (stateful.levels < 1 || stateful.levels > FAKE_HSS_MAX_LEVELS)
		return CKR_ATTRIBUTE_VALUE_INVALID;
	rv = hss_levels_array(pTemplate, ulCount, CKA_HSS_LMS_TYPES,
		stateful.lms_types);
	if (rv != CKR_OK)
		return rv;
	return hss_levels_array(pTemplate, ulCount, CKA_HSS_LMOTS_TYPES,
		stateful.lmots_types);
}

/* XMSS, XMSS^MT: a CK_ULONG CKA_PARAMETER_SET in the public key template
 * (spec 6.66.6 and 6.66.7) */
static CK_RV xmss_scheme(CK_ATTRIBUTE *pPublic, CK_ULONG ulPublicCount)
{
	CK_ATTRIBUTE *a = find_attribute(pPublic, ulPublicCount, CKA_PARAMETER_SET);
	if (a == NULL || a->pValue == NULL)
		return CKR_TEMPLATE_INCOMPLETE;
	if (a->ulValueLen != sizeof(CK_ULONG))
		return CKR_ATTRIBUTE_VALUE_INVALID;
	stateful.parameter_set = *(CK_ULONG *)a->pValue;
	if (stateful.parameter_set == 0)
		return CKR_ATTRIBUTE_VALUE_INVALID;
	return CKR_OK;
}

static CK_RV impl_GenerateKeyPair(CK_SESSION_HANDLE hSession,
	CK_MECHANISM *pMechanism, CK_ATTRIBUTE *pPublicKeyTemplate,
	CK_ULONG ulPublicKeyAttributeCount, CK_ATTRIBUTE *pPrivateKeyTemplate,
	CK_ULONG ulPrivateKeyAttributeCount, CK_OBJECT_HANDLE *phPublicKey,
	CK_OBJECT_HANDLE *phPrivateKey)
{
	CK_ULONG i;
	CK_RV rv;

	if (!initialized)
		return CKR_CRYPTOKI_NOT_INITIALIZED;
	if (hSession != FAKE_SESSION_HANDLE)
		return CKR_SESSION_HANDLE_INVALID;
	if (pMechanism == NULL || phPublicKey == NULL || phPrivateKey == NULL)
		return CKR_ARGUMENTS_BAD;
	if (stateful_generated_key_type(pMechanism->mechanism) == 0)
		return CKR_MECHANISM_INVALID;

	memset(&stateful, 0, sizeof(stateful));
	stateful.pub_count = ulPublicKeyAttributeCount;
	for (i = 0; i < ulPublicKeyAttributeCount && i < FAKE_STATEFUL_MAX_ATTRS; i++)
		stateful.pub_types[i] = pPublicKeyTemplate[i].type;
	stateful.priv_count = ulPrivateKeyAttributeCount;
	for (i = 0; i < ulPrivateKeyAttributeCount && i < FAKE_STATEFUL_MAX_ATTRS; i++)
		stateful.priv_types[i] = pPrivateKeyTemplate[i].type;

	if (pMechanism->mechanism == CKM_HSS_KEY_PAIR_GEN)
		rv = hss_scheme(pPrivateKeyTemplate, ulPrivateKeyAttributeCount);
	else
		rv = xmss_scheme(pPublicKeyTemplate, ulPublicKeyAttributeCount);
	if (rv != CKR_OK)
		return rv;

	/* the keys exist only once generation succeeded */
	stateful.mechanism = pMechanism->mechanism;
	stateful.key_type = stateful_generated_key_type(pMechanism->mechanism);
	stateful.keys_remaining = FAKE_STATEFUL_SIGNATURES;
	*phPublicKey = FAKE_STATEFUL_PUBLIC_KEY;
	*phPrivateKey = FAKE_STATEFUL_PRIVATE_KEY;
	return CKR_OK;
}

/* C_GetAttributeValue for one attribute, as in spec section 5.7.5 */
static CK_RV get_attribute(CK_ATTRIBUTE *a, const void *value, CK_ULONG len)
{
	if (a->pValue == NULL)
	{
		a->ulValueLen = len;
		return CKR_OK;
	}
	if (a->ulValueLen < len)
	{
		a->ulValueLen = CK_UNAVAILABLE_INFORMATION;
		return CKR_BUFFER_TOO_SMALL;
	}
	memcpy(a->pValue, value, len);
	a->ulValueLen = len;
	return CKR_OK;
}

static CK_RV impl_GetAttributeValue(CK_SESSION_HANDLE hSession,
	CK_OBJECT_HANDLE hObject, CK_ATTRIBUTE *pTemplate, CK_ULONG ulCount)
{
	static const CK_OBJECT_CLASS class_pub = CKO_PUBLIC_KEY;
	static const CK_OBJECT_CLASS class_priv = CKO_PRIVATE_KEY;
	static const CK_BBOOL yes = CK_TRUE, no = CK_FALSE;
	int pub = hObject == FAKE_STATEFUL_PUBLIC_KEY;
	int is_hss = stateful.key_type == CKK_HSS;
	CK_RV rv = CKR_OK, r;
	CK_ULONG i;

	if (!initialized)
		return CKR_CRYPTOKI_NOT_INITIALIZED;
	if (hSession != FAKE_SESSION_HANDLE)
		return CKR_SESSION_HANDLE_INVALID;
	if (stateful.mechanism == 0
		|| (hObject != FAKE_STATEFUL_PUBLIC_KEY
		&& hObject != FAKE_STATEFUL_PRIVATE_KEY))
		return CKR_OBJECT_HANDLE_INVALID;
	if (pTemplate == NULL && ulCount)
		return CKR_ARGUMENTS_BAD;

	for (i = 0; i < ulCount; i++)
	{
		CK_ATTRIBUTE *a = &pTemplate[i];
		switch (a->type)
		{
		case CKA_CLASS:
			r = get_attribute(a, pub ? &class_pub : &class_priv,
				sizeof(CK_OBJECT_CLASS));
			break;
		case CKA_KEY_TYPE:
			r = get_attribute(a, &stateful.key_type, sizeof(CK_KEY_TYPE));
			break;
		case CKA_PARAMETER_SET:
			if (is_hss)
				goto invalid;
			r = get_attribute(a, &stateful.parameter_set, sizeof(CK_ULONG));
			break;
		case CKA_HSS_LEVELS:
			if (!is_hss)
				goto invalid;
			r = get_attribute(a, &stateful.levels, sizeof(CK_ULONG));
			break;
		case CKA_HSS_LMS_TYPE:
		case CKA_HSS_LMOTS_TYPE:
			if (!is_hss || !pub)
				goto invalid;
			r = get_attribute(a, a->type == CKA_HSS_LMS_TYPE
				? &stateful.lms_types[0] : &stateful.lmots_types[0],
				sizeof(CK_ULONG));
			break;
		case CKA_HSS_LMS_TYPES:
		case CKA_HSS_LMOTS_TYPES:
			if (!is_hss || pub)
				goto invalid;
			r = get_attribute(a, a->type == CKA_HSS_LMS_TYPES
				? stateful.lms_types : stateful.lmots_types,
				stateful.levels * sizeof(CK_ULONG));
			break;
		case CKA_HSS_KEYS_REMAINING:
			if (!is_hss || pub)
				goto invalid;
			r = get_attribute(a, &stateful.keys_remaining, sizeof(CK_ULONG));
			break;
		case CKA_SENSITIVE:
		case CKA_COPYABLE:
		case CKA_EXTRACTABLE:
			if (pub)
				goto invalid;
			/* spec 6.65.3 (HSS): sensitive, not extractable, not
			 * copyable; 6.66.4 and 6.66.5 (XMSS, XMSS^MT): sensitive,
			 * not extractable */
			r = get_attribute(a, a->type == CKA_SENSITIVE ? &yes : &no,
				sizeof(CK_BBOOL));
			break;
		case CKA_VALUE:
			if (pub)
			{
				r = get_attribute(a, FAKE_STATEFUL_PUBLIC_VALUE,
					sizeof(FAKE_STATEFUL_PUBLIC_VALUE) - 1);
				break;
			}
			a->ulValueLen = CK_UNAVAILABLE_INFORMATION;
			r = CKR_ATTRIBUTE_SENSITIVE;
			break;
		default:
		invalid:
			a->ulValueLen = CK_UNAVAILABLE_INFORMATION;
			r = CKR_ATTRIBUTE_TYPE_INVALID;
			break;
		}
		if (r != CKR_OK)
			rv = r;
	}
	return rv;
}

/* C_EncapsulateKey and C_DecapsulateKey are only in the 3.2 list. They
 * record what PyKCS11 passed, read with fake_pkcs11_last_kem().
 * C_EncapsulateKey returns "fake ciphertext" and creates no key when
 * called for the ciphertext size (pCiphertext NULL). */
#define FAKE_CIPHERTEXT "fake ciphertext"
#define FAKE_ENCAPSULATED_KEY 0x101
#define FAKE_DECAPSULATED_KEY 0x102
#define FAKE_KEM_MAX_ATTRS 8

static CK_MECHANISM_TYPE kem_mechanism = 0;
static CK_OBJECT_HANDLE kem_key = 0;
static CK_ULONG kem_attr_count = 0;
static CK_ATTRIBUTE_TYPE kem_attr_types[FAKE_KEM_MAX_ATTRS];
static CK_BYTE kem_ciphertext[64];
static CK_ULONG kem_ciphertext_len = 0;
static CK_ULONG kem_size_queries = 0;

static void kem_record(CK_MECHANISM *pMechanism, CK_OBJECT_HANDLE hKey,
	CK_ATTRIBUTE *pTemplate, CK_ULONG ulAttributeCount)
{
	CK_ULONG i;
	kem_mechanism = pMechanism->mechanism;
	kem_key = hKey;
	kem_attr_count = ulAttributeCount;
	for (i = 0; i < ulAttributeCount && i < FAKE_KEM_MAX_ATTRS; i++)
		kem_attr_types[i] = pTemplate[i].type;
	kem_ciphertext_len = 0;
}

static CK_RV impl_EncapsulateKey(CK_SESSION_HANDLE hSession,
	CK_MECHANISM *pMechanism, CK_OBJECT_HANDLE hPublicKey,
	CK_ATTRIBUTE *pTemplate, CK_ULONG ulAttributeCount,
	CK_BYTE *pCiphertext, CK_ULONG *pulCiphertextLen, CK_OBJECT_HANDLE *phKey)
{
	if (!initialized)
		return CKR_CRYPTOKI_NOT_INITIALIZED;
	if (hSession != FAKE_SESSION_HANDLE)
		return CKR_SESSION_HANDLE_INVALID;
	if (pMechanism == NULL || pulCiphertextLen == NULL || phKey == NULL
		|| (ulAttributeCount && pTemplate == NULL))
		return CKR_ARGUMENTS_BAD;

	kem_record(pMechanism, hPublicKey, pTemplate, ulAttributeCount);
	if (pCiphertext == NULL)
	{
		kem_size_queries++;
		*pulCiphertextLen = sizeof(FAKE_CIPHERTEXT) - 1;
		return CKR_OK;
	}
	if (*pulCiphertextLen < sizeof(FAKE_CIPHERTEXT) - 1)
	{
		*pulCiphertextLen = sizeof(FAKE_CIPHERTEXT) - 1;
		return CKR_BUFFER_TOO_SMALL;
	}
	memcpy(pCiphertext, FAKE_CIPHERTEXT, sizeof(FAKE_CIPHERTEXT) - 1);
	*pulCiphertextLen = sizeof(FAKE_CIPHERTEXT) - 1;
	*phKey = FAKE_ENCAPSULATED_KEY;
	return CKR_OK;
}

static CK_RV impl_DecapsulateKey(CK_SESSION_HANDLE hSession,
	CK_MECHANISM *pMechanism, CK_OBJECT_HANDLE hPrivateKey,
	CK_ATTRIBUTE *pTemplate, CK_ULONG ulAttributeCount,
	CK_BYTE *pCiphertext, CK_ULONG ulCiphertextLen, CK_OBJECT_HANDLE *phKey)
{
	if (!initialized)
		return CKR_CRYPTOKI_NOT_INITIALIZED;
	if (hSession != FAKE_SESSION_HANDLE)
		return CKR_SESSION_HANDLE_INVALID;
	if (pMechanism == NULL || pCiphertext == NULL || phKey == NULL
		|| (ulAttributeCount && pTemplate == NULL))
		return CKR_ARGUMENTS_BAD;

	kem_record(pMechanism, hPrivateKey, pTemplate, ulAttributeCount);
	kem_ciphertext_len = ulCiphertextLen;
	if (ulCiphertextLen <= sizeof(kem_ciphertext))
		memcpy(kem_ciphertext, pCiphertext, ulCiphertextLen);
	*phKey = FAKE_DECAPSULATED_KEY;
	return CKR_OK;
}

/* The other 3.x functions (C_VerifySignature*, C_WrapKeyAuthenticated,
 * C_UnwrapKeyAuthenticated, C_GetSessionValidationFlags, C_LoginUser,
 * C_SessionCancel) record their arguments in one structure, read with
 * fake_pkcs11_last_call(). Fixed behaviour for the tests:
 * - a signature "good" verifies (CKR_OK), "bad" does not
 *   (CKR_SIGNATURE_INVALID), anything else gives CKR_DEVICE_ERROR;
 * - C_WrapKeyAuthenticated returns "fake wrapped key";
 * - C_UnwrapKeyAuthenticated creates key FAKE_UNWRAPPED_KEY;
 * - C_GetSessionValidationFlags returns FAKE_VALIDATION_FLAGS for
 *   CKS_LAST_VALIDATION_OK, CKR_ARGUMENTS_BAD for other types. */
#define FAKE_WRAPPED_KEY "fake wrapped key"
#define FAKE_UNWRAPPED_KEY 0x103
#define FAKE_VALIDATION_FLAGS 0x5

enum {
	FAKE_CALL_NONE,
	FAKE_CALL_VERIFY_SIGNATURE_INIT,
	FAKE_CALL_VERIFY_SIGNATURE,
	FAKE_CALL_VERIFY_SIGNATURE_UPDATE,
	FAKE_CALL_VERIFY_SIGNATURE_FINAL,
	FAKE_CALL_WRAP_KEY_AUTHENTICATED,
	FAKE_CALL_UNWRAP_KEY_AUTHENTICATED,
	FAKE_CALL_GET_SESSION_VALIDATION_FLAGS,
	FAKE_CALL_LOGIN_USER,
	FAKE_CALL_SESSION_CANCEL
};

typedef struct {
	CK_ULONG function;          /* FAKE_CALL_* */
	CK_MECHANISM_TYPE mechanism;
	CK_OBJECT_HANDLE key1;      /* key, wrapping or unwrapping key */
	CK_OBJECT_HANDLE key2;      /* key to wrap */
	CK_ULONG value;             /* user type, flags, validation type */
	CK_ULONG a_len;             /* signature, wrapped key or PIN */
	CK_BYTE a[256];
	CK_ULONG b_len;             /* data (all parts), associated data or user name */
	CK_BYTE b[256];
	CK_ULONG attr_count;
	CK_ATTRIBUTE_TYPE attr_types[FAKE_KEM_MAX_ATTRS];
	CK_ULONG size_queries;      /* C_WrapKeyAuthenticated with no buffer, total */
} FAKE_LAST_CALL;

static FAKE_LAST_CALL last_call;

static void call_start(CK_ULONG function)
{
	CK_ULONG size_queries = last_call.size_queries;
	memset(&last_call, 0, sizeof(last_call));
	last_call.function = function;
	last_call.size_queries = size_queries;
}

static void call_set(CK_BYTE *dst, CK_ULONG *pLen, const CK_BYTE *src,
	CK_ULONG len)
{
	*pLen = len;
	if (src && len <= 256)
		memcpy(dst, src, len);
}

static void call_append_b(const CK_BYTE *src, CK_ULONG len)
{
	if (src && last_call.b_len + len <= sizeof(last_call.b))
		memcpy(last_call.b + last_call.b_len, src, len);
	last_call.b_len += len;
}

static void call_template(CK_ATTRIBUTE *pTemplate, CK_ULONG ulCount)
{
	CK_ULONG i;
	last_call.attr_count = ulCount;
	for (i = 0; i < ulCount && i < FAKE_KEM_MAX_ATTRS; i++)
		last_call.attr_types[i] = pTemplate[i].type;
}

static CK_RV session_ok(CK_SESSION_HANDLE hSession)
{
	if (!initialized)
		return CKR_CRYPTOKI_NOT_INITIALIZED;
	if (hSession != FAKE_SESSION_HANDLE)
		return CKR_SESSION_HANDLE_INVALID;
	return CKR_OK;
}

/* signature given to the last C_VerifySignatureInit */
static CK_BYTE verify_signature[256];
static CK_ULONG verify_signature_len = 0;

static CK_RV verify_result(void)
{
	if (verify_signature_len == 4 && !memcmp(verify_signature, "good", 4))
		return CKR_OK;
	if (verify_signature_len == 3 && !memcmp(verify_signature, "bad", 3))
		return CKR_SIGNATURE_INVALID;
	return CKR_DEVICE_ERROR;
}

static CK_RV impl_VerifySignatureInit(CK_SESSION_HANDLE hSession,
	CK_MECHANISM *pMechanism, CK_OBJECT_HANDLE hKey, CK_BYTE *pSignature,
	CK_ULONG ulSignatureLen)
{
	CK_RV rv = session_ok(hSession);
	if (rv != CKR_OK)
		return rv;
	if (pMechanism == NULL || pSignature == NULL
		|| ulSignatureLen > sizeof(verify_signature))
		return CKR_ARGUMENTS_BAD;
	call_start(FAKE_CALL_VERIFY_SIGNATURE_INIT);
	last_call.mechanism = pMechanism->mechanism;
	last_call.key1 = hKey;
	call_set(last_call.a, &last_call.a_len, pSignature, ulSignatureLen);
	memcpy(verify_signature, pSignature, ulSignatureLen);
	verify_signature_len = ulSignatureLen;
	return CKR_OK;
}

static CK_RV impl_VerifySignature(CK_SESSION_HANDLE hSession, CK_BYTE *pData,
	CK_ULONG ulDataLen)
{
	CK_RV rv = session_ok(hSession);
	if (rv != CKR_OK)
		return rv;
	/* keeps the fields of C_VerifySignatureInit, adds the data */
	last_call.function = FAKE_CALL_VERIFY_SIGNATURE;
	last_call.b_len = 0;
	call_append_b(pData, ulDataLen);
	return verify_result();
}

static CK_RV impl_VerifySignatureUpdate(CK_SESSION_HANDLE hSession,
	CK_BYTE *pPart, CK_ULONG ulPartLen)
{
	CK_RV rv = session_ok(hSession);
	if (rv != CKR_OK)
		return rv;
	last_call.function = FAKE_CALL_VERIFY_SIGNATURE_UPDATE;
	call_append_b(pPart, ulPartLen);
	return CKR_OK;
}

static CK_RV impl_VerifySignatureFinal(CK_SESSION_HANDLE hSession)
{
	CK_RV rv = session_ok(hSession);
	if (rv != CKR_OK)
		return rv;
	last_call.function = FAKE_CALL_VERIFY_SIGNATURE_FINAL;
	return verify_result();
}

static CK_RV impl_WrapKeyAuthenticated(CK_SESSION_HANDLE hSession,
	CK_MECHANISM *pMechanism, CK_OBJECT_HANDLE hWrappingKey,
	CK_OBJECT_HANDLE hKey, CK_BYTE *pAssociatedData,
	CK_ULONG ulAssociatedDataLen, CK_BYTE *pWrappedKey,
	CK_ULONG *pulWrappedKeyLen)
{
	CK_RV rv = session_ok(hSession);
	if (rv != CKR_OK)
		return rv;
	if (pMechanism == NULL || pulWrappedKeyLen == NULL
		|| (ulAssociatedDataLen && pAssociatedData == NULL))
		return CKR_ARGUMENTS_BAD;
	call_start(FAKE_CALL_WRAP_KEY_AUTHENTICATED);
	last_call.mechanism = pMechanism->mechanism;
	last_call.key1 = hWrappingKey;
	last_call.key2 = hKey;
	call_set(last_call.b, &last_call.b_len, pAssociatedData,
		ulAssociatedDataLen);
	if (pWrappedKey == NULL)
	{
		last_call.size_queries++;
		*pulWrappedKeyLen = sizeof(FAKE_WRAPPED_KEY) - 1;
		return CKR_OK;
	}
	if (*pulWrappedKeyLen < sizeof(FAKE_WRAPPED_KEY) - 1)
	{
		*pulWrappedKeyLen = sizeof(FAKE_WRAPPED_KEY) - 1;
		return CKR_BUFFER_TOO_SMALL;
	}
	memcpy(pWrappedKey, FAKE_WRAPPED_KEY, sizeof(FAKE_WRAPPED_KEY) - 1);
	*pulWrappedKeyLen = sizeof(FAKE_WRAPPED_KEY) - 1;
	return CKR_OK;
}

static CK_RV impl_UnwrapKeyAuthenticated(CK_SESSION_HANDLE hSession,
	CK_MECHANISM *pMechanism, CK_OBJECT_HANDLE hUnwrappingKey,
	CK_BYTE *pWrappedKey, CK_ULONG ulWrappedKeyLen, CK_ATTRIBUTE *pTemplate,
	CK_ULONG ulAttributeCount, CK_BYTE *pAssociatedData,
	CK_ULONG ulAssociatedDataLen, CK_OBJECT_HANDLE *phKey)
{
	CK_RV rv = session_ok(hSession);
	if (rv != CKR_OK)
		return rv;
	if (pMechanism == NULL || pWrappedKey == NULL || phKey == NULL
		|| (ulAttributeCount && pTemplate == NULL)
		|| (ulAssociatedDataLen && pAssociatedData == NULL))
		return CKR_ARGUMENTS_BAD;
	call_start(FAKE_CALL_UNWRAP_KEY_AUTHENTICATED);
	last_call.mechanism = pMechanism->mechanism;
	last_call.key1 = hUnwrappingKey;
	call_set(last_call.a, &last_call.a_len, pWrappedKey, ulWrappedKeyLen);
	call_set(last_call.b, &last_call.b_len, pAssociatedData,
		ulAssociatedDataLen);
	call_template(pTemplate, ulAttributeCount);
	*phKey = FAKE_UNWRAPPED_KEY;
	return CKR_OK;
}

static CK_RV impl_GetSessionValidationFlags(CK_SESSION_HANDLE hSession,
	CK_SESSION_VALIDATION_FLAGS_TYPE type, CK_FLAGS *pFlags)
{
	CK_RV rv = session_ok(hSession);
	if (rv != CKR_OK)
		return rv;
	if (pFlags == NULL)
		return CKR_ARGUMENTS_BAD;
	call_start(FAKE_CALL_GET_SESSION_VALIDATION_FLAGS);
	last_call.value = type;
	if (type != CKS_LAST_VALIDATION_OK)
		return CKR_ARGUMENTS_BAD;
	*pFlags = FAKE_VALIDATION_FLAGS;
	return CKR_OK;
}

static CK_RV impl_LoginUser(CK_SESSION_HANDLE hSession, CK_USER_TYPE userType,
	CK_UTF8CHAR *pPin, CK_ULONG ulPinLen, CK_UTF8CHAR *pUsername,
	CK_ULONG ulUsernameLen)
{
	CK_RV rv = session_ok(hSession);
	if (rv != CKR_OK)
		return rv;
	if ((ulPinLen && pPin == NULL) || (ulUsernameLen && pUsername == NULL))
		return CKR_ARGUMENTS_BAD;
	call_start(FAKE_CALL_LOGIN_USER);
	last_call.value = userType;
	call_set(last_call.a, &last_call.a_len, pPin, ulPinLen);
	call_set(last_call.b, &last_call.b_len, pUsername, ulUsernameLen);
	return CKR_OK;
}

static CK_RV impl_SessionCancel(CK_SESSION_HANDLE hSession, CK_FLAGS flags)
{
	CK_RV rv = session_ok(hSession);
	if (rv != CKR_OK)
		return rv;
	call_start(FAKE_CALL_SESSION_CANCEL);
	last_call.value = flags;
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
WRAP_BOTH(GenerateKeyPair,
	(CK_SESSION_HANDLE a, CK_MECHANISM *b, CK_ATTRIBUTE *c, CK_ULONG d,
	CK_ATTRIBUTE *e, CK_ULONG f, CK_OBJECT_HANDLE *g, CK_OBJECT_HANDLE *h),
	(a, b, c, d, e, f, g, h))
WRAP_BOTH(GetAttributeValue,
	(CK_SESSION_HANDLE a, CK_OBJECT_HANDLE b, CK_ATTRIBUTE *c, CK_ULONG d),
	(a, b, c, d))
WRAP(EncapsulateKey, calls_32,
	(CK_SESSION_HANDLE a, CK_MECHANISM *b, CK_OBJECT_HANDLE c, CK_ATTRIBUTE *d,
	CK_ULONG e, CK_BYTE *f, CK_ULONG *g, CK_OBJECT_HANDLE *h),
	(a, b, c, d, e, f, g, h))
WRAP(DecapsulateKey, calls_32,
	(CK_SESSION_HANDLE a, CK_MECHANISM *b, CK_OBJECT_HANDLE c, CK_ATTRIBUTE *d,
	CK_ULONG e, CK_BYTE *f, CK_ULONG g, CK_OBJECT_HANDLE *h),
	(a, b, c, d, e, f, g, h))
WRAP(VerifySignatureInit, calls_32,
	(CK_SESSION_HANDLE a, CK_MECHANISM *b, CK_OBJECT_HANDLE c, CK_BYTE *d,
	CK_ULONG e), (a, b, c, d, e))
WRAP(VerifySignature, calls_32,
	(CK_SESSION_HANDLE a, CK_BYTE *b, CK_ULONG c), (a, b, c))
WRAP(VerifySignatureUpdate, calls_32,
	(CK_SESSION_HANDLE a, CK_BYTE *b, CK_ULONG c), (a, b, c))
WRAP(VerifySignatureFinal, calls_32, (CK_SESSION_HANDLE a), (a))
WRAP(WrapKeyAuthenticated, calls_32,
	(CK_SESSION_HANDLE a, CK_MECHANISM *b, CK_OBJECT_HANDLE c,
	CK_OBJECT_HANDLE d, CK_BYTE *e, CK_ULONG f, CK_BYTE *g, CK_ULONG *h),
	(a, b, c, d, e, f, g, h))
WRAP(UnwrapKeyAuthenticated, calls_32,
	(CK_SESSION_HANDLE a, CK_MECHANISM *b, CK_OBJECT_HANDLE c, CK_BYTE *d,
	CK_ULONG e, CK_ATTRIBUTE *f, CK_ULONG g, CK_BYTE *h, CK_ULONG i,
	CK_OBJECT_HANDLE *j),
	(a, b, c, d, e, f, g, h, i, j))
WRAP(GetSessionValidationFlags, calls_32,
	(CK_SESSION_HANDLE a, CK_SESSION_VALIDATION_FLAGS_TYPE b, CK_FLAGS *c),
	(a, b, c))
WRAP(LoginUser, calls_32,
	(CK_SESSION_HANDLE a, CK_USER_TYPE b, CK_UTF8CHAR *c, CK_ULONG d,
	CK_UTF8CHAR *e, CK_ULONG f), (a, b, c, d, e, f))
WRAP(SessionCancel, calls_32, (CK_SESSION_HANDLE a, CK_FLAGS b), (a, b))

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
	SET_BOTH(GenerateKeyPair)
	SET_BOTH(GetAttributeValue)
	list_32.C_EncapsulateKey = calls_32_EncapsulateKey;
	list_32.C_DecapsulateKey = calls_32_DecapsulateKey;
	list_32.C_VerifySignatureInit = calls_32_VerifySignatureInit;
	list_32.C_VerifySignature = calls_32_VerifySignature;
	list_32.C_VerifySignatureUpdate = calls_32_VerifySignatureUpdate;
	list_32.C_VerifySignatureFinal = calls_32_VerifySignatureFinal;
	list_32.C_WrapKeyAuthenticated = calls_32_WrapKeyAuthenticated;
	list_32.C_UnwrapKeyAuthenticated = calls_32_UnwrapKeyAuthenticated;
	list_32.C_GetSessionValidationFlags = calls_32_GetSessionValidationFlags;
	list_32.C_LoginUser = calls_32_LoginUser;
	list_32.C_SessionCancel = calls_32_SessionCancel;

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

/* Test hook: what the last C_EncapsulateKey or C_DecapsulateKey received.
 * pAttrTypes must hold 8 entries and pCiphertext 64 bytes. The ciphertext
 * is only set by C_DecapsulateKey. pSizeQueries counts the C_EncapsulateKey
 * calls made with pCiphertext NULL since the module was loaded. */
void fake_pkcs11_last_kem(CK_MECHANISM_TYPE *pMechanism, CK_OBJECT_HANDLE *pKey,
	CK_ULONG *pAttrCount, CK_ATTRIBUTE_TYPE *pAttrTypes, CK_BYTE *pCiphertext,
	CK_ULONG *pCiphertextLen, CK_ULONG *pSizeQueries)
{
	CK_ULONG i;
	*pMechanism = kem_mechanism;
	*pKey = kem_key;
	*pAttrCount = kem_attr_count;
	for (i = 0; i < kem_attr_count && i < FAKE_KEM_MAX_ATTRS; i++)
		pAttrTypes[i] = kem_attr_types[i];
	*pCiphertextLen = kem_ciphertext_len;
	if (kem_ciphertext_len <= sizeof(kem_ciphertext))
		memcpy(pCiphertext, kem_ciphertext, kem_ciphertext_len);
	*pSizeQueries = kem_size_queries;
}

/* Test hook: copy of the record of the last call to one of the other 3.x
 * functions (FAKE_LAST_CALL). */
void fake_pkcs11_last_call(FAKE_LAST_CALL *pLastCall)
{
	*pLastCall = last_call;
}

/* Test hook: copy of the stateful signature key state (FAKE_STATEFUL):
 * the last C_GenerateKeyPair templates and the one-time keys used since. */
void fake_pkcs11_last_stateful(FAKE_STATEFUL *pStateful)
{
	*pStateful = stateful;
}
