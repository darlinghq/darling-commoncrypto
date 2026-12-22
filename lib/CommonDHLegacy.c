/*
 * The Diffie-Hellman parameter interface of CommonCrypto-60178, which binaries
 * built against it import, next to the CCDHRFC3526Group5 value of the current
 * CommonDH.h. Darling only: not part of the upstream CommonCrypto sources.
 */

#include <AssertMacros.h>
#include <pthread.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <corecrypto/ccn.h>
#include <corecrypto/ccdh.h>
#include <corecrypto/ccdh_gp.h>
#include "ccErrors.h"
#include "ccdebug.h"

// CommonDH.h declares the current interface, so its names cannot be used here
typedef struct CCDHRef_s *CCDHRef;
#define CURRENT_RFC3526_GROUP5 1

typedef struct CCDHParameters_s {
    ccdh_const_gp_t gp;
    size_t malloced;   // bytes of gp storage this set owns
    struct CCDHParameters_s *next;
} CCDHParmSetstruct, *CCDHParmSet;

typedef CCDHParmSet CCDHParameters;

static void kCCDHRFC2409Group2_storage(void) {}
static void kCCDHRFC3526Group5_storage(void) {}
const CCDHParameters legacyGroup2 __asm__("_kCCDHRFC2409Group2") = (CCDHParameters)&kCCDHRFC2409Group2_storage;
const CCDHParameters legacyGroup5 __asm__("_kCCDHRFC3526Group5") = (CCDHParameters)&kCCDHRFC3526Group5_storage;

/* The sets made by CCDHParametersCreateFromData, so that CCDHCreate() can
 * recognise one without reading through its argument. */
static CCDHParmSet liveSets;
static pthread_mutex_t liveSetsLock = PTHREAD_MUTEX_INITIALIZER;

static ccdh_const_gp_t
groupForParameter(uintptr_t dhParameter)
{
    if (dhParameter == (uintptr_t)legacyGroup2) return ccdh_gp_rfc2409group02();
    if (dhParameter == (uintptr_t)legacyGroup5) return ccdh_gp_rfc3526group05();

    ccdh_const_gp_t gp = NULL;
    pthread_mutex_lock(&liveSetsLock);
    for (CCDHParmSet set = liveSets; set != NULL; set = set->next) {
        if ((uintptr_t)set == dhParameter) {
            gp = set->gp;
            break;
        }
    }
    pthread_mutex_unlock(&liveSetsLock);
    if (gp != NULL) return gp;

    // Current callers pass a uint32_t, which leaves the upper half undefined
    if ((uint32_t)dhParameter == CURRENT_RFC3526_GROUP5) return ccdh_gp_rfc3526group05();
    return NULL;
}

/* Wide enough for the pointer that older binaries pass. */
CCDHRef
CCDHCreate(uintptr_t dhParameter)
{
    CC_DEBUG_LOG("Entering\n");
    ccdh_const_gp_t gp = groupForParameter(dhParameter);
    if (gp == NULL) return NULL;

    ccdh_full_ctx_t ctx = malloc(ccdh_full_ctx_size(ccdh_ccn_size(gp)));
    if (ctx == NULL) return NULL;

    ccdh_ctx_init(gp, ccdh_ctx_public(ctx));
    return (CCDHRef)ctx;
}

CCDHParameters
CCDHParametersCreateFromData(const void *p, size_t pLen, const void *g, size_t gLen, size_t l)
{
    CC_DEBUG_LOG("Entering\n");
    CC_NONULLPARMRETNULL(p);
    CC_NONULLPARMRETNULL(g);

    // p and g are big-endian unsigned integers; leading zero bytes carry no value.
    const uint8_t *pb = p, *gb = g;
    while (pLen > 0 && *pb == 0) { pb++; pLen--; }
    while (gLen > 0 && *gb == 0) { gb++; gLen--; }

    // The modulus must be odd and at least 3, the generator in [2, p-1], and the
    // private value length (in bits, 0 meaning unspecified) must fit in the modulus.
    if (pLen == 0 || gLen == 0) return NULL;
    if ((pb[pLen - 1] & 1) == 0) return NULL;
    if (pLen == 1 && pb[0] < 3) return NULL;
    if (gLen == 1 && gb[0] < 2) return NULL;
    if (gLen > pLen || (gLen == pLen && memcmp(gb, pb, pLen) >= 0)) return NULL;
    if (l > pLen * 8) return NULL;

    cc_size n = ccn_nof_size(pLen);
    cc_unit pval[n], gval[n];
    if (ccn_read_uint(n, pval, pLen, pb) || ccn_read_uint(n, gval, gLen, gb)) return NULL;

    CCDHParmSet retval = malloc(sizeof(CCDHParmSetstruct));
    if(!retval) return NULL;

    // ccdh_gp_size takes the size of the prime in bytes, not in units.
    retval->malloced = ccdh_gp_size(ccn_sizeof_n(n));
    retval->gp = malloc(retval->malloced);
    if(retval->gp==NULL) goto error;
    if(ccdh_init_gp((ccdh_gp_t)retval->gp, n, pval, gval, (cc_size) l)) //const is discarded in retval->gp
        goto error;

    pthread_mutex_lock(&liveSetsLock);
    retval->next = liveSets;
    liveSets = retval;
    pthread_mutex_unlock(&liveSetsLock);
    return retval;
error:
    if(retval->gp) free((ccdh_gp_t)retval->gp); //const is discarded in retval->gp
    free(retval);
    return NULL;
}

void
CCDHParametersRelease(CCDHParameters parameters)
{
    CC_DEBUG_LOG("Entering\n");
    if(parameters == NULL) return;
    if(parameters == legacyGroup2) return;
    if(parameters == legacyGroup5) return;

    pthread_mutex_lock(&liveSetsLock);
    CCDHParmSet *link = &liveSets;
    while (*link != NULL && *link != parameters) {
        link = &(*link)->next;
    }
    const int live = *link != NULL;
    if (live) {
        *link = parameters->next;
    }
    pthread_mutex_unlock(&liveSetsLock);
    if (!live) return;

    if(parameters->malloced) {
        free((ccdh_gp_t)parameters->gp); //const is discarded in retval->gp
    }
    parameters->malloced = 0;
    parameters->gp = NULL;
    free(parameters);
}

// TODO - needs PKCS3 in/out
CCDHParameters
CCDHParametersCreateFromPKCS3(const void *data, size_t __unused len)
{
    CC_DEBUG_LOG("Entering\n");
    CC_NONULLPARMRETNULL(data);
    return NULL;
}

size_t
CCDHParametersPKCS3EncodeLength(CCDHParameters __unused parms)
{
    CC_DEBUG_LOG("Entering\n");
    return 0;
}

size_t
CCDHParametersPKCS3Encode(CCDHParameters __unused parms, void * __unused data, size_t __unused dataAvailable)
{
    CC_DEBUG_LOG("Entering\n");
    return 0;
}
