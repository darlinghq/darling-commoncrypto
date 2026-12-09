/*                                                                              
 * Copyright (c) 2010 Apple Inc. All Rights Reserved.
 * 
 * @APPLE_LICENSE_HEADER_START@
 * 
 * This file contains Original Code and/or Modifications of Original Code
 * as defined in and that are subject to the Apple Public Source License
 * Version 2.0 (the 'License'). You may not use this file except in
 * compliance with the License. Please obtain a copy of the License at
 * http://www.opensource.apple.com/apsl/ and read it before using this
 * file.
 * 
 * The Original Code and all software distributed under the License are
 * distributed on an 'AS IS' basis, WITHOUT WARRANTY OF ANY KIND, EITHER
 * EXPRESS OR IMPLIED, AND APPLE HEREBY DISCLAIMS ALL SUCH WARRANTIES,
 * INCLUDING WITHOUT LIMITATION, ANY WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE, QUIET ENJOYMENT OR NON-INFRINGEMENT.
 * Please see the License for the specific language governing rights and
 * limitations under the License.
 * 
 * @APPLE_LICENSE_HEADER_END@
 */

/*
 *  ccErrors.h
 *  CommonCrypto
 */

#include <CommonCrypto/CommonCryptor.h>

#ifndef CCERRORS_H
#define CCERRORS_H

#define CONTEXT_SIZE_CHK(CCCTX,DIGESTDI) (sizeof(CCCTX) < ccdigest_di_size(DIGESTDI))
#define CC_NONULLPARM(X) if(NULL==(X)) return kCCParamError
#define CC_NONULLPARMRETNULL(X) if(NULL==(X)) return NULL

#if defined(__ppc__)
// Mac OS X 10.5 has no os_log (it came with macOS 10.12): the failure is reported by the return value only
#define CC_FAILURE_LOG(...)  ((void)0)
#else
#define CC_FAILURE_LOG(fmt, ...)  os_log(OS_LOG_TYPE_FAULT, __FUNCTION__ ## "  " ## fmt , __VA_ARGS__)
#endif
#define CC_ABORT()      abort()


#endif // CCERRORS_H

