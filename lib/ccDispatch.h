/*
 * Copyright (c) 2016 Apple Inc. All Rights Reserved.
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

//
//  ccDispatch.h
//  CommonCrypto
//

#ifndef ccDispatch_h
#define ccDispatch_h

#if defined (_WIN32)
    #include <windows.h>
    #define dispatch_once_t  INIT_ONCE
    typedef void (*dispatch_function_t)(void *);
    void cc_dispatch_once(dispatch_once_t *predicate, void *context, dispatch_function_t function);
#elif defined(__ppc__)
    // The ppc slice targets Mac OS X 10.5, which has no libdispatch (it came with 10.6): the once-only
    // initialisation is built on the atomic operations of libSystem, with dispatch_once_f's contract: the first
    // caller runs the function, and every caller returns after it has finished.
    #include <libkern/OSAtomic.h>
    #include <sched.h>
    typedef long dispatch_once_t;
    typedef void (*dispatch_function_t)(void *);
    static inline void cc_dispatch_once(dispatch_once_t *predicate, void *context, dispatch_function_t function)
    {
        volatile int32_t *state = (volatile int32_t *)predicate; // long is 32 bits on ppc
        if (*state == -1) {
            OSMemoryBarrier();
            return;
        }
        if (OSAtomicCompareAndSwap32Barrier(0, 1, state)) {
            function(context);
            OSAtomicCompareAndSwap32Barrier(1, -1, state);
        } else {
            while (*state != -1)
                sched_yield();
            OSMemoryBarrier();
        }
    }
#else
    #include <dispatch/dispatch.h>
    #define cc_dispatch_once(predicate, context, function) dispatch_once_f(predicate, context, function)
#endif

#endif /* ccDispatch_h */
