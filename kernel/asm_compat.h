/* SPDX-License-Identifier: GPL-2.0 */
/*
 * asm_compat.h - GCC asm_inline fallback for external module builds
 *
 * Distro 5.4 kernel-devel packages built with GCC 8.3+ record
 * CONFIG_CC_HAS_ASM_INLINE=1 in include/generated/autoconf.h, which defines
 * 'asm_inline' as 'asm __inline'. When compiling on hosts whose default GCC
 * is older than 8.3, downgrade 'asm_inline' back to plain 'asm'.
 */
#ifndef _BOURNE_ASM_COMPAT_H_
#define _BOURNE_ASM_COMPAT_H_

#if defined(BOURNE_NO_ASM_INLINE) || \
    (defined(__GNUC__) && !defined(__clang__) && \
     (__GNUC__ < 8 || (__GNUC__ == 8 && __GNUC_MINOR__ < 3)))
#undef CONFIG_CC_HAS_ASM_INLINE
#undef asm_inline
#define asm_inline asm
#endif

#endif /* _BOURNE_ASM_COMPAT_H_ */
