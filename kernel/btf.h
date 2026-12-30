/* SPDX-License-Identifier: GPL-2.0 */
/*
 * btf.h - Runtime BTF struct size / nested field offset / enum resolver
 *
 * Eliminates per-kernel hardcoded struct offset headers on all kernels built
 * with BTF (Linux 5.11+ / 6.x / 7.x). At module load (`pre_patch`), queries
 * the running kernel's live module/vmlinux BTF by struct & member name
 * (supporting dotted nested paths and anonymous structs/unions).
 */
#ifndef _BOURNE_BTF_H_
#define _BOURNE_BTF_H_

#include <linux/version.h>
#include <linux/types.h>
#include <linux/string.h>
#include <linux/errno.h>
#include "kcompat.h"

#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 11, 0)
#include <linux/btf.h>
#include <uapi/linux/btf.h>

#ifndef BTF_KIND_TYPE_TAG
#define BTF_KIND_TYPE_TAG 18
#endif
#ifndef BTF_KIND_ENUM64
#define BTF_KIND_ENUM64 19
#endif

struct bourne_btf {
	struct btf *btf;
	s32 (*fn_find_by_name_kind)(const struct btf *btf, const char *name,
				    u8 kind);
	const struct btf_type *(*fn_type_by_id)(const struct btf *btf,
						u32 type_id);
	const char *(*fn_name_by_offset)(const struct btf *btf, u32 offset);
	void (*fn_put)(struct btf *btf);
	u32 max_type_id;
};

static inline int bourne_btf_open(const char *anchor_struct,
				  struct bourne_btf *out)
{
	s32 (*fn_bpf_find_btf_id)(const char *name, u32 kind,
				  struct btf **btf_p);
	u32 lo, hi;
	s32 id;

	memset(out, 0, sizeof(*out));

	fn_bpf_find_btf_id = bourne_lookup_symbol("bpf_find_btf_id");
	out->fn_find_by_name_kind =
		bourne_lookup_symbol("btf_find_by_name_kind");
	out->fn_type_by_id = bourne_lookup_symbol("btf_type_by_id");
	out->fn_name_by_offset = bourne_lookup_symbol("btf_name_by_offset");
	out->fn_put = bourne_lookup_symbol("btf_put");

	if (!fn_bpf_find_btf_id || !out->fn_find_by_name_kind ||
	    !out->fn_type_by_id || !out->fn_name_by_offset || !out->fn_put)
		return -EOPNOTSUPP;

	id = fn_bpf_find_btf_id(anchor_struct, BTF_KIND_STRUCT, &out->btf);
	if (id < 0 || !out->btf)
		return (id < 0) ? id : -ENOENT;

	/* Binary-search highest valid type_id in vmlinux + module BTF */
	lo = (u32)id;
	hi = lo;
	while (hi < 0x100000U && out->fn_type_by_id(out->btf, hi))
		hi <<= 1;
	while (lo + 1 < hi) {
		u32 mid = lo + ((hi - lo) >> 1);

		if (out->fn_type_by_id(out->btf, mid))
			lo = mid;
		else
			hi = mid;
	}
	out->max_type_id = lo;
	return 0;
}

static inline void bourne_btf_close(struct bourne_btf *b)
{
	if (b && b->btf && b->fn_put) {
		b->fn_put(b->btf);
		b->btf = NULL;
	}
}

static inline const struct btf_type *
bourne_btf_skip_mods(const struct bourne_btf *b, u32 type_id)
{
	const struct btf_type *t;
	int depth = 0;

	while (depth++ < 32) {
		u16 kind;

		t = b->fn_type_by_id(b->btf, type_id);
		if (!t)
			return NULL;
		kind = BTF_INFO_KIND(t->info);
		if (kind != BTF_KIND_TYPEDEF && kind != BTF_KIND_VOLATILE &&
		    kind != BTF_KIND_CONST && kind != BTF_KIND_RESTRICT &&
		    kind != BTF_KIND_TYPE_TAG)
			return t;
		type_id = t->type;
	}
	return NULL;
}

static inline int bourne_btf_sizeof(const struct bourne_btf *b,
				    const char *struct_name, u32 *out_size)
{
	const struct btf_type *t;
	s32 id;

	id = b->fn_find_by_name_kind(b->btf, struct_name, BTF_KIND_STRUCT);
	if (id < 0)
		return id;
	t = b->fn_type_by_id(b->btf, (u32)id);
	if (!t)
		return -ENOENT;
	*out_size = t->size;
	return 0;
}

static inline s32
__bourne_btf_member_bit_off(const struct bourne_btf *b,
			    const struct btf_type *t, const char *path)
{
	const struct btf_member *m;
	const char *dot, *rest;
	char comp[64];
	size_t clen;
	u16 kind, vlen, i;
	bool kflag;

	if (!t || !path || !path[0])
		return -EINVAL;

	kind = BTF_INFO_KIND(t->info);
	if (kind != BTF_KIND_STRUCT && kind != BTF_KIND_UNION)
		return -EINVAL;

	dot = strchr(path, '.');
	clen = dot ? (size_t)(dot - path) : strlen(path);
	if (!clen || clen >= sizeof(comp))
		return -EINVAL;
	memcpy(comp, path, clen);
	comp[clen] = '\0';
	rest = dot ? (dot + 1) : NULL;

	m = (const struct btf_member *)(t + 1);
	vlen = BTF_INFO_VLEN(t->info);
	kflag = BTF_INFO_KFLAG(t->info);

	for (i = 0; i < vlen; i++) {
		u32 bit_off = kflag ? BTF_MEMBER_BIT_OFFSET(m[i].offset) :
				      m[i].offset;

		if (m[i].name_off) {
			const char *mname =
				b->fn_name_by_offset(b->btf, m[i].name_off);

			if (mname && !strcmp(mname, comp)) {
				const struct btf_type *sub;
				s32 sub_bits;

				if (!rest)
					return (s32)bit_off;
				sub = bourne_btf_skip_mods(b, m[i].type);
				sub_bits = __bourne_btf_member_bit_off(b, sub,
								       rest);
				return (sub_bits < 0) ? sub_bits :
							(s32)bit_off + sub_bits;
			}
		} else {
			/* Recurse into anonymous struct / union members */
			const struct btf_type *anon =
				bourne_btf_skip_mods(b, m[i].type);
			u16 akind = anon ? BTF_INFO_KIND(anon->info) : 0;

			if (akind == BTF_KIND_STRUCT ||
			    akind == BTF_KIND_UNION) {
				s32 sub_bits =
					__bourne_btf_member_bit_off(b, anon,
								    path);
				if (sub_bits >= 0)
					return (s32)bit_off + sub_bits;
			}
		}
	}
	return -ENOENT;
}

static inline int bourne_btf_offset(const struct bourne_btf *b,
				    const char *struct_name,
				    const char *member_path, u32 *out_off)
{
	const struct btf_type *t;
	s32 id, bits;

	id = b->fn_find_by_name_kind(b->btf, struct_name, BTF_KIND_STRUCT);
	if (id < 0)
		return id;
	t = b->fn_type_by_id(b->btf, (u32)id);
	bits = __bourne_btf_member_bit_off(b, t, member_path);
	if (bits < 0 || (bits & 7))
		return (bits < 0) ? bits : -EINVAL;
	*out_off = (u32)(bits >> 3);
	return 0;
}

static inline int bourne_btf_enum(const struct bourne_btf *b,
				  const char *const_name, u32 *out_val)
{
	u32 id;

	/* Scan top-down so module-local enums hit immediately */
	for (id = b->max_type_id; id >= 1; id--) {
		const struct btf_type *t = b->fn_type_by_id(b->btf, id);
		u16 kind, vlen, i;

		if (!t)
			continue;
		kind = BTF_INFO_KIND(t->info);
		vlen = BTF_INFO_VLEN(t->info);

		if (kind == BTF_KIND_ENUM) {
			const struct btf_enum *e =
				(const struct btf_enum *)(t + 1);

			for (i = 0; i < vlen; i++) {
				const char *n = b->fn_name_by_offset(
					b->btf, e[i].name_off);
				if (n && !strcmp(n, const_name)) {
					*out_val = (u32)e[i].val;
					return 0;
				}
			}
		}
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 0, 0)
		else if (kind == BTF_KIND_ENUM64) {
			const struct btf_enum64 *e =
				(const struct btf_enum64 *)(t + 1);

			for (i = 0; i < vlen; i++) {
				const char *n = b->fn_name_by_offset(
					b->btf, e[i].name_off);
				if (n && !strcmp(n, const_name)) {
					*out_val = e[i].val_lo32;
					return 0;
				}
			}
		}
#endif
	}
	return -ENOENT;
}

#define BOURNE_BTF_OFF(b, s, path, dst)					\
	({								\
		int __err = bourne_btf_offset((b), (s), (path), (dst));	\
		if (__err)						\
			pr_err("BTF missing %s.%s (%d)\n", (s), (path), __err);\
		__err;							\
	})

#define BOURNE_BTF_SZ(b, s, dst)					\
	({								\
		int __err = bourne_btf_sizeof((b), (s), (dst));		\
		if (__err)						\
			pr_err("BTF missing sizeof(%s) (%d)\n", (s), __err);\
		__err;							\
	})

#define BOURNE_BTF_ENUM(b, name, dst)					\
	({								\
		int __err = bourne_btf_enum((b), (name), (dst));	\
		if (__err)						\
			pr_err("BTF missing enum %s (%d)\n", (name), __err);\
		__err;							\
	})

#endif /* LINUX_VERSION_CODE >= 5.11 */

#endif /* _BOURNE_BTF_H_ */
