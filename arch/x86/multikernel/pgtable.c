// SPDX-License-Identifier: GPL-2.0-only
/*
 * Page tables a CPU runs on between kernels
 *
 * A CPU on its way into a kernel, or waiting for one in its park cell,
 * runs on a page table no kernel owns: 2M executable mappings of the few
 * pages it executes and reads meanwhile. The pages of such a table come
 * from the memory it serves, an instance's control block or the park
 * table, and go back with that as a whole.
 *
 * Copyright (C) 2026 Multikernel Technologies, Inc.
 */

#include <linux/err.h>
#include <linux/gfp.h>
#include <linux/mm.h>
#include <linux/multikernel.h>
#include <linux/pgtable.h>
#include <linux/slab.h>
#include <linux/string.h>

#include "internal.h"

/* A NULL @pgt stands for a table of this kernel's own pages */
static void *mk_pgtable_page(struct mk_ident_pgtable *pgt)
{
	void *page;

	if (!pgt)
		return (void *)get_zeroed_page(GFP_KERNEL);

	if (pgt->nr_pages >= pgt->max_pages)
		return NULL;

	if (pgt->arena)
		page = pgt->arena + pgt->nr_pages * PAGE_SIZE;
	else
		page = mk_instance_ctrl_alloc(pgt->instance, PAGE_SIZE,
					      PAGE_SIZE);
	if (!page)
		return NULL;

	pgt->nr_pages++;
	return memset(page, 0, PAGE_SIZE);
}

/**
 * mk_map_2m - Map one 2M page in a page table
 * @pgd: Top level of the table
 * @pgt: Where the table's pages come from, NULL for this kernel's own
 * @virt: Address to map at
 * @phys: Address to map
 * @prot: Protection of the mapping
 *
 * Entries are written directly: set_pgd() would mirror a lower-half
 * entry into the PTI user table, which none of these tables has.
 *
 * Return: 0, or -ENOMEM.
 */
int mk_map_2m(pgd_t *pgd, struct mk_ident_pgtable *pgt, unsigned long virt,
	      unsigned long phys, pteval_t prot)
{
	p4d_t *p4d;
	pud_t *pud;
	pmd_t *pmd;

	pgd += pgd_index(virt);
	if (pgd_none(*pgd)) {
		p4d = mk_pgtable_page(pgt);
		if (!p4d)
			return -ENOMEM;
		*pgd = __pgd(__pa(p4d) | _KERNPG_TABLE);
	}

	p4d = p4d_offset(pgd, virt);
	if (p4d_none(*p4d)) {
		pud = mk_pgtable_page(pgt);
		if (!pud)
			return -ENOMEM;
		*p4d = __p4d(__pa(pud) | _KERNPG_TABLE);
	}

	pud = pud_offset(p4d, virt);
	if (pud_none(*pud)) {
		pmd = mk_pgtable_page(pgt);
		if (!pmd)
			return -ENOMEM;
		*pud = __pud(__pa(pmd) | _KERNPG_TABLE);
	}

	pmd = pmd_offset(pud, virt);
	*pmd = __pmd((phys & PMD_MASK) | prot);
	return 0;
}

/* Map the 2M page around @phys at @virt, executable */
int mk_pgtable_map(struct mk_ident_pgtable *pgt, unsigned long virt,
		   unsigned long phys)
{
	return mk_map_2m(pgt->pgd, pgt, virt, phys, __PAGE_KERNEL_LARGE_EXEC);
}

/* Map @start to @end at their physical addresses */
int mk_pgtable_map_ident(struct mk_ident_pgtable *pgt, unsigned long start,
			 unsigned long end)
{
	unsigned long addr;
	int ret;

	for (addr = round_down(start, PMD_SIZE); addr < end; addr += PMD_SIZE) {
		ret = mk_pgtable_map(pgt, addr, addr);
		if (ret)
			return ret;
	}
	return 0;
}

/**
 * mk_pgtable_build - Start a page table
 * @instance: Instance whose control block the pages come from, or NULL
 * @arena: Memory the pages come from if there is no @instance
 * @max_pages: How many pages the table may take
 *
 * Return: the table, to kfree() when no more is mapped into it, or an
 * ERR_PTR().
 */
struct mk_ident_pgtable *mk_pgtable_build(struct mk_instance *instance,
					  void *arena, int max_pages)
{
	struct mk_ident_pgtable *pgt;

	pgt = kzalloc_obj(*pgt, GFP_KERNEL);
	if (!pgt)
		return ERR_PTR(-ENOMEM);

	pgt->instance = instance;
	pgt->arena = arena;
	pgt->max_pages = max_pages;

	pgt->pgd = mk_pgtable_page(pgt);
	if (!pgt->pgd) {
		kfree(pgt);
		return ERR_PTR(-ENOMEM);
	}
	return pgt;
}

/*
 * Direct map base used by kernels that do not randomize memory layout.
 * Spawn kernels never receive KASLR_FLAG (the vmlinux boot path does not
 * set it), so this is where their direct map always sits, regardless of
 * their CONFIG_RANDOMIZE_MEMORY setting.
 */
unsigned long mk_default_page_offset(void)
{
	return pgtable_l5_enabled() ? __PAGE_OFFSET_BASE_L5 :
				      __PAGE_OFFSET_BASE_L4;
}
