/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _ARCH_X86_MULTIKERNEL_INTERNAL_H
#define _ARCH_X86_MULTIKERNEL_INTERNAL_H

#include <linux/pgtable.h>
#include <linux/types.h>
#include <asm/multikernel.h>

struct mk_instance;

/* pgtable.c: page tables a CPU runs on between kernels */
struct mk_ident_pgtable {
	pgd_t *pgd;
	struct mk_instance *instance;
	void *arena;
	int nr_pages;
	int max_pages;
};

struct mk_ident_pgtable *mk_pgtable_build(struct mk_instance *instance,
					  void *arena, int max_pages);
int mk_pgtable_map(struct mk_ident_pgtable *pgt, unsigned long virt,
		   unsigned long phys);
int mk_pgtable_map_ident(struct mk_ident_pgtable *pgt, unsigned long start,
			 unsigned long end);
int mk_map_2m(pgd_t *pgd, struct mk_ident_pgtable *pgt, unsigned long virt,
	      unsigned long phys, pteval_t prot);
unsigned long mk_default_page_offset(void);

/* park.c: the park table */
void mk_park_table_set_boot(phys_addr_t phys);
phys_addr_t mk_park_table_phys(void);
phys_addr_t mk_park_code_phys(void);
int mk_park_dispatch(u32 apic_id, u32 cmd, const u64 *args, unsigned int nargs);
bool mk_park_parked(u32 apic_id);
void mk_park_mark_faulty(u32 apic_id);

/* spawn.c: the way out of a park cell into this kernel */
int mk_wake_prepare(phys_addr_t code_phys);

/* direct_boot.S: the park loop, copied into the park table's code page */
extern char mk_cell_park_start[];
extern char mk_cell_park_end[];

/* direct_boot.S: the trampoline and its entry for a secondary CPU */
extern char multikernel_relocate_kernel_start[];
extern char multikernel_relocate_kernel_end[];
extern char mk_secondary_trampoline[];

/* head_64.S: where a secondary enters this kernel, on its page table already */
void multikernel_secondary_startup(void);

#endif /* _ARCH_X86_MULTIKERNEL_INTERNAL_H */
