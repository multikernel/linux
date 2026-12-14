/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _ARCH_X86_MULTIKERNEL_INTERNAL_H
#define _ARCH_X86_MULTIKERNEL_INTERNAL_H

#include <linux/pgtable.h>
#include <linux/types.h>
#include <asm/multikernel.h>

struct mk_instance;

/*
 * A page table of 2M pages that a CPU runs on between kernels. Its pages
 * come from an instance's control block or from an arena, and go back
 * with it as a whole.
 */
struct mk_ident_pgtable {
	pgd_t *pgd;
	struct mk_instance *instance;
	void *arena;
	int nr_pages;
	int max_pages;
};

/* Cell park loop, copied once into the park table's code page */
extern char mk_cell_park_start[];
extern char mk_cell_park_end[];

/* park.c: the park table */
int mk_park_table_create(void);
int mk_park_table_destroy(void);
void mk_park_table_set_boot(phys_addr_t phys);
phys_addr_t mk_park_table_phys(void);
bool mk_park_table_uses(phys_addr_t start, size_t size);
int mk_park_table_regions(u64 *pairs, int max);
phys_addr_t mk_park_code_phys(void);
int mk_park_dispatch(u32 apic_id, u32 cmd, const u64 *args, unsigned int nargs);
int mk_park_wait(u32 apic_id);
bool mk_park_parked(u32 apic_id);
void mk_park_mark_faulty(u32 apic_id);
bool mk_park_faulty(u32 apic_id);

/* spawn.c: page table helpers the park table shares with spawn */
struct mk_ident_pgtable *mk_build_pgtable(struct mk_instance *instance,
					  void *arena, int max_pages);
int mk_add_trampoline_mapping(struct mk_ident_pgtable *pgt,
			      unsigned long virt, unsigned long phys);
unsigned long mk_default_page_offset(void);
int mk_ident_map_range(struct mk_ident_pgtable *pgt, unsigned long start,
		       unsigned long end);

/* direct_boot.S: the trampoline and its entry for a secondary CPU */
extern char multikernel_relocate_kernel_start[];
extern char multikernel_relocate_kernel_end[];
extern char mk_secondary_trampoline[];

/* head_64.S: where a secondary enters this kernel, on its page table already */
void multikernel_secondary_startup(void);

#endif /* _ARCH_X86_MULTIKERNEL_INTERNAL_H */
