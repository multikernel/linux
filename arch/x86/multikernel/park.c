// SPDX-License-Identifier: GPL-2.0-only
/*
 * The park table
 *
 * Every CPU of the machine has one cell, where it waits whenever no
 * kernel runs on it. The first kernel builds the table and every later
 * kernel inherits it, including a successor that took over from its
 * host, so a parked CPU is always in the same place: handing it to
 * another kernel is bookkeeping, and any kernel can tell whether it is
 * parked, however many generations ago it was parked, by reading the
 * cell's state, which only the CPU itself writes.
 *
 * The table is what firmware is on architectures that have it park
 * CPUs, and like firmware it has memory of its own: a chunk the first
 * kernel takes out of itself and no kernel ever gives back or moves.
 *
 * Every kernel maps the code page at its physical address in init_mm and
 * enters it there, so the page table it switches to maps the table at
 * its physical address and nothing else, whichever kernel built it.
 *
 * Copyright (C) 2026 Multikernel Technologies, Inc.
 */

#define pr_fmt(fmt) "mk_park: " fmt

#include <linux/atomic.h>
#include <linux/cpufeature.h>
#include <linux/cpumask.h>
#include <linux/err.h>
#include <linux/init.h>
#include <linux/iopoll.h>
#include <linux/ioport.h>
#include <linux/mem_encrypt.h>
#include <linux/mm.h>
#include <linux/multikernel.h>
#include <linux/numa.h>
#include <linux/overflow.h>
#include <linux/printk.h>
#include <linux/set_memory.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/time.h>

#include <asm/apic.h>
#include <asm/multikernel.h>
#include <asm/tlbflush.h>

#include "internal.h"

typedef void (*mk_cell_park_fn)(unsigned long park_cr3, unsigned long cell_phys,
				unsigned long mwait_usable);

/* Set once, when this kernel builds the table or inherits it */
static struct mk_park_table *mk_park;
static phys_addr_t mk_park_boot_phys __initdata;

static u64 mk_park_word(u32 state, u32 cmd)
{
	return (u64)cmd << 32 | state;
}

static struct mk_park_cell *mk_park_cell(u32 apic_id)
{
	struct mk_park_cell *cells;
	unsigned int i;

	if (!mk_park)
		return NULL;

	cells = __va(mk_park->cells_phys);
	for (i = 0; i < mk_park->nr_cells; i++) {
		if (mk_park->apic_id[i] == apic_id)
			return &cells[i];
	}
	return NULL;
}

static size_t mk_park_header_size(unsigned int nr_cells)
{
	return PAGE_ALIGN(struct_size(mk_park, apic_id, nr_cells));
}

/* The header, the code page, a cell per CPU, then the page table's pages */
static size_t mk_park_table_size(unsigned int nr_cells)
{
	return mk_park_header_size(nr_cells) +
	       (1 + nr_cells + MK_PARK_PGTABLE_PAGES) * PAGE_SIZE;
}

static void mk_park_table_init(struct mk_park_table *t, size_t size,
			       unsigned int nr_cells)
{
	unsigned int i = 0;
	int cpu;

	memset(t, 0, size);
	t->magic = MK_PARK_MAGIC;
	t->version = MK_PARK_VERSION;
	t->nr_cells = nr_cells;
	t->size = size;
	t->code_phys = __pa(t) + mk_park_header_size(nr_cells);
	t->cells_phys = t->code_phys + PAGE_SIZE;
	for_each_possible_cpu(cpu)
		t->apic_id[i++] = arch_cpu_physical_id(cpu);

	memcpy(__va(t->code_phys), mk_cell_park_start,
	       mk_cell_park_end - mk_cell_park_start);
}

/* The page table parked CPUs run on: the table at its physical address */
static int mk_park_build_pgtable(struct mk_park_table *t)
{
	void *arena = __va(t->cells_phys + t->nr_cells * PAGE_SIZE);
	phys_addr_t phys = __pa(t);
	struct mk_ident_pgtable *pgt;
	int ret;

	pgt = mk_pgtable_build(arena, MK_PARK_PGTABLE_PAGES);
	if (IS_ERR(pgt))
		return PTR_ERR(pgt);

	ret = mk_pgtable_map_ident(pgt, phys, phys + t->size);
	if (!ret)
		t->park_cr3 = __pa(pgt->pgd);

	kfree(pgt);
	return ret;
}

/*
 * Make a table, which is mapped, the one this kernel parks and finds CPUs
 * in. A CPU enters and leaves the code page at its physical address,
 * through init_mm: the mapping stays, so it must not be writable.
 */
static int mk_park_table_adopt(struct mk_park_table *t)
{
	unsigned long code_va = (unsigned long)__va(t->code_phys);
	int ret;

	ret = set_memory_ro(code_va, 1) ?:
	      mk_map_2m(init_mm.pgd, NULL, t->code_phys, t->code_phys,
			__PAGE_KERNEL_LARGE_EXEC & ~_PAGE_RW);
	if (ret)
		return ret;

	/* Readers take the pointer without a lock, so publish a complete table */
	smp_store_release(&mk_park, t);
	return 0;
}

static int mk_park_table_create(void)
{
	unsigned int nr = num_possible_cpus();
	struct mk_chunk *chunk;
	struct mk_park_table *t;
	phys_addr_t phys;
	size_t size;
	int ret;

	if (WARN_ON_ONCE(mk_cell_park_end - mk_cell_park_start > PAGE_SIZE))
		return -E2BIG;

	chunk = mk_chunk_take(MK_ANYWHERE, mk_park_table_size(nr), NUMA_NO_NODE,
			      "Multikernel Park Table");
	if (IS_ERR(chunk))
		return PTR_ERR(chunk);
	phys = chunk->range.res.start;
	size = resource_size(&chunk->range.res);

	ret = mk_chunk_map(phys, size);
	if (ret)
		goto err_return;

	t = __va(phys);
	mk_park_table_init(t, size, nr);

	ret = mk_park_build_pgtable(t) ?: mk_park_table_adopt(t);
	if (ret)
		goto err_unmap;

	pr_info("park table at %pa, %u cells\n", &phys, nr);
	return 0;

err_unmap:
	mk_chunk_unmap(phys, size);
err_return:
	mk_chunk_return(chunk);
	return ret;
}

/**
 * mk_arch_park_setup - Give this kernel a park table
 *
 * Called when a baseline is applied, which the pool lock serializes. The
 * first one builds the table; a kernel that inherited one from its parent
 * keeps using that.
 *
 * Return: 0 if there is a table now, a negative errno otherwise.
 */
int mk_arch_park_setup(void)
{
	return mk_park ? 0 : mk_park_table_create();
}

/* The table this spawn kernel's parent gave it, attached at early_initcall */
void __init mk_park_table_set_boot(phys_addr_t phys)
{
	mk_park_boot_phys = phys;
}

static int __init mk_park_table_attach(void)
{
	phys_addr_t phys = mk_park_boot_phys;
	struct mk_park_table *t;
	size_t size = PAGE_SIZE;
	int ret;

	if (!phys)
		return 0;

	/* The first page says how large the table is */
	ret = mk_chunk_map(phys, size);
	if (ret)
		return ret;

	t = __va(phys);
	if (t->magic != MK_PARK_MAGIC || t->version != MK_PARK_VERSION) {
		pr_err("table at %pa is magic %#x version %u, not %u: CPUs cannot park\n",
		       &phys, t->magic, t->version, MK_PARK_VERSION);
		ret = -EINVAL;
		goto err_unmap;
	}

	size = t->size;
	ret = mk_chunk_map(phys, size) ?: mk_park_table_adopt(t);
	if (ret)
		goto err_unmap;

	pr_info("inherited the park table at %pa, %u cells\n", &phys,
		t->nr_cells);
	return 0;

err_unmap:
	mk_chunk_unmap(phys, size);
	return ret;
}
early_initcall(mk_park_table_attach);

phys_addr_t mk_park_table_phys(void)
{
	return mk_park ? __pa(mk_park) : 0;
}

phys_addr_t mk_park_code_phys(void)
{
	return mk_park ? mk_park->code_phys : 0;
}

/* The table, which no kernel may hand out as memory, as a base,size pair */
int mk_arch_park_regions(u64 *pairs, int max)
{
	if (!mk_park)
		return 0;
	if (max < 1)
		return -E2BIG;

	pairs[0] = __pa(mk_park);
	pairs[1] = mk_park->size;
	return 1;
}

/**
 * mk_park_dispatch - Send a parked CPU on its way
 * @apic_id: The CPU
 * @cmd: MK_PARK_CMD_BOOT or MK_PARK_CMD_SECONDARY
 * @args: Its arguments, see the command definitions
 * @nargs: How many
 *
 * Publishes only to a CPU whose cell reads PARKED, and waits for it to
 * claim the command. On timeout the command is revoked; a CPU that
 * claims it first goes ahead.
 *
 * Return: 0 once the CPU left its cell, -EBUSY if it was not parked,
 * -ETIMEDOUT if it never claimed the command.
 */
int mk_park_dispatch(u32 apic_id, u32 cmd, const u64 *args, unsigned int nargs)
{
	u64 idle = mk_park_word(MK_PARK_PARKED, MK_PARK_CMD_NONE);
	u64 published = mk_park_word(MK_PARK_PARKED, cmd);
	struct mk_park_cell *cell = mk_park_cell(apic_id);
	u64 word;
	int ret;

	if (!cell)
		return -ENODEV;
	if (WARN_ON_ONCE(nargs > ARRAY_SIZE(cell->arg)))
		return -EINVAL;

	/* The cmpxchg orders the arguments before the command */
	memcpy(cell->arg, args, nargs * sizeof(*args));
	if (cmpxchg(&cell->word, idle, published) != idle) {
		pr_err("CPU (APIC %u) is not parked\n", apic_id);
		return -EBUSY;
	}

	ret = read_poll_timeout(READ_ONCE, word, word != published, 10,
				USEC_PER_SEC, false, cell->word);
	if (ret && cmpxchg(&cell->word, published, idle) != published)
		ret = 0;
	if (ret)
		pr_err("CPU (APIC %u) did not claim command %u\n", apic_id,
		       cmd);
	return ret;
}

/* Whether a CPU waits in its cell right now */
bool mk_park_parked(u32 apic_id)
{
	struct mk_park_cell *cell = mk_park_cell(apic_id);

	return cell && READ_ONCE(cell->state) == MK_PARK_PARKED;
}

/* 0 once @phys_cpu waits in its cell, whichever kernel parked it */
int mk_arch_confirm_parked(mk_phys_cpu_t phys_cpu)
{
	struct mk_park_cell *cell = mk_park_cell(phys_cpu);
	u32 state;

	if (!cell)
		return -ENODEV;

	return read_poll_timeout(READ_ONCE, state, state == MK_PARK_PARKED, 10,
				 USEC_PER_SEC, false, cell->state);
}

/* Whether this CPU has a cell to park in */
bool mk_park_ready(void)
{
	return mk_park_cell(read_apic_id());
}

/*
 * Park this CPU in its cell; returns only if it has none. The park code is
 * a copy in the table, which no CFI type hash precedes.
 *
 * Only init_mm maps the code page at its physical address, and the CPU
 * may be on any mm here, such as the one an NMI interrupted. LASS would
 * refuse to fetch from the lower half at all.
 */
void __nocfi mk_park_this_cpu(void)
{
	struct mk_park_cell *cell = mk_park_cell(read_apic_id());
	mk_cell_park_fn park;

	if (!cell)
		return;

	cr4_clear_bits(X86_CR4_LASS);
	native_write_cr3(__sme_pa(init_mm.pgd));

	park = (mk_cell_park_fn)mk_park->code_phys;
	park(mk_park->park_cr3, __pa(cell), boot_cpu_has(X86_FEATURE_MWAIT));
}

/*
 * Mark a CPU as broken, for every kernel that inherits the table. The mark
 * is never cleared: only a reboot of the machine makes a new table.
 */
void mk_park_mark_faulty(u32 apic_id)
{
	struct mk_park_cell *cell = mk_park_cell(apic_id);

	if (cell)
		WRITE_ONCE(cell->faulty, 1);
}

bool mk_arch_cpu_faulty(mk_phys_cpu_t phys_cpu)
{
	struct mk_park_cell *cell = mk_park_cell(phys_cpu);

	return cell && READ_ONCE(cell->faulty);
}
