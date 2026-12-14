// SPDX-License-Identifier: GPL-2.0-only
/*
 * Starting spawn kernels on parked CPUs
 *
 * Every CPU a kernel does not run on waits in its park table cell (see
 * park.c). The host boots an instance by sending the instance's boot
 * CPU into the trampoline, which switches to the instance's identity
 * page table and jumps to its kernel. Every kernel starts a CPU waiting
 * in its cell as a secondary the same way, through its own copy of the
 * trampoline.
 *
 * Copyright (C) 2026 Multikernel Technologies, Inc.
 */

#define pr_fmt(fmt) "mk_spawn: " fmt

#include <linux/delay.h>
#include <linux/err.h>
#include <linux/gfp.h>
#include <linux/init.h>
#include <linux/io.h>
#include <linux/jiffies.h>
#include <linux/kexec.h>
#include <linux/list.h>
#include <linux/mem_encrypt.h>
#include <linux/memblock.h>
#include <linux/mm.h>
#include <linux/multikernel.h>
#include <linux/mutex.h>
#include <linux/percpu.h>
#include <linux/pgtable.h>
#include <linux/printk.h>
#include <linux/reboot.h>
#include <linux/sched.h>
#include <linux/set_memory.h>
#include <linux/slab.h>
#include <linux/string.h>

#include <asm/apic.h>
#include <asm/bootparam.h>
#include <asm/multikernel.h>
#include <asm/processor.h>
#include <asm/reboot.h>
#include <asm/setup.h>
#include <asm/smp.h>
#include <asm/tsc.h>

#include "internal.h"

/* Set in spawn kernels: the context this kernel booted from */
static struct mk_spawn_context *mk_boot_context;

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

/*
 * Entries are written directly: set_pgd() would mirror a lower-half
 * entry into the PTI user table, which none of these tables has.
 */
static int mk_map_2m(pgd_t *pgd, struct mk_ident_pgtable *pgt,
		     unsigned long virt, unsigned long phys, pteval_t prot)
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

int mk_add_trampoline_mapping(struct mk_ident_pgtable *pgt,
			      unsigned long virt, unsigned long phys)
{
	return mk_map_2m(pgt->pgd, pgt, virt, phys, __PAGE_KERNEL_LARGE_EXEC);
}

int mk_ident_map_range(struct mk_ident_pgtable *pgt, unsigned long start,
		       unsigned long end)
{
	unsigned long addr;
	int ret;

	for (addr = round_down(start, PMD_SIZE); addr < end; addr += PMD_SIZE) {
		ret = mk_add_trampoline_mapping(pgt, addr, addr);
		if (ret)
			return ret;
	}
	return 0;
}

/* The pages come from @arena if there is one, else from @instance */
struct mk_ident_pgtable *mk_build_pgtable(struct mk_instance *instance,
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

static size_t mk_trampoline_size(void)
{
	return multikernel_relocate_kernel_end -
	       multikernel_relocate_kernel_start;
}

static int mk_spawn_ident_pgtable(struct mk_instance *instance)
{
	struct mk_memory_region *region;
	struct mk_ident_pgtable *pgt;
	int ret;

	if (instance->arch.ident_pgt)
		return 0;

	pgt = mk_build_pgtable(instance, NULL, MK_CTRL_PGTABLE_PAGES);
	if (IS_ERR(pgt))
		return PTR_ERR(pgt);

	list_for_each_entry(region, &instance->memory_regions, list) {
		ret = mk_ident_map_range(pgt, region->res.start,
					 region->res.end + 1);
		if (ret) {
			kfree(pgt);
			return ret;
		}
	}

	instance->arch.ident_pgt = pgt;
	return 0;
}

static int mk_spawn_trampoline(struct mk_instance *instance)
{
	struct mk_ident_pgtable *pgt = instance->arch.ident_pgt;
	unsigned long phys;
	void *va;
	int ret;

	if (instance->arch.trampoline_va)
		return 0;

	va = mk_instance_ctrl_alloc(instance, PAGE_SIZE, PAGE_SIZE);
	if (!va)
		return -ENOMEM;

	phys = virt_to_phys(va);
	memcpy(va, multikernel_relocate_kernel_start, mk_trampoline_size());

	ret = set_memory_x((unsigned long)va, 1);
	if (ret)
		return ret;

	ret = mk_add_trampoline_mapping(pgt, (unsigned long)va, phys);
	if (ret)
		return ret;

	/*
	 * On re-spawn, the CPU entering this trampoline is parked in the
	 * previously shut down spawn kernel and fetches through that kernel's
	 * direct map, which sits at the default base while ours may be
	 * randomized (CONFIG_RANDOMIZE_MEMORY). Map the default-base address
	 * too so those fetches survive the CR3 switch to this page table.
	 */
	ret = mk_add_trampoline_mapping(pgt, mk_default_page_offset() + phys,
					phys);
	if (ret)
		return ret;

	instance->arch.trampoline_va = va;
	return 0;
}

static int mk_spawn_context(struct mk_instance *instance)
{
	struct mk_spawn_context *ctx;

	if (instance->arch.spawn_ctx)
		return 0;

	ctx = mk_instance_ctrl_alloc(instance, sizeof(*ctx), PAGE_SIZE);
	if (!ctx)
		return -ENOMEM;

	memset(ctx, 0, sizeof(*ctx));
	/* The spawn checks this against where it found the context */
	ctx->self_phys = virt_to_phys(ctx);
	/* The memory the spawn must leave alone */
	ctx->ctrl_phys = instance->ctrl_phys;
	ctx->ctrl_size = MK_CTRL_BLOCK_SIZE;

	instance->arch.spawn_ctx = ctx;
	return 0;
}

/*
 * The loaders put the command line right behind boot_params and leave room
 * for COMMAND_LINE_SIZE. The segment was just restored from its load-time
 * copy, so a command line written there lasts for this run only.
 */
static int mk_spawn_boot_params(struct kimage *image,
				struct mk_instance *instance)
{
	struct mk_spawn_context *ctx = instance->arch.spawn_ctx;
	void *src;

	src = memremap(image->arch.mk_boot_params,
		       sizeof(ctx->bp) + COMMAND_LINE_SIZE, MEMREMAP_WB);
	if (!src)
		return -ENOMEM;

	memcpy(&ctx->bp, src, sizeof(ctx->bp));
	if (instance->cmdline)
		memcpy(src + sizeof(ctx->bp), instance->cmdline,
		       instance->cmdline_len);
	memunmap(src);

	/*
	 * The loader's E820 reflects the grant at load time; regions added
	 * or removed since then only exist in the live region list, which
	 * the manifest is also rebuilt from on every exec. Rebuild the map
	 * too, or the spawn boots with the memory it owned at load and the
	 * difference silently vanishes.
	 */
	return mk_e820_fill(instance, &ctx->bp);
}

/*
 * A spawn cannot calibrate against the legacy timers, which belong to the
 * host, so it takes over what the host measured on its boot CPU.
 */
static void mk_spawn_calibration(struct mk_spawn_context *ctx, int cpu)
{
	unsigned long lpj = cpu_data(cpu).loops_per_jiffy ?: loops_per_jiffy;

	ctx->boot_lps = lpj * HZ;
	ctx->boot_cpu_khz = cpu_khz;
	ctx->boot_tsc_khz = tsc_khz;
	ctx->boot_apic_hz = (unsigned long)lapic_timer_period * HZ;
}

/**
 * mk_arch_spawn_instance - Build boot state and start an instance's boot CPU
 * @image: Loaded kimage for the instance
 * @instance: Instance being spawned
 *
 * Builds or reuses the identity page tables, trampoline and spawn
 * context, stamps in the boot parameters the loader prepared, and
 * releases the instance's first CPU, which waits in its park cell like
 * every CPU the instance owns, into the trampoline.
 *
 * Each resource is stored in the instance as soon as it is built and is
 * never unwound, even when the spawn itself fails: all of them are carved
 * from the instance's control block, which only ever grows, and a partial
 * spawn may already have released its boot CPU into the trampoline, so
 * tearing it down would free memory a CPU is executing. A retry picks up
 * exactly where this attempt stopped; everything is returned to the pool
 * together when the instance's memory is torn down.
 *
 * Return: 0 once the boot CPU took the command, a negative errno otherwise.
 */
int mk_arch_spawn_instance(struct kimage *image, struct mk_instance *instance)
{
	u32 apic_id = mk_cpu_set_first(instance->cpus);
	int cpu = arch_cpu_from_physical_id(apic_id);
	phys_addr_t code_phys = mk_park_code_phys();
	struct mk_spawn_context *ctx;
	u64 args[4];
	int ret;

	if (!code_phys || cpu < 0)
		return -ENODEV;

	ret = mk_spawn_ident_pgtable(instance);
	if (ret)
		goto err;

	ret = mk_spawn_trampoline(instance);
	if (ret)
		goto err;

	/*
	 * The boot CPU leaves its park cell on this page table, so it must
	 * map the park code. Every exec, as the table may have been rebuilt.
	 */
	ret = mk_add_trampoline_mapping(instance->arch.ident_pgt, code_phys,
					code_phys);
	if (ret)
		goto err;

	ret = mk_spawn_context(instance);
	if (ret)
		goto err;

	ret = mk_spawn_boot_params(image, instance);
	if (ret)
		goto err;

	ctx = instance->arch.spawn_ctx;
	ctx->identity_cr3 = __pa(instance->arch.ident_pgt->pgd);
	ctx->kernel_entry = image->arch.mk_kernel_entry;
	ctx->park_table = mk_park_table_phys();
	mk_spawn_calibration(ctx, cpu);

	args[0] = ctx->identity_cr3;
	args[1] = virt_to_phys(&ctx->bp);
	args[2] = ctx->kernel_entry;
	args[3] = virt_to_phys(instance->arch.trampoline_va);

	return mk_park_dispatch(apic_id, MK_PARK_CMD_BOOT, args,
				ARRAY_SIZE(args));

err:
	pr_err("Failed to prepare the boot state of an instance: %d\n", ret);
	return ret;
}

/**
 * mk_arch_release_instance - Free an instance's spawn resources
 * @instance: Instance being torn down, every CPU it started parked
 *
 * The page table's pages, the trampoline and the spawn context are carved
 * from the instance's control block, which the caller returns to the pool
 * as one allocation; only what describes them is dropped here.
 */
void mk_arch_release_instance(struct mk_instance *instance)
{
	kfree(instance->arch.ident_pgt);
	instance->arch.ident_pgt = NULL;
	instance->arch.trampoline_va = NULL;
	instance->arch.spawn_ctx = NULL;
}

/* 0 once @phys_cpu waits in its cell, whichever kernel parked it */
int mk_arch_confirm_parked(mk_phys_cpu_t phys_cpu)
{
	return mk_park_wait((u32)phys_cpu);
}

bool mk_arch_cpu_faulty(mk_phys_cpu_t phys_cpu)
{
	return mk_park_faulty((u32)phys_cpu);
}

/**
 * mk_arch_register_cpu - Enumerate a pool CPU in this kernel's topology
 * @phys_id: Physical (APIC) ID of the CPU
 *
 * Called during early SMP configuration for every CPU this kernel may
 * ever own, including pool CPUs it does not own yet: the topology code
 * rejects APIC IDs it did not see during enumeration, so a CPU that is
 * not registered here can never be hot-added later.
 */
void __init mk_arch_register_cpu(u64 phys_id)
{
	topology_register_apic((u32)phys_id, CPU_ACPIID_INVALID, true);
}

/**
 * mk_init_boot_context - Take over the context a spawn kernel booted from
 * @ctx_phys: Where the context should be, going by the boot_params pointer
 *
 * Called early in a spawn kernel. The context is pool memory, which is
 * ordinary RAM to this kernel and in its direct map already.
 */
void mk_init_boot_context(phys_addr_t ctx_phys)
{
	struct mk_spawn_context *ctx;

	if (!ctx_phys) {
		pr_err("No boot context\n");
		return;
	}

	ctx = __va(ctx_phys);

	/*
	 * The caller found the context by subtracting this kernel's
	 * offsetof(bp) from the boot_params pointer, so a layout that
	 * differs from the host's lands at the wrong address, where every
	 * field is garbage. The host stamps the context with its own
	 * address to tell. Booting anyway appears to work and then fails
	 * much later, when this kernel shuts down and its CPUs park on
	 * nonsense addresses.
	 */
	if (ctx->self_phys != ctx_phys) {
		pr_err("Boot context at %pa is stamped %pa: host and spawn kernels must be built from the same source\n",
		       &ctx_phys, &ctx->self_phys);
		return;
	}

	mk_boot_context = ctx;

	/* Values given on the command line stay authoritative */
	if (!preset_lpj && ctx->boot_lps)
		preset_lpj = DIV_ROUND_CLOSEST_ULL(ctx->boot_lps, HZ);
	if (!lapic_timer_period && ctx->boot_apic_hz)
		lapic_timer_period =
			DIV_ROUND_CLOSEST_ULL(ctx->boot_apic_hz, HZ);

	mk_park_table_set_boot(ctx->park_table);

	/*
	 * The host's control area (this context, the host's boot trampoline,
	 * the identity page tables) sits in our memory and is handed to us
	 * as ordinary RAM. Keep the page allocator away from it: the next
	 * spawn of this instance boots from it.
	 */
	if (ctx->ctrl_phys && ctx->ctrl_size &&
	    memblock_reserve(ctx->ctrl_phys, ctx->ctrl_size))
		pr_err("Failed to reserve control area %pa (%lu bytes)\n",
		       &ctx->ctrl_phys, ctx->ctrl_size);
}

/*
 * The trampoline this kernel starts CPUs from their park cells through,
 * in a page of its own memory that no other kernel writes. The page an
 * instance's parent booted it through stays the parent's.
 *
 * A CPU leaving its cell switches to mk_wake_pgd, which maps the park
 * code page and the trampoline at their physical addresses. Both are
 * built once; a wake only maps the park code page, which moves when
 * the first kernel rebuilds the table.
 */
static phys_addr_t mk_trampoline_phys __ro_after_init;
static pgd_t *mk_wake_pgd __ro_after_init;

static int __init mk_prepare_trampoline(void)
{
	unsigned long page = __get_free_page(GFP_KERNEL);
	pgd_t *pgd = (pgd_t *)get_zeroed_page(GFP_KERNEL);
	phys_addr_t phys;
	int ret = -ENOMEM;

	if (!page || !pgd)
		goto err_free;

	memcpy((void *)page, multikernel_relocate_kernel_start,
	       mk_trampoline_size());

	ret = set_memory_rox(page, 1);
	if (ret)
		goto err_free;

	phys = __pa(page);
	ret = mk_map_2m(pgd, NULL, phys, phys, __PAGE_KERNEL_LARGE_EXEC);
	if (ret)
		return ret;

	/*
	 * The trampoline switches to init_mm's page table while still
	 * running at its physical address, so map it there too, in init_mm
	 * rather than the current CR3: a wake runs in the cpuhp kthread,
	 * which may be borrowing a user mm (lazy TLB). The mapping stays,
	 * so it must not be writable and executable at once.
	 */
	ret = mk_map_2m(init_mm.pgd, NULL, phys, phys,
			__PAGE_KERNEL_LARGE_EXEC & ~_PAGE_RW);
	if (ret)
		return ret;

	mk_wake_pgd = pgd;
	mk_trampoline_phys = phys;
	return 0;

err_free:
	free_page((unsigned long)pgd);
	free_page(page);
	return ret;
}
early_initcall(mk_prepare_trampoline);

/*
 * Whether cpuhp starts @apicid from its park cell. A spawn has no other
 * way. The first kernel starts its CPUs by INIT, except one waiting in
 * its cell: that one leaves through the cell, which then reads RUNNING.
 */
bool mk_starts_from_cell(u32 apicid)
{
	return mk_spawned() || mk_park_parked(apicid);
}

/* Start a CPU waiting in its park cell as a secondary of this kernel */
int mk_start_from_cell(u32 apicid, unsigned int cpu)
{
	phys_addr_t code_phys = mk_park_code_phys();
	u64 args[6];
	int ret;

	if (!mk_trampoline_phys) {
		pr_err("No trampoline to start CPU %u with\n", cpu);
		return -ENODEV;
	}
	if (!code_phys)
		return -ENODEV;

	ret = mk_map_2m(mk_wake_pgd, NULL, code_phys, code_phys,
			__PAGE_KERNEL_LARGE_EXEC);
	if (ret)
		return ret;

	args[0] = __pa(mk_wake_pgd);
	args[1] = (unsigned long)multikernel_secondary_startup;
	args[2] = per_cpu_offset(cpu);
	args[3] = (unsigned long)idle_task(cpu)->thread.sp;
	args[4] = mk_trampoline_phys +
		  (mk_secondary_trampoline - multikernel_relocate_kernel_start);
	args[5] = __sme_pa(init_mm.pgd);

	return mk_park_dispatch(apicid, MK_PARK_CMD_SECONDARY, args,
				ARRAY_SIZE(args));
}

int mk_arch_pool_map(phys_addr_t start, size_t size)
{
	init_memory_mapping(start, start + size, PAGE_KERNEL);
	return 0;
}

void mk_arch_pool_unmap(phys_addr_t start, size_t size)
{
	kernel_physical_mapping_remove(start, start + size);
}

int mk_arch_pool_chunk_added(phys_addr_t start, size_t size)
{
	if (!mk_pool)
		return -ENODEV;

	guard(mutex)(&mk_park_lock);

	/*
	 * A pool emptied of memory has no park table, so the chunk that
	 * refills it has to bring one back: a CPU handed to a pool with
	 * nowhere to park would halt permanently.
	 */
	return mk_park_table_create();
}

/**
 * mk_arch_pool_park_setup - Set up pool parking
 *
 * Called when the baseline is applied, once the memory pool exists.
 * Builds the park table in pool memory, unless this kernel inherited
 * one from the kernel that spawned it.
 *
 * Return: 0 on success, a negative errno otherwise.
 */
int mk_arch_pool_park_setup(void)
{
	if (!mk_pool)
		return -ENODEV;

	guard(mutex)(&mk_park_lock);

	if (!mk_park_table_phys() && mk_pool_empty())
		return -ENODEV;

	return mk_park_table_create();
}

/* The park table, which no later kernel may hand out, as base,size pairs */
int mk_arch_pool_park_regions(u64 *pairs, int max)
{
	guard(mutex)(&mk_park_lock);

	return mk_park_table_regions(pairs, max);
}

/* Does the park table live in this range? */
bool mk_arch_pool_park_uses(phys_addr_t start, size_t size)
{
	guard(mutex)(&mk_park_lock);

	return mk_park_table_uses(start, size);
}

/**
 * mk_arch_pool_park_teardown - Return the park table to the pool
 *
 * The table is pool memory, so the chunk holding it cannot be removed
 * while it exists, and it may only go while no CPU waits in it. The
 * next baseline builds it again, possibly elsewhere.
 *
 * Return: 0 if the table is gone or there was none, -EBUSY if a CPU may
 * still be parked.
 */
int mk_arch_pool_park_teardown(void)
{
	if (!mk_pool)
		return 0;

	guard(mutex)(&mk_park_lock);

	if (!mk_pool_cpus_returned())
		return -EBUSY;

	return mk_park_table_destroy();
}

static struct machine_ops mk_native_ops __ro_after_init;

/*
 * The native restart asks ACPI, the keyboard controller and the BIOS in
 * turn, and leaves a flag for the BIOS in low memory: a spawn has none of
 * them. The reset control register needs no firmware.
 */
static void __noreturn mk_machine_reset(void)
{
	u8 code = reboot_mode == REBOOT_WARM ? 0x06 : 0x0E;
	u8 cf9 = inb(0xcf9) & ~code;

	for (;;) {
		outb(cf9 | 2, 0xcf9);
		udelay(50);
		outb(cf9 | code, 0xcf9);
		udelay(50);
	}
}

/*
 * A spawn that fenced its host is the machine: nothing is left to hand
 * parked CPUs out again, so from here on it goes down as a machine does.
 */
void mk_arch_promote(void)
{
	mk_e820_promote();

	machine_ops = mk_native_ops;
	machine_ops.emergency_restart = mk_machine_reset;
}

/*
 * halt/poweroff/reboot in a spawn kernel must not go through the native
 * machine ops: native_machine_halt() disables the local APICs, which
 * makes the CPUs unreachable for re-spawn, and native_machine_restart()
 * pokes the platform reset hardware, which would reset the entire
 * machine including the host. Park every CPU in the pool wait loop
 * instead, returning them to the multikernel pool.
 */
static void __noreturn mk_machine_halt(void)
{
	mk_halt_to_pool();
}

static void __noreturn mk_machine_restart(char *cmd)
{
	mk_machine_halt();
}

/*
 * stop_this_cpu() is where REBOOT_VECTOR, the smp_stop NMI and panic's
 * smp_send_stop() put a CPU on the way down. Its native tail marks the
 * CPU offline and dead-halts it inside this kernel's image: from then
 * on even the host's force-halt NMI is discarded on entry, the CPU is
 * unreachable, and the instance can never be re-spawned. Park instead.
 */
static void __noreturn mk_stop_this_cpu(void)
{
	mk_arch_enter_pool_state(NULL);
}

static int __init mk_spawn_reboot_init(void)
{
	if (!mk_boot_context)
		return 0;

	mk_native_ops = machine_ops;
	machine_ops.halt = mk_machine_halt;
	machine_ops.power_off = mk_machine_halt;
	machine_ops.restart = mk_machine_restart;
	machine_ops.emergency_restart = mk_machine_halt;
	smp_ops.stop_this_cpu = mk_stop_this_cpu;

	return 0;
}
core_initcall(mk_spawn_reboot_init);
