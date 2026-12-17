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

/* Set in spawn kernels, once the context this kernel booted from checked out */
static bool mk_boot_context_valid __ro_after_init;

/*
 * What an instance boots through: the context, the trampoline page and
 * the pages of the identity page table, in that order. It is pool memory,
 * which no kernel has in its allocator.
 */
#define MK_BOOT_PGTABLE_PAGES	64
#define MK_BOOT_AREA_SIZE	(sizeof(struct mk_spawn_context) + \
				 (1 + MK_BOOT_PGTABLE_PAGES) * PAGE_SIZE)

static void *mk_boot_area(struct mk_instance *instance)
{
	if (!instance->arch.boot_area)
		instance->arch.boot_area = mk_pool_mem_zalloc(MK_BOOT_AREA_SIZE);
	if (!instance->arch.boot_area)
		return NULL;
	return phys_to_virt(instance->arch.boot_area);
}

static size_t mk_trampoline_size(void)
{
	return multikernel_relocate_kernel_end -
	       multikernel_relocate_kernel_start;
}

/*
 * The page table the boot CPU runs on from its park cell to the kernel: the
 * instance's memory and what it boots through at their physical addresses,
 * and the park code, which is where the CPU is when it switches to this
 * table.
 */
static int mk_spawn_ident_pgtable(struct mk_instance *instance)
{
	phys_addr_t code_phys = mk_park_code_phys();
	void *area = mk_boot_area(instance);
	struct mk_range *region;
	struct mk_ident_pgtable *pgt;
	int ret;

	if (instance->arch.ident_pgt)
		return 0;
	if (!area)
		return -ENOMEM;

	pgt = mk_pgtable_build(area + sizeof(struct mk_spawn_context) + PAGE_SIZE,
			       MK_BOOT_PGTABLE_PAGES);
	if (IS_ERR(pgt))
		return PTR_ERR(pgt);

	ret = mk_pgtable_map(pgt, code_phys, code_phys);
	if (ret)
		goto err_free;

	ret = mk_pgtable_map_ident(pgt, instance->arch.boot_area,
				   instance->arch.boot_area + MK_BOOT_AREA_SIZE);
	if (ret)
		goto err_free;

	list_for_each_entry(region, &instance->res.memory, list) {
		ret = mk_pgtable_map_ident(pgt, region->res.start,
					   region->res.end + 1);
		if (ret)
			goto err_free;
	}

	instance->arch.ident_pgt = pgt;
	return 0;

err_free:
	kfree(pgt);
	return ret;
}

static int mk_spawn_trampoline(struct mk_instance *instance)
{
	struct mk_ident_pgtable *pgt = instance->arch.ident_pgt;
	unsigned long phys;
	void *va;
	int ret;

	if (instance->arch.trampoline_va)
		return 0;

	va = mk_boot_area(instance) + sizeof(struct mk_spawn_context);
	phys = virt_to_phys(va);
	memcpy(va, multikernel_relocate_kernel_start, mk_trampoline_size());

	ret = set_memory_x((unsigned long)va, 1);
	if (ret)
		return ret;

	ret = mk_pgtable_map(pgt, (unsigned long)va, phys);
	if (ret)
		return ret;

	/*
	 * On re-spawn, the CPU entering this trampoline is parked in the
	 * previously shut down spawn kernel and fetches through that kernel's
	 * direct map, which sits at the default base while ours may be
	 * randomized (CONFIG_RANDOMIZE_MEMORY). Map the default-base address
	 * too so those fetches survive the CR3 switch to this page table.
	 */
	ret = mk_pgtable_map(pgt, mk_default_page_offset() + phys, phys);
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

	ctx = mk_boot_area(instance);
	memset(ctx, 0, sizeof(*ctx));
	/* The spawn checks this against where it found the context */
	ctx->self_phys = virt_to_phys(ctx);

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
 * never unwound, even when the spawn itself fails: a partial spawn may
 * already have released its boot CPU into the trampoline, so tearing it
 * down would free memory a CPU is executing. A retry picks up exactly
 * where this attempt stopped; everything is returned to the pool together
 * when the instance's memory is torn down.
 *
 * Return: 0 once the boot CPU took the command, a negative errno otherwise.
 */
int mk_arch_spawn_instance(struct kimage *image, struct mk_instance *instance)
{
	u32 apic_id = mk_cpu_set_first(&instance->res.cpus);
	int cpu = arch_cpu_from_physical_id(apic_id);
	struct mk_spawn_context *ctx;
	u64 args[4];
	int ret;

	if (!mk_park_code_phys() || cpu < 0)
		return -ENODEV;

	ret = mk_spawn_ident_pgtable(instance);
	if (ret)
		goto err;

	ret = mk_spawn_trampoline(instance);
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
 */
void mk_arch_release_instance(struct mk_instance *instance)
{
	kfree(instance->arch.ident_pgt);
	instance->arch.ident_pgt = NULL;
	instance->arch.trampoline_va = NULL;
	instance->arch.spawn_ctx = NULL;

	if (instance->arch.boot_area) {
		mk_pool_mem_zfree(instance->arch.boot_area, MK_BOOT_AREA_SIZE);
		instance->arch.boot_area = 0;
	}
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
 * Called early in a spawn kernel. The context is the host's pool memory,
 * which is not RAM to this kernel and so not in its direct map.
 */
void __init mk_init_boot_context(phys_addr_t ctx_phys)
{
	struct mk_spawn_context *ctx;

	if (!ctx_phys) {
		pr_err("No boot context\n");
		return;
	}

	ctx = early_memremap(ctx_phys, sizeof(*ctx));
	if (!ctx) {
		pr_err("Failed to map the boot context at %pa\n", &ctx_phys);
		return;
	}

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
		goto out;
	}

	mk_boot_context_valid = true;

	/* Values given on the command line stay authoritative */
	if (!preset_lpj && ctx->boot_lps)
		preset_lpj = DIV_ROUND_CLOSEST_ULL(ctx->boot_lps, HZ);
	if (!lapic_timer_period && ctx->boot_apic_hz)
		lapic_timer_period =
			DIV_ROUND_CLOSEST_ULL(ctx->boot_apic_hz, HZ);

	mk_park_table_set_boot(ctx->park_table);
out:
	early_memunmap(ctx, sizeof(*ctx));
}

/*
 * The trampoline this kernel starts CPUs from their park cells through,
 * in a page of its own memory that no other kernel writes. The page an
 * instance's parent booted it through stays the parent's.
 *
 * A CPU leaving its cell switches to mk_wake_pgd, which maps the park
 * code page and the trampoline at their physical addresses.
 */
static phys_addr_t mk_trampoline_phys;
static pgd_t *mk_wake_pgd;

/**
 * mk_wake_prepare - Build the way out of a park cell into this kernel
 * @code_phys: The park code page, which never moves
 *
 * Called once, when this kernel gets its park table. A kernel that has
 * none starts no CPU from a cell.
 *
 * Return: 0 on success, a negative errno otherwise.
 */
int mk_wake_prepare(phys_addr_t code_phys)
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
	ret = mk_map_2m(pgd, NULL, phys, phys, __PAGE_KERNEL_LARGE_EXEC) ?:
	      mk_map_2m(pgd, NULL, code_phys, code_phys,
			__PAGE_KERNEL_LARGE_EXEC);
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
	u64 args[6];

	if (!mk_trampoline_phys) {
		pr_err("No trampoline to start CPU %u with\n", cpu);
		return -ENODEV;
	}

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

int mk_arch_chunk_map(phys_addr_t start, size_t size)
{
	init_memory_mapping(start, start + size, PAGE_KERNEL);
	return 0;
}

void mk_arch_chunk_unmap(phys_addr_t start, size_t size)
{
	kernel_physical_mapping_remove(start, start + size);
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
static void __noreturn mk_spawn_stop_this_cpu(void)
{
	mk_arch_enter_pool_state(NULL);
}

static int __init mk_spawn_reboot_init(void)
{
	if (!mk_boot_context_valid)
		return 0;

	mk_native_ops = machine_ops;
	machine_ops.halt = mk_machine_halt;
	machine_ops.power_off = mk_machine_halt;
	machine_ops.restart = mk_machine_restart;
	machine_ops.emergency_restart = mk_machine_halt;
	smp_ops.stop_this_cpu = mk_spawn_stop_this_cpu;

	return 0;
}
core_initcall(mk_spawn_reboot_init);
