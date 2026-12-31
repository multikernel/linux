// SPDX-License-Identifier: GPL-2.0
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/pnp.h>
#include <linux/acpi.h>
#include <linux/efi.h>
#include <linux/math64.h>
#include <linux/multikernel.h>
#include <linux/time64.h>

#include <asm/acpi.h>
#include <asm/setup.h>
#include <asm/multikernel.h>
#include <asm/bios_ebda.h>
#include <asm/x86_init.h>
#include <asm/i8259.h>
#include <asm/mc146818rtc.h>
#include <asm/tsc.h>
#include <asm/pci_x86.h>
#include <asm/e820/api.h>
#include <asm/apic.h>
#include <asm/apicdef.h>
#include <linux/cpufeature.h>
#include <asm/mpspec.h>
#include <asm/page.h>
#include <linux/pgtable.h>
#include <asm/pgtable.h>
#include <asm/pgtable_64_types.h>

/* External functions for page table population */
extern pmd_t *populate_extra_pmd(unsigned long vaddr);

/* Physical address of original boot_params (saved during boot) */
extern unsigned long orig_boot_params;

#ifdef CONFIG_MULTIKERNEL
static unsigned long multikernel_cpu_khz;
static unsigned long multikernel_tsc_khz;
static u64 multikernel_wall_ns;
static u64 multikernel_wall_tsc;

static unsigned long multikernel_calibrate_cpu(void)
{
	return multikernel_cpu_khz;
}

static unsigned long multikernel_calibrate_tsc(void)
{
	return multikernel_tsc_khz;
}

static void multikernel_get_wallclock(struct timespec64 *now)
{
	u64 ns = multikernel_wall_ns +
		 mul_u64_u32_div(rdtsc() - multikernel_wall_tsc, NSEC_PER_MSEC,
				 multikernel_tsc_khz);

	*now = ns_to_timespec64(ns);
}

static struct mk_spawn_context * __init multikernel_spawn_context(void)
{
	phys_addr_t ctx_phys = orig_boot_params -
		offsetof(struct mk_spawn_context, bp);
	struct mk_spawn_context *ctx = __va(ctx_phys);

	return ctx->self_phys == ctx_phys ? ctx : NULL;
}

/*
 * The firmware tables are the host's and outside this instance's memory.
 * Without EFI the scan would fall back to the legacy BIOS area and find
 * them only on some hosts. So look at them only when the host says so.
 */
static void __init multikernel_setup_dmi(void)
{
	struct mk_spawn_context *ctx = multikernel_spawn_context();

	if (!ctx || !ctx->boot_dmi) {
		x86_init.resources.dmi_setup = x86_init_noop;
		return;
	}
#ifdef CONFIG_EFI
	if (ctx->boot_smbios != EFI_INVALID_TABLE_ADDR ||
	    ctx->boot_smbios3 != EFI_INVALID_TABLE_ADDR) {
		efi.smbios = ctx->boot_smbios;
		efi.smbios3 = ctx->boot_smbios3;
		set_bit(EFI_CONFIG_TABLES, &efi.flags);
	}
#endif
}

static void __init multikernel_setup_calibration(void)
{
	struct mk_spawn_context *ctx = multikernel_spawn_context();

	if (!ctx || !ctx->boot_tsc_khz)
		return;

	multikernel_tsc_khz = ctx->boot_tsc_khz;
	multikernel_cpu_khz = ctx->boot_cpu_khz ?: ctx->boot_tsc_khz;
	x86_platform.calibrate_cpu = multikernel_calibrate_cpu;
	x86_platform.calibrate_tsc = multikernel_calibrate_tsc;
	setup_force_cpu_cap(X86_FEATURE_TSC_KNOWN_FREQ);

	if (ctx->boot_wall_ns) {
		multikernel_wall_ns = ctx->boot_wall_ns;
		multikernel_wall_tsc = ctx->boot_wall_tsc;
		x86_platform.get_wallclock = multikernel_get_wallclock;
	}
}

#ifdef CONFIG_X86_64
/*
 * Multikernel pagetable initialization.
 *
 * On x86_64, set_pte_vaddr() expects PGD entries to already exist.
 * Normal boot relies on KASAN to create PGD[508] for CPU_ENTRY_AREA,
 * but spawn kernels may not have KASAN enabled.
 *
 * This function:
 * 1. Calls native_pagetable_init (paging_init) to set up page tables
 * 2. Ensures PGD[508] exists for CPU_ENTRY_AREA before trap_init() runs
 *
 * Without this, setup_cpu_entry_areas() silently fails because
 * set_pte_vaddr() returns early when PGD is not present.
 */
static void __init multikernel_pagetable_init(void)
{
	pgd_t *pgd;

	/* First, call the normal pagetable initialization */
	native_pagetable_init();

	/*
	 * Ensure PGD[508] exists for CPU_ENTRY_AREA.
	 * populate_extra_pmd() uses fill_p4d() which creates the PGD entry
	 * if it doesn't exist.
	 */
	pgd = pgd_offset_k(CPU_ENTRY_AREA_BASE);
	if (pgd_none(*pgd)) {
		pr_info("multikernel: creating PGD for CPU_ENTRY_AREA at index %d\n",
			(int)pgd_index(CPU_ENTRY_AREA_BASE));
		populate_extra_pmd(CPU_ENTRY_AREA_BASE);
	}
}
#endif

/*
 * Multikernel SMP configuration - similar to Jailhouse.
 * Parses CPU configuration from the multikernel manifest and registers CPUs.
 */
static void __init multikernel_parse_smp_config(void)
{
	/*
	 * Without ACPI nothing has selected an APIC driver yet. Do it before
	 * anything in setup_arch() touches the APIC.
	 */
	x2apic_install_phys_driver();

	register_lapic_address(APIC_DEFAULT_PHYS_BASE);

	/* Register CPUs from the manifest if available */
	mk_register_cpus_from_manifest();

	/*
	 * Initialize boot context for secondary CPU wakeup.
	 * orig_boot_params points to ctx->bp within mk_spawn_context.
	 * Compute ctx physical address by subtracting the bp offset.
	 * No dereference - pool memory may not be mapped during early boot.
	 */
	mk_init_boot_context(orig_boot_params - offsetof(struct mk_spawn_context, bp));
}

/*
 * The BIOS areas an MP table would be found in are the host's, and so are
 * the ACPI tables. ACPI is disabled again here, the last platform hook
 * before the ACPI tables are looked up, because acpi=force on the command
 * line has undone the quirk by now.
 */
static void __init multikernel_find_mptable(void)
{
	disable_acpi();
}
#else
static inline void multikernel_setup_dmi(void)
{
	x86_init.resources.dmi_setup = x86_init_noop;
}

static inline void multikernel_setup_calibration(void)
{
}
#endif /* CONFIG_MULTIKERNEL */

/*
 * The CMOS clock is the host's until this kernel fences it, and nobody
 * else's after. -ENODEV rather than set_rtc_noop()'s -EINVAL stops NTP
 * from retrying every two seconds in the meantime.
 */
static int multikernel_set_wallclock(const struct timespec64 *now)
{
	return mk_host_fenced() ? mach_set_cmos_time(now) : -ENODEV;
}

void __init x86_early_init_platform_quirks(void)
{
	x86_platform.legacy.i8042 = X86_LEGACY_I8042_EXPECTED_PRESENT;
	x86_platform.legacy.rtc = 1;
	x86_platform.legacy.warm_reset = 1;
	x86_platform.legacy.reserve_bios_regions = 0;
	x86_platform.legacy.reserve_ram_buffers = 1;
	x86_platform.legacy.map_isa_ram = 1;
	x86_platform.legacy.devices.pnpbios = 1;
	x86_platform.legacy.devices.pcspkr = 1;
	x86_platform.legacy.devices.serial = 1;

	switch (boot_params.hdr.hardware_subarch) {
	case X86_SUBARCH_PC:
		x86_platform.legacy.reserve_bios_regions = 1;
		break;
	case X86_SUBARCH_XEN:
		x86_platform.legacy.devices.pnpbios = 0;
		x86_platform.legacy.rtc = 0;
		break;
	case X86_SUBARCH_INTEL_MID:
	case X86_SUBARCH_CE4100:
		x86_platform.legacy.devices.pnpbios = 0;
		x86_platform.legacy.rtc = 0;
		x86_platform.legacy.i8042 = X86_LEGACY_I8042_PLATFORM_ABSENT;
		break;
	case X86_SUBARCH_MULTIKERNEL:
		/*
		 * The CMOS clock is the host's, and reaching it takes an
		 * index write to port 0x70 that would interleave with the
		 * host's own accesses. The time of day comes from the host
		 * with the calibration.
		 */
		x86_platform.get_wallclock = get_rtc_noop;
		x86_platform.set_wallclock = multikernel_set_wallclock;
		multikernel_setup_calibration();
		/*
		 * So is the 8259: probing it writes its masks, and setting it
		 * up reprograms it.
		 */
		legacy_pic = &null_legacy_pic;
		x86_platform.legacy.devices.pnpbios = 0;
		x86_platform.legacy.devices.pcspkr = 0;
		x86_platform.legacy.devices.serial = 0;
		x86_platform.legacy.i8042 = X86_LEGACY_I8042_PLATFORM_ABSENT;
		x86_platform.legacy.rtc = 0;
		x86_platform.legacy.warm_reset = 0;
		x86_platform.legacy.map_isa_ram = 0;
		x86_platform.legacy.no_bsp_restriction = 1;
		x86_platform.legacy.shared_apic_bus = 1;
		/*
		 * The host builds the map from the memory it granted, and
		 * what lies past each region is RAM that may be moved into
		 * this kernel later.
		 */
		x86_platform.legacy.reserve_ram_buffers = 0;
		/*
		 * Set smp_found_config early to prevent acpi_mps_check() from
		 * disabling the APIC when ACPI is disabled but MPPARSE is not
		 * built-in. Multikernel provides SMP config via device tree.
		 */
		smp_found_config = 1;
		disable_acpi();
		x86_init.resources.memory_setup = e820__memory_setup_multikernel;
		x86_init.paging.init_direct_mapping = init_direct_mapping_sparse;
#ifdef CONFIG_MULTIKERNEL
#ifdef CONFIG_X86_64
		/*
		 * Use custom pagetable_init that ensures PGD[508] exists
		 * for CPU_ENTRY_AREA before setup_cpu_entry_areas() runs.
		 */
		x86_init.paging.pagetable_init = multikernel_pagetable_init;
#endif
		x86_init.mpparse.find_mptable = multikernel_find_mptable;
		x86_init.mpparse.parse_smp_cfg = multikernel_parse_smp_config;
#ifdef CONFIG_PCI
		x86_init.pci.init = pci_multikernel_init;
		x86_init.pci.arch_init = pci_multikernel_arch_init;
		/*
		 * Config space is reached through the kernel that lent the
		 * devices. The 0xCF8 ports, ECAM and the PCI BIOS are the
		 * host's: no early quirk or probe of ours may touch them.
		 */
		pci_probe &= ~(PCI_PROBE_BIOS | PCI_PROBE_CONF1 |
			       PCI_PROBE_CONF2 | PCI_PROBE_MMCONF);
#endif
#endif
		x86_init.mpparse.early_parse_smp_cfg = x86_init_noop;
		/*
		 * No legacy timer setup. There is no HPET without ACPI, so
		 * the default timer_init() would fall back to programming
		 * the PIT - which belongs to the host - and then request
		 * legacy IRQ0, which can never reach an instance CPU that
		 * has neither a PIC nor an IO-APIC. Ticks come from the
		 * local APIC timer initialized by setup_percpu_clockev().
		 * Keeping global_clock_event unset bypasses LAPIC timer
		 * verification, whose fallback path requires legacy IRQ0.
		 */
		x86_init.timers.timer_init = x86_init_noop;
		x86_init.timers.wallclock_init = x86_init_noop;
		multikernel_setup_dmi();
		/*
		 * The option ROMs are the host's: the scan reads its legacy
		 * area and names what it finds in /proc/iomem.
		 */
		x86_init.resources.probe_roms = x86_init_noop;
		x86_platform.realmode_reserve = x86_init_noop;
		x86_platform.realmode_init = x86_init_noop;
		/*
		 * The display described in boot_params belongs to the host:
		 * its VGA window and framebuffer are outside this instance's
		 * memory and are not mapped here, so registering a console on
		 * it wedges the boot. Drop it before setup_arch() copies
		 * screen_info and hands it to vgacon.
		 */
		memset(&boot_params.screen_info, 0, sizeof(boot_params.screen_info));
		break;
	}

	if (x86_platform.set_legacy_features)
		x86_platform.set_legacy_features();
}

bool __init x86_pnpbios_disabled(void)
{
	return x86_platform.legacy.devices.pnpbios == 0;
}

#if defined(CONFIG_PNPBIOS)
bool __init arch_pnpbios_disabled(void)
{
	return x86_pnpbios_disabled();
}
#endif
