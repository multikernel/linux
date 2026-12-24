// SPDX-License-Identifier: GPL-2.0-only
/*
 * Taking over the IO-APICs of a fenced host.
 *
 * Fencing stops the host's CPUs without a shutdown, so the pins it had in
 * use stay unmasked. Their interrupts go to CPUs this kernel is about to
 * adopt, and to remapping entries that go away with the host's tables.
 */

#define pr_fmt(fmt) "mk_ioapic: " fmt

#include <linux/cleanup.h>
#include <linux/libfdt.h>
#include <linux/multikernel.h>
#include <linux/of.h>

#include <asm/io_apic.h>
#include <asm/irqdomain.h>
#include <asm/multikernel.h>

#define MK_IOAPICS		"multikernel,ioapics"

/* The <id address> of each IO-APIC, with no address for one that was hot removed */
int mk_ioapic_emit(void *fdt)
{
	fdt32_t *cells;
	int i, ret;

	ret = fdt_property_placeholder(fdt, MK_IOAPICS,
				       2 * nr_ioapics * sizeof(*cells),
				       (void **)&cells);
	for (i = 0; !ret && i < nr_ioapics; i++) {
		*cells++ = cpu_to_fdt32(mpc_ioapic_id(i));
		*cells++ = cpu_to_fdt32(mpc_ioapic_addr(i));
	}
	return ret;
}

/*
 * They stay registered, for the kernel that takes over from this one, but
 * without an IRQ domain: this kernel has no use for their pins, and the
 * GSIs only have to be distinct.
 */
void mk_ioapic_promote(void)
{
	struct device_node *chosen __free(device_node) =
		of_find_node_by_path("/chosen");
	struct ioapic_domain_cfg cfg = { .type = IOAPIC_DOMAIN_INVALID };
	int i, n = of_property_count_u32_elems(chosen, MK_IOAPICS) / 2;
	u32 id, addr;

	for (i = 0; i < n; i++) {
		if (of_property_read_u32_index(chosen, MK_IOAPICS, 2 * i, &id) ||
		    of_property_read_u32_index(chosen, MK_IOAPICS, 2 * i + 1, &addr))
			break;
		if (addr && mp_register_ioapic(id, addr, gsi_top, &cfg))
			pr_warn("the pins of the IO-APIC at %#x stay as the host left them\n",
				addr);
	}
	clear_IO_APIC();
}
