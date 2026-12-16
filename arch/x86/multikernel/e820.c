// SPDX-License-Identifier: GPL-2.0-only
/*
 * Spawn kernel E820 construction from an instance's memory grant.
 */
#include <linux/kernel.h>
#include <linux/ioport.h>
#include <linux/libfdt.h>
#include <linux/multikernel.h>
#include <linux/of.h>
#include <linux/slab.h>

#include <asm/multikernel.h>
#include <asm/e820/api.h>
#include <asm/e820/types.h>
#include <asm/bootparam.h>

#define MK_FIRMWARE_RAM		"multikernel,firmware-ram"

/*
 * Fill @params' E820 table from @instance's current memory regions.
 *
 * Called by the image loaders at load time and again on every exec,
 * after the pristine boot_params are copied into the spawn context.
 * The grant can grow or shrink between load and exec (kerf update),
 * and a map baked at load time would hand the spawn the memory it
 * owned back then, silently losing the difference; the device-tree
 * manifest is rebuilt at exec, so without this the two disagree.
 */
int mk_e820_fill(struct mk_instance *instance, struct boot_params *params)
{
	struct mk_range *region;
	unsigned int nr = 0;
	u64 total = 0;

	if (!instance)
		return -EINVAL;

	/*
	 * The first 1MB stays out: multikernel skips the real-mode
	 * trampoline, and unmapped low memory makes sparse_init() fail.
	 * A single reserved page keeps the table from being empty.
	 */
	params->e820_table[nr].addr = 0;
	params->e820_table[nr].size = 0x1000;
	params->e820_table[nr].type = E820_TYPE_RESERVED;
	nr++;

	guard(mutex)(&mk_resources_lock);
	list_for_each_entry(region, &instance->res.memory, list) {
		if (nr >= E820_MAX_ENTRIES_ZEROPAGE) {
			pr_err("mk_e820: instance %d has more memory regions than the E820 table can carry (%d); refusing a truncated map\n",
			       instance->id, E820_MAX_ENTRIES_ZEROPAGE);
			return -E2BIG;
		}

		params->e820_table[nr].addr = region->res.start;
		params->e820_table[nr].size = resource_size(&region->res);
		params->e820_table[nr].type = E820_TYPE_RAM;
		total += params->e820_table[nr].size;
		nr++;
	}

	params->e820_entries = nr;

	pr_info("mk_e820: instance %d: %llu MB RAM in %u regions\n",
		instance->id, total >> 20, nr - 1);
	return 0;
}

/*
 * What the firmware called RAM, for a spawn that may fence its host: once
 * it has, the machine is its own, with memory in it that it did not boot
 * with and does not adopt, such as a file system kept through the takeover.
 */
int mk_e820_emit_firmware_ram(void *fdt)
{
	struct device_node *chosen __free(device_node) =
		of_find_node_by_path("/chosen");
	const struct e820_table *table = e820_table_firmware;
	const void *told;
	fdt64_t *cells;
	u32 i, n = 0;
	int ret, len;

	/* A kernel that took over was told, and its own map has grown since */
	told = of_get_property(chosen, MK_FIRMWARE_RAM, &len);
	if (told)
		return fdt_property(fdt, MK_FIRMWARE_RAM, told, len);

	for (i = 0; i < table->nr_entries; i++)
		n += table->entries[i].type == E820_TYPE_RAM;
	ret = fdt_property_placeholder(fdt, MK_FIRMWARE_RAM,
				       2 * n * sizeof(*cells), (void **)&cells);
	for (i = 0; !ret && i < table->nr_entries; i++) {
		if (table->entries[i].type != E820_TYPE_RAM)
			continue;
		*cells++ = cpu_to_fdt64(table->entries[i].addr);
		*cells++ = cpu_to_fdt64(table->entries[i].size);
	}
	return ret;
}

/*
 * KVM asks the firmware's map whether a page without a struct page is RAM,
 * and maps it uncached into a guest if not. A spawn's map lists only the
 * RAM it booted with, which is right for as long as it has a host.
 */
void mk_e820_promote(void)
{
	struct device_node *chosen __free(device_node) =
		of_find_node_by_path("/chosen");
	struct e820_table *old = e820_table_firmware, *table;
	int i, n = of_property_count_u64_elems(chosen, MK_FIRMWARE_RAM) / 2;
	u64 addr, size;

	if (n <= 0)
		return;
	table = kzalloc_obj(*table, GFP_KERNEL);
	if (!table || old->nr_entries + n > ARRAY_SIZE(table->entries)) {
		pr_warn("mk_e820: the firmware's RAM map is not taken over\n");
		kfree(table);
		return;
	}
	memcpy(table, old, offsetof(struct e820_table, entries[old->nr_entries]));
	for (i = 0; i < n; i++) {
		if (of_property_read_u64_index(chosen, MK_FIRMWARE_RAM, 2 * i, &addr) ||
		    of_property_read_u64_index(chosen, MK_FIRMWARE_RAM, 2 * i + 1, &size))
			break;
		table->entries[table->nr_entries++] = (struct e820_entry){
			.addr = addr, .size = size, .type = E820_TYPE_RAM,
		};
	}
	/* A reader may still walk the old table, so it is not freed */
	WRITE_ONCE(e820_table_firmware, table);
	pr_info("mk_e820: took over %d RAM ranges of the firmware's map\n", i);
}
