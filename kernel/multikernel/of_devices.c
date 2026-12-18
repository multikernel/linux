// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 Multikernel Technologies, Inc. All rights reserved
 *
 * A spawn kernel's devices are the nodes of its boot tree, which gates
 * the platform devices it registers and the PCI slots it probes, and
 * names its network interfaces by their labels.
 *
 * Its PCI devices have the tree as their only record: a node without a
 * status property is this kernel's, status = "reserved" marks one lent to
 * an instance of its own, as the devicetree specification spells a device
 * in use by another entity. A device of this kernel is free to lend while
 * none of its drivers has it, as a host's pool device is. Lending and
 * returning are edits to the live tree, so every reader, the probe gate,
 * the trees served to user space and the boot tree of a nested spawn,
 * sees the same ownership.
 */

#include <linux/kernel.h>
#include <linux/of.h>
#include <linux/pci.h>
#include <linux/of_pci.h>
#include <linux/netdevice.h>
#include <linux/multikernel.h>

#include "internal.h"

static struct device_node *mk_of_pci_child(struct device_node *bus, u8 busnr,
					   u8 devfn)
{
	struct device_node *np, *found;

	for_each_child_of_node(bus, np) {
		u32 reg;

		if (of_property_read_u32_index(np, "reg", 0, &reg))
			continue;
		if (((reg >> 16) & 0xff) == busnr && ((reg >> 8) & 0xff) == devfn)
			return np;
		found = mk_of_pci_child(np, busnr, devfn);
		if (found) {
			of_node_put(np);
			return found;
		}
	}

	return NULL;
}

/**
 * mk_of_pci_node - The node describing a PCI function in this kernel's tree
 * @domain: PCI domain
 * @bus: PCI bus
 * @devfn: PCI device and function
 *
 * Returns: the node with a reference held, or NULL if the tree has none
 */
struct device_node *mk_of_pci_node(u16 domain, u8 bus, u8 devfn)
{
	struct device_node *bridge, *np;

	for_each_compatible_node(bridge, NULL, MK_PCI_HOST_BRIDGE) {
		u32 dom = 0;

		of_property_read_u32(bridge, "linux,pci-domain", &dom);
		if (dom != domain)
			continue;
		np = mk_of_pci_child(bridge, bus, devfn);
		if (np) {
			of_node_put(bridge);
			return np;
		}
	}

	return NULL;
}

#ifdef CONFIG_PCI
static bool mk_of_pci_driven(struct device_node *np)
{
	struct device *dev = bus_find_device_by_of_node(&pci_bus_type, np);
	bool driven;

	if (!dev)
		return false;
	driven = mk_lease_driven(to_pci_dev(dev));
	put_device(dev);
	return driven;
}
#else
static bool mk_of_pci_driven(struct device_node *np)
{
	return false;
}
#endif

/**
 * mk_of_pci_node_free - Whether a node's function is free to lend
 * @np: A node of this kernel's tree
 *
 * Returns: true when the function is not lent and no driver of this
 * kernel has it
 */
bool mk_of_pci_node_free(struct device_node *np)
{
	return of_device_is_available(np) && !mk_of_pci_driven(np);
}

/**
 * mk_of_pci_free - Whether a PCI function is this kernel's and free to lend
 * @domain: PCI domain
 * @bus: PCI bus
 * @devfn: PCI device and function
 */
bool mk_of_pci_free(u16 domain, u8 bus, u8 devfn)
{
	struct device_node *np = mk_of_pci_node(domain, bus, devfn);
	bool free = np && mk_of_pci_node_free(np);

	of_node_put(np);
	return free;
}

/**
 * mk_of_pci_label - Copy the label of a PCI function in this kernel's tree
 * @domain: PCI domain
 * @bus: PCI bus
 * @devfn: PCI device and function
 * @label: Buffer left untouched when the function has no label
 * @size: Size of @label
 */
void mk_of_pci_label(u16 domain, u8 bus, u8 devfn, char *label, size_t size)
{
	struct device_node *np = mk_of_pci_node(domain, bus, devfn);
	const char *name;

	if (np && !of_property_read_string(np, "label", &name))
		strscpy(label, name, size);
	of_node_put(np);
}

/**
 * mk_of_pci_set_lent - Record in the tree whether a device is lent out
 * @np: The device's node
 * @lent: true when handed to an instance, false when taken back
 */
static int mk_of_pci_set_lent(struct device_node *np, bool lent)
{
	struct of_changeset ocs;
	int ret;

	of_changeset_init(&ocs);
	ret = of_changeset_update_prop_string(&ocs, np, "status",
					      lent ? "reserved" : "okay");
	if (!ret)
		ret = of_changeset_apply(&ocs);
	of_changeset_destroy(&ocs);
	return ret;
}

/**
 * mk_of_pci_describe - Fill an instance's record of a device from its node
 * @np: The device's node
 * @domain: PCI domain
 * @bus: PCI bus
 * @devfn: PCI device and function
 * @dev: The record to fill
 *
 * An instance keeps a record of what it was lent so its boot tree can
 * be written from it; the record is read off the node, never the other
 * way round.
 */
static void mk_of_pci_describe(struct device_node *np, u16 domain, u8 bus,
			       u8 devfn, struct mk_pci_device *dev)
{
	const char *label;
	u32 id;

	memset(dev, 0, sizeof(*dev));
	INIT_LIST_HEAD(&dev->list);
	dev->domain = domain;
	dev->bus = bus;
	dev->slot = PCI_SLOT(devfn);
	dev->func = PCI_FUNC(devfn);
	if (!of_property_read_u32(np, "vendor-id", &id))
		dev->vendor = id;
	if (!of_property_read_u32(np, "device-id", &id))
		dev->device = id;
	if (!of_property_read_string(np, "label", &label))
		strscpy(dev->label, label, sizeof(dev->label));
}

/**
 * mk_of_pci_lend - Mark a device of this kernel's tree as lent
 * @domain: PCI domain
 * @bus: PCI bus
 * @devfn: PCI device and function
 *
 * Returns: the record of the device for whoever is lent it, or an error
 * pointer: -ENOENT if the tree does not describe the device or it is
 * already lent, -EBUSY if a driver of this kernel has it, or another
 * negative error code
 */
struct mk_pci_device *mk_of_pci_lend(u16 domain, u8 bus, u8 devfn)
{
	struct device_node *np = mk_of_pci_node(domain, bus, devfn);
	struct mk_pci_device *dev;
	int ret;

	if (!np || !of_device_is_available(np)) {
		of_node_put(np);
		return ERR_PTR(-ENOENT);
	}
	if (mk_of_pci_driven(np)) {
		of_node_put(np);
		return ERR_PTR(-EBUSY);
	}

	dev = kzalloc(sizeof(*dev), GFP_KERNEL);
	if (!dev) {
		of_node_put(np);
		return ERR_PTR(-ENOMEM);
	}

	ret = mk_of_pci_set_lent(np, true);
	if (ret) {
		kfree(dev);
		of_node_put(np);
		return ERR_PTR(ret);
	}

	mk_of_pci_describe(np, domain, bus, devfn, dev);
	of_node_put(np);
	return dev;
}

/**
 * mk_of_pci_take_back - Mark a device an instance held as this kernel's again
 */
void mk_of_pci_take_back(u16 domain, u8 bus, u8 devfn)
{
	struct device_node *np = mk_of_pci_node(domain, bus, devfn);

	if (!np) {
		pr_warn("PCI device %04x:%02x:%02x.%x returned but not in the tree\n",
			domain, bus, PCI_SLOT(devfn), PCI_FUNC(devfn));
		return;
	}
	if (mk_of_pci_set_lent(np, false))
		pr_warn("PCI device %04x:%02x:%02x.%x returned but still marked reserved\n",
			domain, bus, PCI_SLOT(devfn), PCI_FUNC(devfn));
	of_node_put(np);
}

/**
 * mk_pci_should_probe - Whether a PCI slot is this kernel's to probe
 * @bus: PCI bus
 * @devfn: device/function number
 *
 * Called before any config space read of the slot. A spawn kernel owns
 * exactly the devices its device tree describes under the bus's node,
 * bridges on the way down included, and must not touch any other slot
 * on the fabric it shares. A host probes everything: what it gives away
 * leaves it by explicit hot-unplug.
 *
 * Returns: true if probing should proceed, false to skip entirely
 */
bool mk_pci_should_probe(struct pci_bus *bus, int devfn)
{
	struct device_node *np;
	bool available;

	if (!mk_parent())
		return true;

	if (!bus->dev.of_node)
		return false;

	np = of_pci_find_child_device(bus->dev.of_node, devfn);
	available = np && of_device_is_available(np);
	of_node_put(np);
	return available;
}
EXPORT_SYMBOL_GPL(mk_pci_should_probe);

/*
 * A netdev's label is its interface name, the one the device had in the
 * kernel that pooled it, found from the node its device is bound to, as
 * DSA names its ports. Rename it once it is registered through the same
 * path as a rename from userspace. netif_change_name() rejects a name
 * that is invalid or already in use, and the driver's name then stands.
 */
static int mk_netdev_label_event(struct notifier_block *nb,
				 unsigned long event, void *ptr)
{
	struct net_device *dev = netdev_notifier_info_to_dev(ptr);
	struct device *parent;
	const char *label;
	int ret;

	if (event != NETDEV_REGISTER)
		return NOTIFY_DONE;

	/* A virtio or USB netdev hangs off its bus device, not the function */
	for (parent = dev->dev.parent; parent; parent = parent->parent)
		if (parent->of_node)
			break;
	if (!parent)
		return NOTIFY_DONE;

	if (of_property_read_string(parent->of_node, "label", &label))
		return NOTIFY_DONE;

	ret = netif_change_name(dev, label);
	if (ret)
		netdev_warn(dev, "label %s not applied: %d\n", label, ret);

	return NOTIFY_DONE;
}

static struct notifier_block mk_netdev_label_nb = {
	.notifier_call = mk_netdev_label_event,
};

static int __init mk_netdev_label_init(void)
{
	return register_netdevice_notifier(&mk_netdev_label_nb);
}
/* Before device_initcall, where the drivers that register netdevs run */
subsys_initcall(mk_netdev_label_init);

/**
 * mk_platform_device_allowed - Whether a platform device is this kernel's
 * @name: Platform device name, or NULL
 * @hid: ACPI hardware id, or NULL
 *
 * A spawn kernel has the platform devices its device tree lists under
 * /resources/devices, each named by device-name or acpi-hid. A host
 * has them all.
 *
 * Returns: true if the device may be registered
 */
bool mk_platform_device_allowed(const char *name, const char *hid)
{
	struct device_node *devices, *np;
	bool allowed = false;

	if (!mk_parent())
		return true;

	devices = of_find_node_by_path("/resources/devices");
	if (!devices)
		return false;

	for_each_child_of_node(devices, np) {
		const char *want;

		if (of_property_match_string(np, "device-type", "platform") < 0)
			continue;
		if (hid && !of_property_read_string(np, "acpi-hid", &want) &&
		    !strcmp(want, hid))
			allowed = true;
		if (name && !of_property_read_string(np, "device-name", &want) &&
		    !strcmp(want, name))
			allowed = true;
		if (allowed) {
			of_node_put(np);
			break;
		}
	}

	of_node_put(devices);
	return allowed;
}
EXPORT_SYMBOL_GPL(mk_platform_device_allowed);
