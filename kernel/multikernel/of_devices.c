// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 Multikernel Technologies, Inc. All rights reserved
 *
 * A spawn kernel's devices are the nodes of its boot tree, which gates
 * the platform devices it registers and names its network interfaces by
 * their labels. Its PCI front end reaches only the slots the tree
 * describes.
 */

#include <linux/kernel.h>
#include <linux/of.h>
#include <linux/netdevice.h>
#include <linux/multikernel.h>

#include "internal.h"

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
