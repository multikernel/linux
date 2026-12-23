// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2025 Multikernel Technologies, Inc. All rights reserved
 *
 * Multikernel kernel instance filesystem
 *
 * Provides a dedicated filesystem for multikernel instance management.
 * Mounted at /sys/fs/multikernel/ with full mkdir/rmdir support:
 *
 */

#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/slab.h>
#include <linux/mutex.h>
#include <linux/list.h>
#include <linux/kref.h>
#include <linux/ioport.h>
#include <linux/idr.h>
#include <linux/kernfs.h>
#include <linux/seq_file.h>
#include <linux/string.h>
#include <linux/fs_context.h>
#include <linux/fs.h>
#include <linux/magic.h>
#include <linux/cpumask.h>
#include <linux/multikernel.h>
#include <linux/libfdt.h>
#include <linux/sizes.h>
#include "internal.h"

#define MULTIKERNEL_MAGIC	0x6d6b6673	/* "mkfs" */

static struct kernfs_root *mk_kernfs_root;
struct kernfs_node *mk_root_kn;
struct kernfs_node *mk_instances_kn;
DEFINE_MUTEX(mk_instance_mutex);
DEFINE_IDR(mk_instance_idr);               /* ID allocator for instances */

static const char * const mk_state_strings[] = {
	[MK_STATE_EMPTY]   = "empty",
	[MK_STATE_READY]   = "ready",
	[MK_STATE_LOADED]  = "loaded",
	[MK_STATE_ACTIVE]  = "active",
	[MK_STATE_FENCED]  = "fenced",
};

const char *mk_state_to_string(enum mk_instance_state state)
{
	if (state >= 0 && state < ARRAY_SIZE(mk_state_strings))
		return mk_state_strings[state];
	return "unknown";
}

static int id_seq_show(struct seq_file *sf, void *v)
{
	struct kernfs_open_file *of = sf->private;
	struct mk_instance *instance = of->kn->priv;
	seq_printf(sf, "%d\n", instance->id);
	return 0;
}

static int status_seq_show(struct seq_file *sf, void *v)
{
	struct kernfs_open_file *of = sf->private;
	struct mk_instance *instance = of->kn->priv;
	seq_printf(sf, "%s\n", mk_state_to_string(instance->state));
	return 0;
}

static int root_device_tree_seq_show(struct seq_file *sf, void *v)
{
	void *dtb_data = NULL;
	size_t dtb_size = 0;
	int ret;

	ret = mk_dt_generate_instance_dtb(mk_self, &dtb_data, &dtb_size);
	if (ret) {
		pr_err("Failed to generate baseline DTB: %d\n", ret);
		return ret;
	}

	seq_write(sf, dtb_data, dtb_size);
	kfree(dtb_data);
	return 0;
}

static ssize_t instance_device_tree_read(struct kernfs_open_file *of,
					 char *buf, size_t count, loff_t off)
{
	struct mk_instance *instance = of->kn->priv;
	void *dtb_data = NULL;
	size_t dtb_size = 0;
	size_t to_read;
	int ret;

	ret = mk_dt_generate_instance_dtb(instance, &dtb_data, &dtb_size);
	if (ret) {
		pr_err("Instance '%s': Failed to generate device tree: %d\n",
		       instance->name, ret);
		return ret;
	}

	if (off >= dtb_size) {
		kfree(dtb_data);
		return 0;
	}

	to_read = min(count, dtb_size - (size_t)off);
	memcpy(buf, dtb_data + off, to_read);
	kfree(dtb_data);

	return to_read;
}

static ssize_t root_device_tree_write(struct kernfs_open_file *of, char *buf, size_t count, loff_t off)
{
	const void *fdt = buf;
	int instances_node;
	int ret;

	ret = fdt_check_header(fdt);
	if (ret) {
		pr_err("Invalid device tree header: %d\n", ret);
		return -EINVAL;
	}

	if (fdt_totalsize(fdt) != count) {
		pr_err("DTB size mismatch: header says %u bytes, received %zu bytes\n",
		       fdt_totalsize(fdt), count);
		return -EINVAL;
	}

	instances_node = fdt_path_offset(fdt, "/instances");
	if (instances_node >= 0 && fdt_first_subnode(fdt, instances_node) >= 0) {
		pr_err("Device tree contains kernel instances. Host kernel configuration must not contain instances.\n");
		return -EINVAL;
	}

	/* Baseline and overlays both drive the pool moves; one at a time */
	mutex_lock(&mk_overlay_mutex);
	ret = mk_baseline_apply(fdt);
	mutex_unlock(&mk_overlay_mutex);
	if (ret) {
		pr_err("Baseline not applied: %d\n", ret);
		return ret;
	}

	return count;
}

static const struct kernfs_ops mk_root_device_tree_ops = {
	.seq_show = root_device_tree_seq_show,
	.write = root_device_tree_write,
	.atomic_write_len = SZ_1M,
};

static const struct {
	const char *name;
	struct kernfs_ops ops;
} mk_instance_files[] = {
	{ "id",			{ .seq_show = id_seq_show } },
	{ "status",		{ .seq_show = status_seq_show } },
	{ "device_tree",	{ .read = instance_device_tree_read } },
};

void mk_instance_remove_dir(struct mk_instance *instance, struct kernfs_node *kn)
{
	if (!kn)
		return;
	kernfs_remove(kn);
	mk_instance_put(instance);
}

static int mk_instance_add_dir(struct mk_instance *instance)
{
	struct kernfs_node *kn, *file;
	int i;

	kn = kernfs_create_dir(mk_instances_kn, instance->name, 0755, instance);
	if (IS_ERR(kn))
		return PTR_ERR(kn);

	for (i = 0; i < ARRAY_SIZE(mk_instance_files); i++) {
		file = __kernfs_create_file(kn, mk_instance_files[i].name, 0444,
					    GLOBAL_ROOT_UID, GLOBAL_ROOT_GID, 0,
					    &mk_instance_files[i].ops, instance,
					    NULL, NULL);
		if (IS_ERR(file)) {
			kernfs_remove(kn);
			return PTR_ERR(file);
		}
	}

	instance->kn = kn;
	mk_instance_get(instance);
	return 0;
}

static void mk_instance_del_dir(struct mk_instance *instance)
{
	struct kernfs_node *kn = instance->kn;

	instance->kn = NULL;
	mk_instance_remove_dir(instance, kn);
}

/* @id < 0 asks for any free ID; 0 is this kernel's */
static int mk_instance_alloc_id(struct mk_instance *instance, int id)
{
	int ret;

	if (id < 0)
		ret = idr_alloc(&mk_instance_idr, instance, 1, INT_MAX, GFP_KERNEL);
	else
		ret = idr_alloc(&mk_instance_idr, instance, id, id + 1, GFP_KERNEL);
	if (ret < 0)
		return ret;

	instance->id = ret;
	return 0;
}

/**
 * mk_create_instance_from_dtb() - Create a multikernel instance from DTB resources node
 * @name: Instance name
 * @id: Instance ID (or -1 for auto-allocation)
 * @fdt: Device tree containing the DTB resources node
 * @chosen_node: Offset of the chosen node in the FDT, or negative for none
 * @resources_node: Offset of the resources node in the FDT
 *
 * Caller must hold mk_instance_mutex.
 *
 * Returns 0 on success, negative error code on failure.
 */
int mk_create_instance_from_dtb(const char *name, int id, const void *fdt,
				int chosen_node, int resources_node)
{
	struct mk_instance *instance;
	struct mk_dt_config config;
	bool messages;
	int ret;

	if (id == 0) {
		pr_err("Instance ID 0 is reserved for this kernel\n");
		return -EINVAL;
	}

	instance = mk_instance_alloc(0, name);
	if (!instance)
		return -ENOMEM;
	instance->parent = mk_self;

	mk_dt_config_init(&config);
	ret = mk_dt_parse_resources(fdt, resources_node, &config);
	if (ret)
		goto err_free;

	if (chosen_node >= 0) {
		ret = mk_dt_parse_chosen(fdt, chosen_node, instance);
		if (ret)
			goto err_free;
	}

	/* The lines of a virtio device are in the same part of the channel */
	messages = config.virtio_device_count ||
		   fdt_getprop(fdt, chosen_node, MK_DT_IPI_BUFFER, NULL);
	ret = mk_instance_alloc_channel(instance, messages);
	if (ret)
		goto err_free;

	/* Before its resources are reserved, which name it by its ID */
	ret = mk_instance_alloc_id(instance, id);
	if (ret)
		goto err_free;

	ret = mk_instance_add_dir(instance);
	if (ret)
		goto err_free_id;

	ret = mk_instance_reserve_resources(instance, &config);
	if (ret)
		goto err_del_dir;

	list_add_tail(&instance->list, &mk_self->children);
	kernfs_activate(instance->kn);
	mk_instance_set_state(instance, MK_STATE_READY);
	mk_dt_config_free(&config);
	return 0;

err_del_dir:
	mk_instance_free_memory(instance);
	mk_instance_del_dir(instance);
err_free_id:
	idr_remove(&mk_instance_idr, instance->id);
err_free:
	mk_dt_config_free(&config);
	mk_instance_free(instance);
	return ret;
}

/**
 * mk_instance_destroy - Destroy a multikernel instance
 * @instance: Instance to destroy
 *
 * Removes the instance from the global list, IDR, and kernfs. Its
 * resources go back to the pool when its last reference is dropped.
 *
 * Caller must hold mk_instance_mutex.
 *
 * Returns 0 on success, negative error code on failure.
 */
int mk_instance_destroy(struct mk_instance *instance)
{
	lockdep_assert_held(&mk_instance_mutex);

	if (instance->state == MK_STATE_ACTIVE) {
		pr_err("Cannot remove active instance '%s' (ID: %d). Instance must be stopped first.\n",
		       instance->name, instance->id);
		return -EBUSY;
	}

	if (instance->state == MK_STATE_LOADED) {
		pr_err("Cannot remove instance '%s' (ID: %d) with loaded kernel. Unload it first.\n",
		       instance->name, instance->id);
		return -EBUSY;
	}

	list_del(&instance->list);
	idr_remove(&mk_instance_idr, instance->id);
	mk_instance_del_dir(instance);
	mk_instance_put(instance);

	return 0;
}

static int mk_init_fs_context(struct fs_context *fc);

static struct file_system_type mk_fs_type = {
	.name			= "multikernel",
	.init_fs_context	= mk_init_fs_context,
	.kill_sb		= kernfs_kill_sb,
};

static void mk_free_fs_context(struct fs_context *fc)
{
	struct kernfs_fs_context *kfc = fc->fs_private;

	kernfs_free_fs_context(fc);
	kfree(kfc);
}

static const struct fs_context_operations mk_fs_context_ops = {
	.free		= mk_free_fs_context,
	.get_tree	= kernfs_get_tree,
};

static int mk_init_fs_context(struct fs_context *fc)
{
	struct kernfs_fs_context *kfc;

	kfc = kzalloc_obj(*kfc, GFP_KERNEL);
	if (!kfc)
		return -ENOMEM;

	kfc->root = mk_kernfs_root;
	kfc->magic = MULTIKERNEL_MAGIC;
	fc->fs_private = kfc;
	fc->ops = &mk_fs_context_ops;
	fc->global = true;
	return 0;
}

/*
 * Give the records restored before kernfs existed (the self instance,
 * and on a spawn its parent) the same instances/<name> directory the
 * runtime create path builds. The host's self record has an empty name
 * and stays off; its tree is already the root device_tree file.
 */
static void mk_kernfs_register_boot_instances(void)
{
	struct mk_instance *instance;
	int id, ret;

	mutex_lock(&mk_instance_mutex);
	idr_for_each_entry(&mk_instance_idr, instance, id) {
		if (instance->kn || !instance->name[0])
			continue;

		ret = mk_instance_add_dir(instance);
		if (ret) {
			pr_warn("No instances/%s directory: %d\n",
				instance->name, ret);
			continue;
		}
		kernfs_activate(instance->kn);
	}
	mutex_unlock(&mk_instance_mutex);
}

/* Mkdir is refused for want of a handler; only a transaction is removable */
static struct kernfs_syscall_ops mk_kernfs_syscall_ops = {
	.rmdir = mk_overlay_rmdir,
};

int mk_kernfs_init(void)
{
	struct kernfs_node *kn;
	int ret;

	mk_kernfs_root = kernfs_create_root(&mk_kernfs_syscall_ops,
					    KERNFS_ROOT_CREATE_DEACTIVATED,
					    NULL);
	if (IS_ERR(mk_kernfs_root))
		return PTR_ERR(mk_kernfs_root);

	mk_root_kn = kernfs_root_to_node(mk_kernfs_root);

	mk_instances_kn = kernfs_create_dir(mk_root_kn, "instances", 0755, NULL);
	if (IS_ERR(mk_instances_kn)) {
		ret = PTR_ERR(mk_instances_kn);
		goto err_destroy_root;
	}

	/* Sized for a large tree, as its atomic write is */
	kn = __kernfs_create_file(mk_root_kn, "device_tree", 0644,
				  GLOBAL_ROOT_UID, GLOBAL_ROOT_GID, SZ_1M,
				  &mk_root_device_tree_ops, NULL, NULL, NULL);
	if (IS_ERR(kn)) {
		ret = PTR_ERR(kn);
		goto err_destroy_root;
	}

	ret = register_filesystem(&mk_fs_type);
	if (ret)
		goto err_destroy_root;

	ret = sysfs_create_mount_point(fs_kobj, "multikernel");
	if (ret)
		goto err_unregister;

	/* The rest works without overlays */
	ret = mk_overlay_init();
	if (ret < 0)
		pr_warn("Failed to initialize overlay support: %d\n", ret);

	mk_kernfs_register_boot_instances();
	kernfs_activate(mk_root_kn);
	return 0;

err_unregister:
	unregister_filesystem(&mk_fs_type);
err_destroy_root:
	kernfs_destroy_root(mk_kernfs_root);
	return ret;
}
