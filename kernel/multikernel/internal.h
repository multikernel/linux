/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef _KERNEL_MULTIKERNEL_INTERNAL_H
#define _KERNEL_MULTIKERNEL_INTERNAL_H

#include <linux/multikernel.h>

struct mk_dt_config;
struct mk_cpu_resource_payload;

extern struct mutex mk_instance_mutex;
extern struct idr mk_instance_idr;
extern struct list_head mk_instance_list;

/* core.c */
struct mk_instance *mk_instance_alloc(int id, const char *name);
int mk_instance_publish(struct mk_instance *instance);
void mk_instance_free(struct mk_instance *instance);

/* kernfs.c */
extern struct kernfs_node *mk_root_kn;
extern struct kernfs_node *mk_instances_kn;
int mk_create_instance_from_dtb(const char *name, int id, const void *fdt,
				int chosen_node, int resources_node);
struct mk_instance *mk_instance_find_by_name(const char *name);
int mk_instance_destroy(struct mk_instance *instance);
void mk_instance_remove_dir(struct mk_instance *instance, struct kernfs_node *kn);

/* dts.c */
int mk_dt_parse_chosen(const void *fdt, int chosen_node,
		       struct mk_instance *instance);
int mk_dt_emit_host_tree(void *fdt, const struct mk_instance *instance);
int mk_dt_emit_framebuffer(void *fdt, const struct mk_instance *instance);
int mk_dt_parse_pci_id(const void *fdt, int node, u16 *domain, u8 *bus,
		       u8 *devfn);
int mk_dt_parse_resources(const void *fdt, int resources_node,
			  struct mk_dt_config *config);
int mk_dt_emit_tree(struct mk_instance *instance, void *fdt, size_t size,
		    int (*chosen)(void *fdt, void *data), void *data);
int mk_dt_generate_instance_dtb(struct mk_instance *instance,
				 void **out_dtb, size_t *out_size);

/* overlay.c */
extern struct kernfs_node *mk_overlay_root_kn;
extern struct mutex mk_overlay_mutex;
int mk_overlay_init(void);
int mk_overlay_rmdir(struct kernfs_node *kn);

/* ipi.c */
void mk_arm_force_halt(struct mk_instance *instance);
int mk_instance_alloc_ring(struct mk_instance *instance);
void mk_instance_free_ring(struct mk_instance *instance);

/* park.c */
int mk_instance_start_boot_cpu(struct mk_instance *instance,
			       struct kimage *image);
void mk_instance_release_spawn_state(struct mk_instance *instance);
int mk_repark_cpu_to_instance(struct mk_instance *instance, mk_phys_cpu_t phys_cpu);
int mk_repark_cpu_to_host(struct mk_instance *instance, mk_phys_cpu_t phys_cpu);

/* fault.c */
#ifdef CONFIG_OF
void mk_fault_publish(void);
#else
static inline void mk_fault_publish(void) { }
#endif

/* hotplug.c */
int mk_hotplug_init(void);
void mk_hotplug_cleanup(void);

/* Give a range its page allocator */
static inline int mk_range_open(struct mk_range *range, int node)
{
	struct gen_pool *pool = gen_pool_create(PAGE_SHIFT, node);

	if (!pool)
		return -ENOMEM;
	if (gen_pool_add(pool, range->res.start, resource_size(&range->res),
			 node)) {
		gen_pool_destroy(pool);
		return -ENOMEM;
	}
	range->alloc = pool;
	return 0;
}

/* Take the allocator away again, unless something is allocated from it */
static inline int mk_range_close(struct mk_range *range)
{
	if (!range->alloc)
		return 0;
	if (gen_pool_avail(range->alloc) != gen_pool_size(range->alloc))
		return -EBUSY;

	gen_pool_destroy(range->alloc);
	range->alloc = NULL;
	return 0;
}

static inline struct mk_range *mk_range_find(const struct list_head *ranges,
					     phys_addr_t addr)
{
	struct mk_range *range;

	list_for_each_entry(range, ranges, list)
		if (addr >= range->res.start && addr <= range->res.end)
			return range;
	return NULL;
}

/* resources.c */
extern struct mutex mk_resources_lock;
void mk_resources_init(struct mk_resources *res);
void mk_resources_free_devices(struct mk_resources *res);
void mk_resources_free(struct mk_resources *res);

#define MK_RESOURCES_INIT(name) {					\
	.pci_devices = LIST_HEAD_INIT((name).pci_devices),		\
	.platform_devices = LIST_HEAD_INIT((name).platform_devices),	\
	.memory = LIST_HEAD_INIT((name).memory),			\
}

/* pool.c */
int mk_pool_mem_alloc_at(phys_addr_t addr, size_t size);
bool mk_baseline_applied(void);
void mk_baseline_set_applied(void);
bool mk_pool_cpu_is_free(mk_phys_cpu_t cpu_id);
int mk_pool_cpus_reserve(unsigned int nr);
int mk_pool_cpu_insert(mk_phys_cpu_t cpu_id);
void mk_pool_cpu_erase(mk_phys_cpu_t cpu_id);
int mk_pool_cpus_snapshot(struct mk_cpu_set *dst);
int mk_pool_cpus_lend(struct mk_instance *instance,
		      const struct mk_cpu_set *cpus);
int mk_pool_cpus_return(struct mk_instance *instance,
			const struct mk_cpu_set *cpus);
bool mk_pool_pci_is_free(u16 domain, u8 bus, u8 devfn);
void mk_pool_pci_label(u16 domain, u8 bus, u8 devfn, char *label, size_t size);
int mk_pool_pci_insert(u16 domain, u8 bus, u8 devfn, const char *label);
int mk_pool_pci_erase(u16 domain, u8 bus, u8 devfn);
int mk_pool_pci_lend(struct mk_instance *instance,
		     const struct list_head *requested);
int mk_pool_pci_lend_one(struct mk_instance *instance,
			 u16 domain, u8 bus, u8 devfn);
int mk_pool_pci_return_one(struct mk_instance *instance,
			   u16 domain, u8 bus, u8 devfn);
void mk_pool_pci_return(struct mk_instance *instance);
void mk_pool_platform_insert(struct mk_platform_device *dev);
int mk_pool_platform_lend(struct mk_instance *instance,
			  const struct list_head *requested);
void mk_pool_platform_return(struct mk_instance *instance);
void mk_pool_devices_clear(void);
int mk_pool_read_devices(int (*fn)(const struct list_head *pci_devices,
				   const struct list_head *platform_devices,
				   void *data), void *data);

/*
 * Move primitives between this kernel and the pool it manages. Valid
 * only in a kernel that manages one, see mk_baseline_applied().
 */
int mk_pool_cpu_add(mk_phys_cpu_t cpu_id);
int mk_pool_cpu_remove(mk_phys_cpu_t cpu_id, u32 numa_node, u32 flags);
int mk_pool_device_add(u16 domain, u8 bus, u8 devfn, const char *label);
int mk_pool_device_remove(u16 domain, u8 bus, u8 devfn,
			  const char *driver_override, u32 flags);

/* Root pool bookkeeping for PCI devices, see core.c */

/* baseline.c */
int mk_baseline_apply(const void *fdt);

/* of_devices.c: a spawn's devices are the nodes of its tree */
#ifdef CONFIG_OF
struct device_node *mk_of_pci_node(u16 domain, u8 bus, u8 devfn);
bool mk_of_pci_node_free(struct device_node *np);
bool mk_of_pci_free(u16 domain, u8 bus, u8 devfn);
int mk_of_pci_lend(struct mk_instance *instance, u16 domain, u8 bus, u8 devfn);
void mk_of_pci_take_back(u16 domain, u8 bus, u8 devfn);
void mk_of_pci_label(u16 domain, u8 bus, u8 devfn, char *label, size_t size);
#else
static inline bool mk_of_pci_node_free(struct device_node *np)
{
	return false;
}
static inline bool mk_of_pci_free(u16 domain, u8 bus, u8 devfn)
{
	return false;
}
static inline int mk_of_pci_lend(struct mk_instance *instance, u16 domain,
				 u8 bus, u8 devfn)
{
	return -ENOENT;
}
static inline void mk_of_pci_take_back(u16 domain, u8 bus, u8 devfn)
{
}
static inline void mk_of_pci_label(u16 domain, u8 bus, u8 devfn, char *label,
				   size_t size)
{
}
#endif

/* manifest.c */
phys_addr_t mk_manifest_phys(void);

/* pci.c, dts.c */
struct pci_bus;
#ifdef CONFIG_PCI
void mk_pci_bus_describe(struct pci_bus *bus, struct mk_pci_bus_desc *desc);
int mk_dt_emit_pci_buses(void *fdt);
#else
static inline void mk_pci_bus_describe(struct pci_bus *bus,
				       struct mk_pci_bus_desc *desc)
{
}
static inline int mk_dt_emit_pci_buses(void *fdt)
{
	return 0;
}
#endif

/* lease.c */
struct pci_dev;
#ifdef CONFIG_PCI
bool mk_lease_held(struct pci_dev *pdev);
bool mk_lease_driven(struct pci_dev *pdev);
int mk_lease_bind(struct pci_dev *pdev);
int mk_lease_unbind(struct pci_dev *pdev);
int mk_lease_grant(struct mk_instance *instance, struct pci_dev *pdev);
void mk_lease_fence(struct mk_instance *instance, struct pci_dev *pdev);
int mk_instance_grant_devices(struct mk_instance *instance);
void mk_instance_fence_devices(struct mk_instance *instance);
int mk_instance_map_devices(struct mk_instance *instance, phys_addr_t start,
			    size_t size);
void mk_instance_unmap_devices(struct mk_instance *instance,
			       phys_addr_t start, size_t size);
int mk_instance_allow_cpu_msi(struct mk_instance *instance, mk_phys_cpu_t cpu);
void mk_instance_forbid_cpu_msi(struct mk_instance *instance, mk_phys_cpu_t cpu);

/* pciback.c: config space of a leased function, served to its instance */
int mk_pciback_lend(struct mk_instance *instance, struct pci_dev *pdev);
#else
static inline bool mk_lease_held(struct pci_dev *pdev)
{
	return false;
}
static inline bool mk_lease_driven(struct pci_dev *pdev)
{
	return false;
}
static inline int mk_lease_bind(struct pci_dev *pdev)
{
	return 0;
}
static inline int mk_lease_unbind(struct pci_dev *pdev)
{
	return 0;
}
static inline int mk_lease_grant(struct mk_instance *instance,
				 struct pci_dev *pdev)
{
	return -ENODEV;
}
static inline void mk_lease_fence(struct mk_instance *instance,
				  struct pci_dev *pdev)
{
}
static inline int mk_instance_grant_devices(struct mk_instance *instance)
{
	return 0;
}
static inline void mk_instance_fence_devices(struct mk_instance *instance)
{
}
static inline int mk_instance_map_devices(struct mk_instance *instance,
					  phys_addr_t start, size_t size)
{
	return 0;
}
static inline void mk_instance_unmap_devices(struct mk_instance *instance,
					     phys_addr_t start, size_t size)
{
}
static inline int mk_instance_allow_cpu_msi(struct mk_instance *instance,
					    mk_phys_cpu_t cpu)
{
	return 0;
}
static inline void mk_instance_forbid_cpu_msi(struct mk_instance *instance,
					      mk_phys_cpu_t cpu)
{
}
#endif

/*
 * iommu.c: keep the DMA of a leased PCI function inside its instance's
 * memory, where it sits behind an IOMMU. Called with the lease held.
 */
#ifdef CONFIG_MULTIKERNEL_IOMMU
int mk_iommu_claim(struct pci_dev *pdev, void *owner);
void mk_iommu_unclaim(struct pci_dev *pdev);
bool mk_iommu_group_shared(struct pci_dev *pdev);
void mk_iommu_reprobe_group(struct pci_dev *pdev);
int mk_iommu_confine(struct mk_instance *instance, struct pci_dev *pdev);
int mk_iommu_allow_msi(struct pci_dev *pdev, phys_addr_t doorbell);
int mk_iommu_map(struct pci_dev *pdev, phys_addr_t start, size_t size);
void mk_iommu_unmap(struct pci_dev *pdev, phys_addr_t start, size_t size);
#else
static inline int mk_iommu_claim(struct pci_dev *pdev, void *owner)
{
	return 0;
}
static inline void mk_iommu_unclaim(struct pci_dev *pdev)
{
}
static inline bool mk_iommu_group_shared(struct pci_dev *pdev)
{
	return false;
}
static inline void mk_iommu_reprobe_group(struct pci_dev *pdev)
{
}
static inline int mk_iommu_confine(struct mk_instance *instance,
				   struct pci_dev *pdev)
{
	return 0;
}
static inline int mk_iommu_allow_msi(struct pci_dev *pdev, phys_addr_t doorbell)
{
	return 0;
}
static inline int mk_iommu_map(struct pci_dev *pdev, phys_addr_t start,
			       size_t size)
{
	return 0;
}
static inline void mk_iommu_unmap(struct pci_dev *pdev, phys_addr_t start,
				  size_t size)
{
}
#endif

#endif /* _KERNEL_MULTIKERNEL_INTERNAL_H */

/* Doorbell lines (doorbell.c) */
void mk_doorbell_handle(void);
int mk_doorbell_block_alloc(struct mk_instance *child);
void mk_doorbell_reset(struct mk_instance *child);
void mk_doorbell_destroy(struct mk_instance *peer);

/* Host-side virtio device model (virtio_host.c) */
int mk_virtio_host_create(struct mk_instance *instance);
void mk_virtio_host_destroy(struct mk_instance *instance);
void mk_virtio_host_stop_all(struct mk_instance *instance);

/* Virtio devices served by a process (virtio_user.c) */
#ifdef CONFIG_MULTIKERNEL_VIRTIO_USER
void mk_virtio_user_memory_added(struct mk_instance *instance,
				 phys_addr_t start, size_t size);
void mk_virtio_user_memory_removing(struct mk_instance *instance,
				    phys_addr_t start, size_t size);
#else
static inline void mk_virtio_user_memory_added(struct mk_instance *instance,
					       phys_addr_t start, size_t size) { }
static inline void mk_virtio_user_memory_removing(struct mk_instance *instance,
						  phys_addr_t start, size_t size) { }
#endif
