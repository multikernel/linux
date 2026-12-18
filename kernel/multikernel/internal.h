/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef _KERNEL_MULTIKERNEL_INTERNAL_H
#define _KERNEL_MULTIKERNEL_INTERNAL_H

#include <linux/multikernel.h>

/*
 * Device tree names
 */
#define MK_FDT_COMPATIBLE	"multikernel-v1"
#define MK_DT_RESOURCE_MEMORY	"memory-bytes"
#define MK_DT_RESOURCE_CPUS	"cpus"
#define MK_DT_RESOURCE_NUMA	"numa-nodes"
#define MK_DT_IPI_BUFFER	"multikernel,ipi-buffer"
#define MK_DT_FORCE_HALT	"multikernel,force-halt"
#define MK_DT_HOST_FORCE_HALT	"multikernel,host-force-halt"
/* What the host allows a run, in the /chosen it boots with: MK_BOOT_* */
#define MK_DT_FLAGS		"multikernel,flags"
#define MK_BOOT_MAY_FENCE	BIT(0)	/* KEXEC_MK_START_MAY_FENCE */
/* The PCI root buses of a spawn kernel's tree */
#define MK_PCI_HOST_BRIDGE	"multikernel,pci-host-bridge"

/* Room the manifest leaves for a user-provided host tree */
#define MK_HOST_TREE_MAX	SZ_128K

/*
 * Messages between the core of two kernels
 */

#define MK_RES_CPU_ADD		(MK_MSG_RESOURCE + 1)
#define MK_RES_CPU_REMOVE	(MK_MSG_RESOURCE + 2)
#define MK_RES_MEM_ADD		(MK_MSG_RESOURCE + 3)
#define MK_RES_MEM_REMOVE	(MK_MSG_RESOURCE + 4)
#define MK_RES_DEVICE_ADD	(MK_MSG_RESOURCE + 6)
#define MK_RES_DEVICE_REMOVE	(MK_MSG_RESOURCE + 7)

#define MK_SYS_SHUTDOWN		(MK_MSG_SYSTEM + 2)
#define MK_SYS_HALTED		(MK_MSG_SYSTEM + 4)	/* My CPUs are about to park */

/* PCI config space of a lent function, served by the kernel that lent it */
#define MK_PCI_CFG_READ		(MK_MSG_PCI + 1)
#define MK_PCI_CFG_WRITE	(MK_MSG_PCI + 2)

struct mk_cpu_resource_payload {
	u64 cpu_id;		/* Physical CPU ID */
	u32 numa_node;
	u32 flags;
};

/* Onlined for the kernel's own use; without it, as movable */
#define MK_MEM_NORMAL		0x01

struct mk_mem_resource_payload {
	u64 start_pfn;
	u64 nr_pages;
	u32 numa_node;
	u32 mem_type;		/* MK_MEM_* */
};

/*
 * A PCI bus as a root bus of another kernel: its windows as the cells of
 * a devicetree "ranges" property, the base of its 1MB ECAM window, and
 * whether its DMA is coherent.
 */
#define MK_PCI_BUS_MAX_WINDOWS	16
#define MK_PCI_BUS_COHERENT	BIT(0)
struct mk_pci_bus_desc {
	u64 ecam;		/* 0 if none */
	u32 flags;		/* MK_PCI_BUS_* */
	u32 nr_ranges;		/* Cells used in ranges */
	__be32 ranges[MK_PCI_BUS_MAX_WINDOWS * 7];
};

#define MK_PCI_LABEL_LEN 32

struct mk_device_resource_payload {
	u16 domain;
	u8 bus;
	u8 devfn;
	u32 flags;
	char driver_override[64];
	/* Device add to a running instance, which may lack the function and its bus */
	u16 vendor;
	u16 device;
	struct mk_pci_bus_desc bus_desc;
	char label[MK_PCI_LABEL_LEN];	/* Its name where it was pooled, "" if none */
};

/* Request and answer */
struct mk_pci_cfg_payload {
	u16 domain;
	u8 bus;
	u8 devfn;
	u16 where;		/* Offset in config space */
	u8 size;		/* 1, 2 or 4 bytes */
	u32 val;		/* Value written, or read in the answer */
	int result;		/* Answer: PCIBIOS_* */
};

#define MK_SHUTDOWN_GRACEFUL	0x01

struct mk_shutdown_payload {
	u32 flags;
};

/*
 * What an instance is asked to have
 */

/* A PCI function a user asks for: no holder has it until it is moved */
struct mk_pci_request {
	u16 domain;
	u8 bus;
	u8 devfn;
	u16 vendor;			/* checked against the function at the move */
	u16 device;
	char label[MK_PCI_LABEL_LEN];	/* Name to give it, "" for none */
	struct list_head list;
};

/*
 * A PCI function this kernel let go of and holds with mk_pciback, which
 * an instance may be lent: the record of who has it, see lease.c.
 */
struct mk_lease {
	struct pci_dev *pdev;
	struct kref ref;
	struct mutex lock;		/* grant and end, and what hangs off a lease */
	struct mk_instance *holder;	/* NULL outside a lease */
	bool gone;			/* the function was unbound: no more leases */
	struct fwnode_handle *name;	/* the label this kernel gave it, if any */
	/* Under mk_resources_lock; the list holds a reference */
	struct mk_resources *owner;	/* the holder that has it, or NULL */
	struct list_head list;		/* in @owner->pci_devices */
};

/* Named by ACPI hardware ID ("PNP0303"), by platform device name ("i8042"), or both */
#define MK_PLATFORM_DEVICE_ID_LEN 16
#define MK_PLATFORM_DEVICE_NAME_LEN 32
struct mk_platform_device {
	char hid[MK_PLATFORM_DEVICE_ID_LEN];
	char name[MK_PLATFORM_DEVICE_NAME_LEN];
	struct list_head list;
};

/* A virtio device the host serves to an instance over shared memory */
struct mk_virtio_dev {
	u32 device_id;
	u32 num_queues;
	u32 queue_size;
	u32 db_block;
	char name[MK_VIRTIO_DEV_NAME_LEN];
	struct list_head list;
};

/**
 * struct mk_mem_request - memory asked for, where a holder has ranges
 * @base: the range to claim when @claim, else unused
 * @size: bytes
 * @node: NUMA node to take it from, NUMA_NO_NODE for any
 * @claim: the memory is at @base and no kernel runs on it
 */
struct mk_mem_request {
	u64 base;
	u64 size;
	int node;
	bool claim;
};

/* The resources node of a device tree, parsed */
struct mk_dt_config {
	/* The CPUs and platform devices asked for; memory is asked for by size */
	struct mk_resources res;
	struct list_head pci_requests;		/* struct mk_pci_request */
	struct mk_mem_request mem;

	struct list_head virtio_devices;	/* struct mk_virtio_dev */
	int virtio_device_count;
};

extern struct mutex mk_instance_mutex;
extern struct idr mk_instance_idr;

/* Made by this kernel: not its own record, and not the one of its host */
static inline bool mk_instance_is_child(const struct mk_instance *instance)
{
	return mk_self && instance->parent == mk_self;
}

/* core.c */
struct mk_instance *mk_instance_alloc(int id, const char *name);
int mk_instance_publish(struct mk_instance *instance);
void mk_instance_free(struct mk_instance *instance);
struct mk_instance *mk_instance_find_by_name(const char *name);
int mk_instance_reserve_resources(struct mk_instance *instance,
				  const struct mk_dt_config *config);
void mk_instance_free_memory(struct mk_instance *instance);
void *mk_instance_mem_alloc(struct mk_instance *instance, size_t size, size_t align);
void mk_instance_mem_free(struct mk_instance *instance, void *virt_addr, size_t size);

/* kernfs.c */
extern struct kernfs_node *mk_root_kn;
extern struct kernfs_node *mk_instances_kn;
int mk_kernfs_init(void);
const char *mk_state_to_string(enum mk_instance_state state);
int mk_create_instance_from_dtb(const char *name, int id, const void *fdt,
				int chosen_node, int resources_node);
int mk_instance_destroy(struct mk_instance *instance);
void mk_instance_remove_dir(struct mk_instance *instance, struct kernfs_node *kn);

/* mem.c: the regions of an instance */
int mk_instance_alloc_memory(struct mk_instance *instance, size_t size, int node);
void mk_instance_free_regions(struct mk_instance *instance);
phys_addr_t mk_instance_pool_alloc(struct mk_instance *instance, size_t size,
				   size_t align, phys_addr_t min,
				   phys_addr_t max);
void mk_instance_pool_free(struct mk_instance *instance, phys_addr_t phys,
			   size_t size);
int mk_instance_add_memory_region(struct mk_instance *instance,
				  phys_addr_t phys_addr, size_t size);
int mk_instance_remove_memory_region(struct mk_instance *instance,
				     phys_addr_t phys_addr, size_t size);
int mk_instance_begin_memory_removal(struct mk_instance *instance,
				     phys_addr_t phys_addr, size_t size);
void mk_instance_abort_memory_removal(struct mk_instance *instance,
				      phys_addr_t phys_addr, size_t size);
void mk_instance_finish_memory_removal(struct mk_instance *instance,
				       phys_addr_t phys_addr, size_t size);

/* dts.c */
int mk_dt_parse(const void *fdt, struct mk_dt_config *config);
void mk_dt_config_init(struct mk_dt_config *config);
void mk_dt_config_free(struct mk_dt_config *config);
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
void mk_channel_to_parent(struct mk_channel *chan,
			  struct mk_shared_data *shared, phys_addr_t phys);
void mk_instance_clear_ring(struct mk_instance *instance);
int mk_ipi_rx_add(struct mk_instance *instance);
int mk_ipi_request_irq(struct mk_instance *peer);
void mk_ipi_rx_del(struct mk_instance *instance);
/* Drain the message ring where the doorbell interrupt cannot be taken */
void mk_ipi_poll(struct mk_instance *peer);
bool mk_ipi_in_drain(void);

/* messaging.c */
int mk_send_message_to(struct mk_instance *instance, u32 msg_type, u32 subtype,
		       void *payload, u32 payload_len);
int mk_instance_alloc_ring(struct mk_instance *instance);
void mk_instance_free_ring(struct mk_instance *instance);

/* fault.c */
#ifdef CONFIG_OF
void mk_fault_publish(void);
#else
static inline void mk_fault_publish(void) { }
#endif

/* core.c */
int mk_instance_take_cpus(struct mk_instance *instance,
			  const struct mk_cpu_set *cpus);
int mk_instance_take_cpu(struct mk_instance *instance, mk_phys_cpu_t cpu_id);

/* hotplug.c: these wait for a running instance to do its part */
int mk_hotplug_init(void);
void mk_hotplug_cleanup(void);
int mk_send_cpu_add(int instance_id, mk_phys_cpu_t cpu_id, u32 numa_node, u32 flags);
int mk_send_cpu_remove(int instance_id, mk_phys_cpu_t cpu_id);
int mk_send_mem_add(int instance_id, u64 start_pfn, u64 nr_pages,
		    u32 numa_node, u32 mem_type);
int mk_send_mem_remove(int instance_id, u64 start_pfn, u64 nr_pages);
int mk_send_device_add(int instance_id, u16 domain, u8 bus, u8 devfn,
		       const char *driver_override, u32 flags);
int mk_send_device_remove(int instance_id, u16 domain, u8 bus, u8 devfn);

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
void mk_resources_init(struct mk_resources *res);
void mk_resources_free(struct mk_resources *res);
int mk_resources_read(const struct mk_resources *res,
		      int (*fn)(const struct mk_resources *res, void *data),
		      void *data);
bool mk_cpus_held(const struct mk_resources *res, mk_phys_cpu_t cpu_id);
int mk_cpus_reserve(struct mk_resources *res, unsigned int nr);
int mk_cpus_snapshot(const struct mk_resources *res, struct mk_cpu_set *dst);
int mk_cpus_move(struct mk_resources *from, struct mk_resources *to,
		 const struct mk_cpu_set *cpus);
int mk_cpus_move_one(struct mk_resources *from, struct mk_resources *to,
		     mk_phys_cpu_t cpu_id);
bool mk_pci_held(const struct mk_resources *res, u16 domain, u8 bus, u8 devfn);
int mk_pci_insert(struct mk_resources *res, u16 domain, u8 bus, u8 devfn);
void mk_pci_requests_free(struct list_head *requests);
int mk_pci_move(struct mk_resources *from, struct mk_resources *to,
		const struct list_head *requested);
int mk_pci_move_one(struct mk_resources *from, struct mk_resources *to,
		    u16 domain, u8 bus, u8 devfn);
int mk_platform_move(struct mk_resources *from, struct mk_resources *to,
		     const struct list_head *requested);

#define MK_RESOURCES_INIT(name) {					\
	.pci_devices = LIST_HEAD_INIT((name).pci_devices),		\
	.platform_devices = LIST_HEAD_INIT((name).platform_devices),	\
	.memory = LIST_HEAD_INIT((name).memory),			\
}

/* chunk.c */
struct mk_chunk *mk_chunk_claim(phys_addr_t start, size_t size, int node,
				const char *name);
void mk_chunk_drop(struct mk_chunk *chunk);

/* pool.c */
int mk_pool_mem_grow(size_t size, int node, phys_addr_t *out_base);
int mk_pool_mem_claim(phys_addr_t start, size_t size, int node);
int mk_pool_mem_shrink(phys_addr_t start, size_t size);
int mk_pool_mem_undo(void);
phys_addr_t mk_pool_mem_alloc(size_t size, int node);
void mk_pool_mem_free(phys_addr_t addr, size_t size);
struct resource *mk_pool_chunk_resource(phys_addr_t addr);
int mk_pool_walk_chunks(int (*fn)(struct mk_chunk *, void *), void *data);
int mk_pool_mem_alloc_at(phys_addr_t addr, size_t size);
extern struct mk_resources mk_pool;
bool mk_pool_empty(void);

/*
 * Move primitives between this kernel and the pool it manages. Valid
 * only in a kernel that manages one, see mk_pool_empty().
 */
int mk_pool_cpu_add(mk_phys_cpu_t cpu_id);
int mk_pool_cpu_remove(mk_phys_cpu_t cpu_id, u32 numa_node, u32 flags);
int mk_pool_device_add(u16 domain, u8 bus, u8 devfn, const char *label);
int mk_pool_device_remove(u16 domain, u8 bus, u8 devfn,
			  const char *driver_override, u32 flags);

/* baseline.c */
int mk_baseline_apply(const void *fdt);

/* of_devices.c: a spawn's devices are the nodes of its tree */
#ifdef CONFIG_OF
struct device_node *mk_of_pci_node(u16 domain, u8 bus, u8 devfn);
bool mk_of_pci_node_free(struct device_node *np);
bool mk_of_pci_free(u16 domain, u8 bus, u8 devfn);
struct mk_lease *mk_of_pci_lend(u16 domain, u8 bus, u8 devfn);
void mk_of_pci_take_back(u16 domain, u8 bus, u8 devfn);
#else
static inline bool mk_of_pci_node_free(struct device_node *np)
{
	return false;
}
static inline bool mk_of_pci_free(u16 domain, u8 bus, u8 devfn)
{
	return false;
}
static inline struct mk_lease *mk_of_pci_lend(u16 domain, u8 bus, u8 devfn)
{
	return ERR_PTR(-ENOENT);
}
static inline void mk_of_pci_take_back(u16 domain, u8 bus, u8 devfn)
{
}
#endif

/* boot_dtb.c: machine RAM this kernel may be handed later, before memory is laid out */
#ifdef CONFIG_MULTIKERNEL_FW_PARK
void mk_register_ram(phys_addr_t start, u64 size);
#else
static inline void mk_register_ram(phys_addr_t start, u64 size)
{
}
#endif

/* pcifront.c: PCI buses of a spawn kernel */
#if defined(CONFIG_PCI) && defined(CONFIG_OF)
void mk_pcifront_host_fenced(void);
int mk_pcifront_add_function(u16 domain, u8 bus, u8 devfn, u16 vendor,
			     u16 device, const char *label,
			     const struct mk_pci_bus_desc *desc);
int mk_pcifront_adopt_function(u16 domain, u8 bus, u8 devfn);
#else
static inline void mk_pcifront_host_fenced(void)
{
}
static inline int mk_pcifront_add_function(u16 domain, u8 bus, u8 devfn,
					   u16 vendor, u16 device,
					   const char *label,
					   const struct mk_pci_bus_desc *desc)
{
	return -ENODEV;
}
static inline int mk_pcifront_adopt_function(u16 domain, u8 bus, u8 devfn)
{
	return -ENODEV;
}
#endif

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
struct mk_lease *mk_lease_get(struct pci_dev *pdev);
void mk_lease_put(struct mk_lease *lease);
void mk_lease_leave(struct mk_lease *lease);
bool mk_lease_held(struct pci_dev *pdev);
bool mk_lease_driven(struct pci_dev *pdev);
int mk_lease_bind(struct pci_dev *pdev);
int mk_lease_unbind(struct pci_dev *pdev);
int mk_lease_label(struct pci_dev *pdev, const char *label);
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
static inline struct mk_lease *mk_lease_get(struct pci_dev *pdev)
{
	return NULL;
}
static inline void mk_lease_put(struct mk_lease *lease)
{
}
static inline void mk_lease_leave(struct mk_lease *lease)
{
}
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
static inline int mk_lease_label(struct pci_dev *pdev, const char *label)
{
	return -EOPNOTSUPP;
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

/* doorbell.c */
void mk_doorbell_handle(void);
void mk_doorbell_poll(struct mk_instance *peer, unsigned int line);
int mk_doorbell_block_alloc(struct mk_instance *child);
void mk_doorbell_reset(struct mk_instance *child);
void mk_doorbell_destroy(struct mk_instance *peer);

/* virtio.c: the table, boot tree nodes */
int mk_virtio_table_alloc(struct mk_instance *instance);
void mk_virtio_table_reset(struct mk_instance *instance);
int mk_virtio_emit_nodes(struct mk_instance *instance, void *fdt);
void mk_virtio_devices_free(struct mk_instance *instance);

/* virtio_host.c: the host-side device model */
int mk_virtio_claim(struct mk_instance *instance, const char *name,
		    const struct mk_virtio_backend *backend, void *priv);
void mk_virtio_unclaim(const struct mk_virtio_backend *backend, void *priv);
int mk_virtio_host_create(struct mk_instance *instance);
void mk_virtio_host_destroy(struct mk_instance *instance);
void mk_virtio_host_stop_all(struct mk_instance *instance);

/* virtio_user.c: virtio devices served by a process */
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

#endif /* _KERNEL_MULTIKERNEL_INTERNAL_H */
