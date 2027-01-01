// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2025 Multikernel Technologies, Inc. All rights reserved
 *
 * What the rest of the kernel and the architectures see of multikernel.
 * What only kernel/multikernel/ uses is in its internal.h.
 */
#ifndef _LINUX_MULTIKERNEL_H
#define _LINUX_MULTIKERNEL_H

#include <linux/swait.h>
#include <linux/types.h>
#include <linux/irq_work.h>
#include <linux/kobject.h>
#include <linux/kernfs.h>
#include <linux/ioport.h>
#include <linux/of.h>
#include <linux/cpumask.h>
#include <linux/genalloc.h>
#include <linux/mutex.h>
#include <linux/numa.h>
#include <linux/sizes.h>
#include <linux/workqueue.h>
#include <uapi/linux/virtio_ring.h>

#ifdef CONFIG_MULTIKERNEL
#include <asm/multikernel.h>
#else
struct mk_instance_arch {
};
#endif

struct device_node;
struct irq_affinity_desc;
struct kimage;
struct mk_instance;
struct notifier_block;
struct of_changeset;
struct pci_bus;
struct pci_dev;
struct pci_host_bridge;

/*
 * Physical CPU IDs
 *
 * CPUs are named across kernels by their physical IDs (APIC ID on x86,
 * MPIDR on arm64, hartid on riscv). Those are sparse 64-bit values, and
 * some name CPUs this kernel has no logical number for, so a set is a
 * small array and not a cpumask. It keeps insertion order: the first CPU
 * of an instance is its boot CPU.
 */
typedef u64 mk_phys_cpu_t;

#define MK_PHYS_CPU_INVALID	(~(mk_phys_cpu_t)0)

struct mk_cpu_set {
	unsigned int nr;
	unsigned int cap;
	mk_phys_cpu_t *ids;
};

struct mk_cpu_set *mk_cpu_set_alloc(void);
void mk_cpu_set_free(struct mk_cpu_set *set);
void mk_cpu_set_clear(struct mk_cpu_set *set);
int mk_cpu_set_reserve(struct mk_cpu_set *set, unsigned int extra);
int mk_cpu_set_add(struct mk_cpu_set *set, mk_phys_cpu_t id);
bool mk_cpu_set_del(struct mk_cpu_set *set, mk_phys_cpu_t id);
bool mk_cpu_set_contains(const struct mk_cpu_set *set, mk_phys_cpu_t id);
int mk_cpu_set_copy(struct mk_cpu_set *dst, const struct mk_cpu_set *src);
int mk_cpu_set_add_all(struct mk_cpu_set *dst, const struct mk_cpu_set *src);

static inline unsigned int mk_cpu_set_count(const struct mk_cpu_set *set)
{
	return set ? set->nr : 0;
}

static inline bool mk_cpu_set_empty(const struct mk_cpu_set *set)
{
	return mk_cpu_set_count(set) == 0;
}

static inline mk_phys_cpu_t mk_cpu_set_first(const struct mk_cpu_set *set)
{
	return mk_cpu_set_empty(set) ? MK_PHYS_CPU_INVALID : set->ids[0];
}

#define mk_cpu_set_for_each(i, id, set)					\
	for ((i) = 0;							\
	     (set) && (i) < (set)->nr &&				\
	     (((id) = (set)->ids[(i)]), true);				\
	     (i)++)

/*
 * What a kernel shares with one child instance
 */

/* A power of 2 */
#define MK_IPI_RING_SIZE 64

#define MK_MSG_SIZE		4096
#define MK_MSG_MAX_PAYLOAD	(MK_MSG_SIZE - 24)

/* A slot of the ring, which the sender fills in place */
struct mk_message {
	struct_group_tagged(mk_msg_hdr, hdr,
		u32 data_size;	/* Header and payload; nonzero publishes the slot */
		u32 msg_type;
		u32 msg_subtype;
		u32 flags;	/* MK_MSG_* */
		u64 seq;	/* Of a request, echoed by its reply; 0 if none is awaited */
	);
	u8 payload[MK_MSG_MAX_PAYLOAD];
};

struct mk_ipi_ring {
	atomic_t head;		/* Producer index */
	atomic_t tail;		/* Consumer index */
	struct mk_message entries[MK_IPI_RING_SIZE];
};

/*
 * The rings of a channel, one direction. What a message may hold up is
 * decided by its ring, and its ring by its type, see mk_msg_ring().
 */
enum mk_ring {
	MK_RING_IRQ,		/* handled in the doorbell interrupt */
	MK_RING_WORK,		/* handled in a worker */
	MK_RING_VSOCK,		/* likewise, and user space can block it */
	MK_NR_RINGS,
};

/*
 * Doorbell lines of a channel, one direction. A line is a pending bit its
 * sender sets and its receiver clears, and the physical CPU the receiver
 * wants the multikernel IPI on for it. Lines are handed out by the parent
 * in blocks of one pending word, which is on a cache line of its own as
 * blocks belong to different devices.
 */
#define MK_DOORBELL_BLOCK	64
#define MK_DOORBELL_BLOCKS	32
#define MK_DOORBELL_LINES	(MK_DOORBELL_BLOCKS * MK_DOORBELL_BLOCK)
/* Block 0 is the channel's own: line N says messages are waiting in ring N */

struct mk_doorbell_word {
	u64 bits;
	u64 reserved[7];
};

struct mk_doorbell_dir {
	u32 nblocks;		/* parent writes: blocks a receiver has to look at */
	u32 reserved[15];
	struct mk_doorbell_word pending[MK_DOORBELL_BLOCKS];
	u64 route[MK_DOORBELL_LINES];	/* receiver writes; MK_PHYS_CPU_INVALID is none */
};

/* CPUs a table indexed by a CPU's rank among the possible CPUs has room for */
#define MK_CPU_RANK_MAX 512

/* What one kernel stops the other with, see mk_stop_in */
struct mk_stop_dir {
	u32 requested;		/* sender writes: the receiver's CPUs are to park */
	u32 reserved[15];
	u8 fw_ready[MK_CPU_RANK_MAX];	/* receiver writes: CPUs arm64 firmware can stop */
};

/* One direction of a channel */
struct mk_shared_dir {
	struct mk_ipi_ring rings[MK_NR_RINGS];
	struct mk_doorbell_dir db;
};

/*
 * The memory of the channel between a kernel and one child. A child that
 * did not ask for messages has the stop part only. Each ring has
 * producers in one kernel only, so a kernel that dies mid-send can wedge
 * nothing but its own channel, which is cleared when the child is
 * executed again.
 */
struct mk_shared_data {
	struct mk_stop_dir stop_child;
	struct mk_stop_dir stop_parent;
	struct mk_shared_dir to_child;
	struct mk_shared_dir to_parent;
};

/* The spawn boot tree's fixed budget, shared by allocator and writer */
#define MK_MANIFEST_SIZE SZ_256K
/*
 * Room for an instance's boot device tree where a kernel boots from one, a
 * segment of its kimage: the manifest with the architecture's boot nodes
 * on top. The tree is rebuilt in place on every spawn, as the memory grant
 * can have changed since the load.
 */
#define MK_BOOT_DTB_SIZE SZ_512K

/*
 * Memory and what a holder has
 */

/**
 * struct mk_range - physically contiguous memory with an allocator over it
 * @res: /proc/iomem resource of the range
 * @alloc: allocator over the range, NULL while nothing may be allocated
 * @list: link in the list of whoever the range belongs to
 *
 * Memory is handed down in two steps: the pool allocates from its chunks to
 * give an instance its regions, and the instance allocates from those for
 * its kernel image and what goes with it. A region is a range, and a chunk
 * has one.
 */
struct mk_range {
	struct resource res;
	struct gen_pool *alloc;
	struct list_head list;
};

/**
 * struct mk_chunk - physically contiguous memory taken out of this kernel
 * @range: the memory; listed and allocated from only while in the pool,
 *	   where its resource is the parent of every region carved out of it
 * @node: NUMA node the chunk was taken from
 * @zone: the zone it was taken from and is returned to, NULL if @claimed
 * @claimed: was never this kernel's RAM
 */
struct mk_chunk {
	struct mk_range range;
	int node;
	struct zone *zone;
	bool claimed;
};

/* A start address for memory wanted at none in particular */
#define MK_ANYWHERE	PHYS_ADDR_MAX

struct mk_chunk *mk_chunk_take(phys_addr_t start, size_t size, int node,
			       const char *name);
void mk_chunk_return(struct mk_chunk *chunk);
int mk_chunk_map(phys_addr_t start, size_t size);
void mk_chunk_unmap(phys_addr_t start, size_t size);

/**
 * struct mk_resources - what one holder has
 * @cpus: physical CPU IDs
 * @pci_devices: struct mk_lease
 * @memory: struct mk_range
 *
 * The holders are the pool, each instance, and this kernel itself. Every
 * change is made under mk_resources_lock, and so is every allocation from
 * a range. A reader takes the lock too, unless it runs as part of
 * starting, stopping or changing the instance it reads: those are the
 * operations that change what an instance has, and they do not overlap.
 */
struct mk_resources {
	struct mk_cpu_set cpus;
	struct list_head pci_devices;
	struct list_head memory;
};

extern struct mutex mk_resources_lock;

/*
 * Instances
 */

struct mk_doorbell_rx;

/**
 * struct mk_ring_rx - what this kernel keeps for a ring it consumes
 * @peer: the kernel that produces on it
 * @id: which of the peer's rings it is
 * @irq: its doorbell line
 * @work: handles its messages, unless it is MK_RING_IRQ
 * @msg: the message @work is at, out of the reach of its sender
 */
struct mk_ring_rx {
	struct mk_instance *peer;
	enum mk_ring id;
	unsigned int irq;
	struct work_struct work;
	struct mk_message *msg;
};

/**
 * struct mk_channel - this kernel's end of what it shares with one peer
 * @tx: the rings this kernel produces on and the doorbell lines it raises
 * @rx: the rings it consumes and the doorbell lines it takes
 * @stop_tx: how this kernel stops the peer
 * @stop_rx: how the peer stops this kernel
 * @rx_lock: one CPU drains the MK_RING_IRQ of @rx at a time
 * @doorbell: what it keeps for the lines it takes
 * @ring_rx: what it keeps for each ring of @rx
 * @tx_wait: the sender that waits for room in a ring of @tx
 * @rx_on: @rx is drained: for a child, only while it runs
 * @silent: the peer halted or left a request unanswered, and nothing more
 *	    is sent to it
 * @phys: the struct mk_shared_data all of these are in
 *
 * The parent of the two allocates the memory, and the child is told
 * where it is as it boots. Which end this kernel is on is settled as the
 * channel is opened, and no user of one has to ask. There is none while
 * the pointers are NULL, and only @tx and @rx are for a child that no
 * kernel can message.
 */
struct mk_channel {
	struct mk_shared_dir *tx;
	struct mk_shared_dir *rx;
	struct mk_stop_dir *stop_tx;
	struct mk_stop_dir *stop_rx;
	raw_spinlock_t rx_lock;
	struct mk_doorbell_rx *doorbell;
	struct mk_ring_rx ring_rx[MK_NR_RINGS];
	struct swait_queue_head tx_wait;
	bool rx_on;
	bool silent;
	phys_addr_t phys;
};

enum mk_instance_state {
	MK_STATE_EMPTY = 0,	/* Created, no resources yet */
	MK_STATE_READY,		/* Resources reserved */
	MK_STATE_LOADED,	/* Kernel loaded */
	MK_STATE_ACTIVE,	/* Kernel running */
	MK_STATE_FENCED,	/* The host, its CPUs parked by this kernel */
};

#define MK_VIRTIO_DEV_NAME_LEN 16

struct mk_instance {
	int id;
	char *name;
	enum mk_instance_state state;

	/* What it holds; its memory is the regions it was given */
	struct mk_resources res;
	unsigned int next_region;	/* Number the next region is named by */

	/* Host side: its memory mapped here, see grant.c */
	struct mk_grant __rcu *grant;
	struct list_head grant_pins;

	struct mk_virtio_host *virtio_host;	/* host side, see virtio_host.c */

	/*
	 * The channel to the kernel the record is of. It lives as long as the
	 * record, and is allocated with that of a child. This kernel's own
	 * record has none.
	 */
	struct mk_channel chan;
	/*
	 * Host side only: the page the instance's boot tree is written to at
	 * each exec. It and the IPI ring are allocated on the first load and
	 * freed with the instance; a zero here means the host owns neither.
	 */
	phys_addr_t manifest_phys;

	/*
	 * Serializes load, unload and start of this instance, and so
	 * protects @kimage and @cmdline. Not the kexec lock: that one is for
	 * the image that replaces this kernel, and it fails instead of
	 * waiting, which would let no two instances be set up at once.
	 */
	struct mutex image_lock;
	struct kimage *kimage;
	/*
	 * The command line its current or last run was started with, when
	 * the start brought one to replace the image's. NULL when the run
	 * booted with the image's own.
	 */
	char *cmdline;
	unsigned long cmdline_len;	/* With the terminating NUL */

	/* Reused across re-spawns, see mk_arch_release_instance() */
	struct mk_instance_arch arch;

	/*
	 * The host tree user space handed over at creation: the machine's
	 * CPUs, RAM and PCI devices as the loader sees them, a small device
	 * tree whose root is the multikernel,host-tree node. The spawn
	 * enumerates its possible CPUs from it, and a backup's user space
	 * reads the rest after fencing the host. NULL when not given.
	 */
	void *host_tree;
	bool dumps_host;		/* its host tree carries a vmcore node */
	bool may_fence;			/* its run was started to fence this kernel */
	/* A simple-framebuffer node given at creation, or NULL */
	void *framebuffer;

	struct kernfs_node *kn;
	/*
	 * The records of a kernel are a tree three levels deep at most: its
	 * host, itself, and the children it made. @parent is this kernel's
	 * record for a child, and the host's record for this kernel's own.
	 */
	struct mk_instance *parent;
	struct list_head children;
	struct list_head list;		/* in @parent->children */
	struct work_struct halted_work;	/* settles its halt once it says so */
	struct kref refcount;
};

/*
 * The record of this running kernel. Its id is 0 in the host, and in a
 * spawn the id its host gave it, until it fences its host and takes 0.
 */
extern struct mk_instance *mk_self;

/*
 * A spawn's record of the kernel that spawned it, NULL in the host. A
 * fenced host keeps its record, which then only tracks its parked CPUs.
 */
static inline struct mk_instance *mk_parent(void)
{
	if (!IS_ENABLED(CONFIG_MULTIKERNEL) || !mk_self)
		return NULL;
	return READ_ONCE(mk_self->parent);
}

static inline bool mk_host_fenced(void)
{
	struct mk_instance *host = mk_parent();

	return host && READ_ONCE(host->state) == MK_STATE_FENCED;
}

struct mk_instance *mk_instance_get(struct mk_instance *instance);

/* Park every CPU of this spawn where its host can start them again */
void __noreturn mk_halt_to_pool(void);

extern struct mk_stop_dir *mk_stop_in;
bool mk_stop_requested(void);

/*
 * Stop notifiers run in process context once an instance is no longer
 * running, however it stopped, with the instance as their data.
 */
int mk_register_stop_notifier(struct notifier_block *nb);
int mk_unregister_stop_notifier(struct notifier_block *nb);

phys_addr_t mk_pool_mem_zalloc(size_t size);
void mk_pool_mem_zfree(phys_addr_t phys, size_t size);

/* For kexec */
int mk_instance_alloc_manifest(struct mk_instance *instance);
int mk_manifest_finalize(struct kimage *image);
int mk_instance_start(struct mk_instance *instance, struct kimage *image);
void mk_ipi_rx_flush(struct mk_instance *instance);
bool mk_instance_alive(struct mk_instance *instance);
int mk_instance_halt(struct mk_instance *instance, unsigned int timeout_ms);
int mk_instance_force_halt(struct mk_instance *instance);
int mk_fence_host(struct mk_instance *host);

void generic_multikernel_interrupt(void);

/*
 * Doorbell lines of the channel to @peer: mk_doorbell_ring() raises one of
 * its lines, mk_doorbell_irq() gives the interrupt of one it raises here.
 */
void mk_doorbell_ring(struct mk_instance *peer, unsigned int line);
unsigned int mk_doorbell_irq(struct mk_instance *peer, unsigned int line,
			     const struct irq_affinity_desc *affinity);

/*
 * Messages: typed, on the IPI ring
 */

#define MK_MSG_IO           0x1000
#define MK_MSG_RESOURCE     0x2000
#define MK_MSG_SYSTEM       0x3000
#define MK_MSG_NETWORK      0x5000
#define MK_MSG_PCI          0x6000
#define MK_MSG_TTY          0x7000

/* MK_MSG_IO: the interrupts of the functions an instance is lent */
#define MK_IO_MSI_ROUTE     (MK_MSG_IO + 9)

#define MK_NET_VSOCK_PKT    (MK_MSG_NETWORK + 1)

/* The message answers the request whose @seq it carries */
#define MK_MSG_REPLY        BIT(0)

/*
 * Each kernel numbers the kernels it talks to its own way, so @from, the
 * kernel whose ring the message came in on, is what an answer goes to,
 * never an ID the sender wrote into the message.
 *
 * A non-zero @seq is a request: its sender waits for mk_reply() to @from
 * with that @seq. Replies themselves never reach a handler.
 */
typedef void (*mk_msg_handler_t)(struct mk_instance *from, u32 msg_type, u32 subtype,
				 u64 seq, void *payload, u32 payload_len, void *ctx);

int mk_register_msg_handler(u32 msg_type, mk_msg_handler_t handler, void *ctx);
void mk_unregister_msg_handler(u32 msg_type, mk_msg_handler_t handler);

/* Callable with interrupts off, from a console write too */
int mk_send_message_to(struct mk_instance *instance, u32 msg_type, u32 subtype,
		       const void *payload, u32 payload_len);
/* Looking an instance up by ID may sleep */
int mk_send_message(int instance_id, u32 msg_type, u32 subtype,
		    const void *payload, u32 payload_len);
/* For bulk data: waits for room in the ring */
int mk_send_message_wait(int instance_id, u32 msg_type, u32 subtype,
			 const void *payload, u32 payload_len);
int mk_instance_reachable(int instance_id);

/*
 * A request and its reply. The reply is matched to the request by the
 * instance it comes from and the sequence number the request went out
 * with, never by anything in a payload: a kernel can only answer what it
 * was asked itself. mk_request() sleeps until the reply is in, and
 * mk_request_poll() polls the ring for it, so it works with interrupts off.
 */
struct mk_request {
	u32 msg_type;
	u32 subtype;
	const void *payload;
	u32 payload_len;
	u32 reply_len;		/* expected at the least, and copied */
	void *reply;		/* may be @payload */
};

int mk_request(struct mk_instance *to, const struct mk_request *req,
	       unsigned int timeout_ms);
int mk_request_poll(struct mk_instance *to, const struct mk_request *req);
int mk_reply(struct mk_instance *to, u32 msg_type, u32 subtype, u64 seq,
	     void *payload, u32 payload_len);

/*
 * PCI
 */

/* The MSI controller of a spawn's lent functions, where the host remaps them */
#define MK_MSI_COMPATIBLE	"multikernel,msi"
#define MK_MSI_PHANDLE		0x6d6b0001

struct msi_msg;
struct pci_dev;
int mk_msi_route(struct pci_dev *pdev, u32 index, mk_phys_cpu_t cpu, u32 vector,
		 struct msi_msg *msg, u32 *hwirq);

/* The functions behind an IOMMU this kernel takes over, without their drivers meanwhile */
struct mk_pci_held {
	unsigned int nr;
	struct pci_dev *pdevs[];
};

struct device_node *mk_host_pci_domain(u32 domain);
struct mk_pci_held *mk_pci_hold(bool (*behind)(struct pci_dev *pdev, void *arg), void *arg);
void mk_pci_unhold(struct mk_pci_held *held);

/* PCI buses of a spawn kernel, config space reached through its host */
#if defined(CONFIG_PCI) && defined(CONFIG_OF)
int mk_pcifront_config(unsigned int domain, unsigned int bus,
		       unsigned int devfn, int where, int size, u32 *val,
		       bool write);
/* Give up every bus, for this kernel to find the bridges above them itself */
void mk_pcifront_release(void);
#else
static inline int mk_pcifront_config(unsigned int domain, unsigned int bus,
				     unsigned int devfn, int where, int size,
				     u32 *val, bool write)
{
	return -ENODEV;
}
#endif

/*
 * PCI functions this kernel let go of, held for instances. A lease gives
 * one instance a function from its start, or its hot add, to its halt,
 * or the function's hot remove. What an architecture sets up for the
 * instance's use of the function hangs off the lease.
 */
struct mk_lease;
struct mk_lease *mk_lease_lock(struct mk_instance *instance,
			       struct pci_dev *pdev);
void mk_lease_unlock(struct mk_lease *lease);
int mk_lease_allow_msi(struct mk_lease *lease, phys_addr_t doorbell);

/*
 * Host-side virtio device model. A backend module serves one virtio
 * device id for every instance entry that names it. bind runs when the
 * entry exists, start when the driver reached DRIVER_OK with its queues
 * enabled, stop on reset, exec, or teardown, kick from hardirq for a
 * queue the driver rang, config_written after the driver changed config
 * space and before it reads it again. The device model writes @features
 * into the entry before bind; bind fills the config space. For a started
 * device, memory_changed runs when the instance's grant gained a range,
 * before the instance uses it, or lost one, before anyone else does: when
 * it returns, the device reaches all of the one and none of the other.
 * Only a backend whose device keeps mappings of its own needs it.
 */
struct mk_virtio_hdev;

struct mk_virtio_backend {
	u32 device_id;
	const char *name;
	u64 features;
	int (*bind)(struct mk_virtio_hdev *hdev);
	void (*unbind)(struct mk_virtio_hdev *hdev);
	int (*start)(struct mk_virtio_hdev *hdev);
	void (*stop)(struct mk_virtio_hdev *hdev);
	void (*kick)(struct mk_virtio_hdev *hdev, unsigned int queue);
	void (*config_written)(struct mk_virtio_hdev *hdev);
	void (*memory_changed)(struct mk_virtio_hdev *hdev, phys_addr_t start,
			       size_t size);
	struct list_head list;
};

struct mk_virtio_hdev {
	struct mk_instance *instance;
	struct mk_virtio_entry *entry;
	u32 device_id;
	unsigned int index;
	unsigned int line;	/* first doorbell line of the device's block */
	unsigned int num_queues;
	char name[MK_VIRTIO_DEV_NAME_LEN];
	const struct mk_virtio_backend *backend;
	void *priv;
	bool started;
};

int mk_virtio_register_backend(struct mk_virtio_backend *backend);
void mk_virtio_unregister_backend(struct mk_virtio_backend *backend);
void mk_virtio_hdev_call(struct mk_virtio_hdev *hdev, unsigned int queue);
void mk_virtio_hdev_config_call(struct mk_virtio_hdev *hdev);
int mk_virtio_claim_by_name(const char *instance, const char *device,
			    const struct mk_virtio_backend *backend, void *priv);
void mk_virtio_unclaim(const struct mk_virtio_backend *backend, void *priv);

/*
 * An instance's memory, mapped once in this kernel for whatever serves
 * its devices in place (grant.c). Lookups run under RCU; a pin keeps a
 * range from being taken back.
 */
struct mk_grant_pin;
struct range;
struct vringh_range;
void *mk_grant_va(struct mk_instance *instance, phys_addr_t pa, size_t len);
bool mk_grant_range(struct mk_instance *instance, phys_addr_t pa,
		    struct vringh_range *range);
unsigned int mk_grant_ranges(struct mk_instance *instance, struct range *ranges,
			     unsigned int max);
struct mk_grant_pin *mk_grant_pin(struct mk_instance *instance, phys_addr_t pa,
				  size_t len);
void mk_grant_unpin(struct mk_grant_pin *pin);

/* A split ring of a device, pinned in the instance's memory while held */
struct mk_virtio_vring {
	struct vring vr;
	struct mk_grant_pin *pins[3];
};

int mk_virtio_vring_get(struct mk_virtio_hdev *hdev, unsigned int queue,
			struct mk_virtio_vring *ring);
void mk_virtio_vring_put(struct mk_virtio_vring *ring);

/*
 * Called from code that is built without CONFIG_MULTIKERNEL too
 */
#ifdef CONFIG_MULTIKERNEL
bool mk_crash_notes_wanted(void);

struct mk_instance *mk_instance_find(int mk_id);
void mk_instance_put(struct mk_instance *instance);
void mk_instance_set_state(struct mk_instance *instance,
			   enum mk_instance_state state);

/* From the memory of the instance a kimage is loaded for */
void *mk_kimage_alloc(struct kimage *image, size_t size, size_t align,
		      phys_addr_t min, phys_addr_t max);
void mk_kimage_free(struct kimage *image, void *virt_addr, size_t size);


/* Accept the manifest handed over at boot */
void mk_manifest_populate(phys_addr_t fdt_phys, u64 fdt_len);

/* Before topology_init_possible_cpus() */
void mk_register_cpus_from_manifest(void);

/* Memory a device keeps using after this kernel is gone; no spawn may reuse it */
int mk_preserve_range(phys_addr_t base, u64 size);
bool mk_range_preserved(phys_addr_t base, u64 size);
#else
static inline bool mk_crash_notes_wanted(void)
{
	return false;
}
static inline struct mk_instance *mk_instance_find(int mk_id)
{
	return NULL;
}
static inline void mk_instance_put(struct mk_instance *instance)
{
}
static inline void mk_instance_set_state(struct mk_instance *instance,
					 enum mk_instance_state state)
{
}
static inline void *mk_kimage_alloc(struct kimage *image, size_t size,
				    size_t align, phys_addr_t min,
				    phys_addr_t max)
{
	return NULL;
}
static inline void mk_kimage_free(struct kimage *image, void *virt_addr,
				  size_t size)
{
}
static inline void mk_manifest_populate(phys_addr_t fdt_phys, u64 fdt_len)
{
}
static inline void mk_register_cpus_from_manifest(void)
{
}
static inline int mk_preserve_range(phys_addr_t base, u64 size)
{
	return 0;
}
static inline bool mk_range_preserved(phys_addr_t base, u64 size)
{
	return false;
}
#endif

/*
 * Architecture interface
 *
 * What an architecture that selects ARCH_SUPPORTS_MULTIKERNEL provides.
 * Everything named mk_arch_*() or arch_*() is the architecture's, and
 * nothing else is.
 *
 * Through <asm/multikernel.h>:
 *
 *  - arch_cpu_physical_id() / arch_cpu_from_physical_id(): translate
 *    between logical CPU numbers and physical CPU IDs. The second
 *    returns a negative error code for a CPU this kernel has no number
 *    for.
 *  - struct mk_instance_arch: the arch's per-instance spawn state,
 *    opaque to the core.
 *
 * What architectures share whose firmware holds parked CPUs, or whose
 * kernels boot from a device tree, is at the end of this file. The latter
 * set MULTIKERNEL_BOOT_DTB.
 */

/*
 * Required
 */

/* Doorbell for the message ring: IPI a CPU owned by another kernel */
void mk_arch_send_ipi(mk_phys_cpu_t phys_cpu);

/* Enumerate a pool CPU in this kernel's topology during early boot */
void mk_arch_register_cpu(mk_phys_cpu_t phys_id);

/* Park the calling CPU where another kernel can start it; never returns */
void __noreturn mk_arch_enter_pool_state(void *info);

/*
 * Make a CPU of another instance park, whatever its kernel is doing (NMI
 * on x86, SDEI or pseudo-NMI on arm64, SSE on riscv), and see it parked.
 * It fails for a CPU the architecture has nothing to get through to; a
 * graceful shutdown works without.
 */
int mk_arch_fence_cpu(struct mk_instance *instance, mk_phys_cpu_t phys_cpu);

/*
 * Build the boot state for @instance from the loaded @image and start
 * its boot CPU, the first CPU it owns, which is parked. The arch keeps
 * its spawn resources in the instance so a re-spawn can reuse them;
 * mk_arch_release_instance() frees them when the instance's memory is
 * torn down, once every CPU the instance owned is parked again.
 */
int mk_arch_spawn_instance(struct kimage *image, struct mk_instance *instance);
void mk_arch_release_instance(struct mk_instance *instance);

/* 0 once a CPU has parked, whichever kernel it ran */
int mk_arch_confirm_parked(mk_phys_cpu_t phys_cpu);

/*
 * Map part of a chunk, which is hot-removed from this kernel, back at
 * its direct-map address, and unmap it again. See mk_chunk_map().
 */
int mk_arch_chunk_map(phys_addr_t start, size_t size);
void mk_arch_chunk_unmap(phys_addr_t start, size_t size);

/*
 * Optional, with the defaults of kernel/multikernel/arch.c
 */

/*
 * An unclaimed CPU is one firmware lets this kernel start, but which this
 * kernel never booted and has no logical CPU number for: a core of
 * another kind than its own, on a machine that has more than one. It is
 * in the pool from the moment the pool exists, never leaves it, and can
 * be handed to an instance like any other pool CPU.
 *
 * mk_arch_pool_discover() adds every such CPU to @found. Finding out
 * about one may mean starting it, so what was found is kept.
 */
int mk_arch_pool_discover(struct mk_cpu_set *found);
bool mk_arch_cpu_unclaimed(mk_phys_cpu_t phys_cpu);

/*
 * One kernel runs on CPUs of one kind only, so an instance's CPUs are
 * all of one kind. Kinds are numbered as the architecture comes across
 * them: 0 is the kind of the CPUs this kernel runs on, and the only one
 * where every CPU is alike.
 */
unsigned int mk_arch_cpu_kind(mk_phys_cpu_t phys_cpu);

static inline bool mk_cpus_same_kind(mk_phys_cpu_t a, mk_phys_cpu_t b)
{
	return mk_arch_cpu_kind(a) == mk_arch_cpu_kind(b);
}

/* Whether a kernel that died of a hardware error named this CPU as broken */
bool mk_arch_cpu_faulty(mk_phys_cpu_t phys_cpu);

/*
 * The arch's part in becoming the root of the machine, its host fenced. It
 * may find the machine's devices here, or leave it to user space to have
 * them adopted one by one.
 */
void mk_arch_promote(void);

/* mk_stop_in was changed; nothing may write to the old one on return */
void mk_arch_stop_in_changed(void);

/* Arch properties of a spawn's /chosen; returns a libfdt error code */
int mk_arch_manifest_chosen(void *fdt, struct mk_instance *instance);

/* Properties for the MSIs of a new root bus at @np, of functions of the fenced host */
int mk_arch_pci_bus_msi(struct of_changeset *cs, struct device_node *np, u32 domain);

/* Take over an IOMMU unit of this kernel's fenced host, by its register base */
int mk_arch_iommu_claim(u64 base);

/*
 * Point @irq, a lent function's MSI that this kernel allocated, at another
 * kernel's CPU; what the CPU takes goes in @hwirq where it is not @vector
 */
int mk_arch_msi_retarget(unsigned int irq, mk_phys_cpu_t cpu, u32 vector, u32 *hwirq);

/* Where a device writes MSIs for a CPU, or 0 if they reach it some other way */
phys_addr_t mk_arch_cpu_msi_doorbell(mk_phys_cpu_t phys_cpu);

/*
 * The physical address of the 1MB ECAM window of a bus whose config
 * accessors are not the generic ECAM ones, or 0 if none
 */
u64 mk_arch_pci_bus_ecam(struct pci_bus *bus);

/*
 * Arch part of setting up a root bus of a spawn kernel, its bridge not
 * yet registered. An architecture whose PCI code expects its own sysdata
 * on a root bus provides it here, and one whose MSIs leave through a
 * domain of its own ties the bridge to it.
 */
int mk_arch_pcifront_prepare(struct pci_host_bridge *bridge, int domain);

/*
 * With ARCH_HAS_MK_HOST_PARK: the park area
 *
 * An architecture that parks CPUs in software keeps the park loop, its
 * page table and what each CPU waits on in memory of its own, which it
 * takes out of this kernel when the first baseline is applied and never
 * gives back: CPUs wait there across the life of any kernel, as they do
 * in firmware on architectures that have it to park them, which use the
 * stubs.
 */
#ifdef CONFIG_ARCH_HAS_MK_HOST_PARK
int mk_arch_park_setup(void);
/* The memory parked CPUs run on, as base,size pairs */
int mk_arch_park_regions(u64 *pairs, int max);
#else
static inline int mk_arch_park_setup(void)
{
	return 0;
}

static inline int mk_arch_park_regions(u64 *pairs, int max)
{
	return 0;
}
#endif

/*
 * For architectures whose firmware holds parked CPUs (PSCI, SBI HSM) and
 * whose kernels boot from a device tree: what their boot, halt and memory
 * setup paths call, and what builds an instance's boot tree.
 *
 * A pool CPU is one firmware reports off or stopped: it executes nothing,
 * and the call that starts it is the boot trampoline.
 */

#ifdef CONFIG_MULTIKERNEL
/* Where the linear map starts: @dram_start, or lower in a spawn */
phys_addr_t mk_linear_map_start(phys_addr_t dram_start, phys_addr_t dram_end,
				u64 size);

/*
 * A reset or power off through firmware acts on the whole machine, so a
 * spawn that reached it would take the host down with it. Every way down
 * calls this first, and in a spawn it does not return. A spawn that fenced
 * its host is the machine and goes down as one.
 */
static inline void mk_spawn_machine_halt(void)
{
	if (mk_parent() && !mk_host_fenced())
		mk_halt_to_pool();
}

/*
 * A stock kernel leaves a stopped CPU in a WFI loop inside its image. A
 * spawn's image is about to be overwritten, and a host's CPUs are what a
 * backup kernel takes over once it has fenced the host, so in a
 * multikernel the CPU goes back to firmware, which hands out only CPUs it
 * holds. A kernel outside any multikernel returns to the stock loop.
 */
static inline void mk_stop_this_cpu(void)
{
	if (mk_self)
		mk_arch_enter_pool_state(NULL);
}

/*
 * Helpers that add to a boot tree return libfdt error codes only, which
 * share their values with errnos and must not be mixed with them.
 */
int mk_dtb_set_reg(void *fdt, int node, const u64 *pairs, int nr);

int mk_build_boot_dtb(struct kimage *image, struct mk_instance *instance,
		      unsigned long dtb_mem, const void *loader_fdt,
		      int (*arch_nodes)(void *fdt, struct mk_instance *instance));
#else
static inline phys_addr_t mk_linear_map_start(phys_addr_t dram_start,
					      phys_addr_t dram_end, u64 size)
{
	return dram_start;
}

static inline void mk_spawn_machine_halt(void)
{
}

static inline void mk_stop_this_cpu(void)
{
}
#endif

/* Not in linux/acpi.h, as drivers have functions of that name */
int acpi_init(void);

#endif /* _LINUX_MULTIKERNEL_H */
