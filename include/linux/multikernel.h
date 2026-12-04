// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2025 Multikernel Technologies, Inc. All rights reserved
 */
#ifndef _LINUX_MULTIKERNEL_H
#define _LINUX_MULTIKERNEL_H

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

#ifdef CONFIG_MULTIKERNEL
#include <asm/multikernel.h>
#else
struct mk_instance_arch {
};

struct mk_shared_arch {
};
#endif

/**
 * Physical CPU identifiers
 *
 * Instances are described by the physical IDs of their CPUs (APIC ID on
 * x86, MPIDR on arm64, hartid on riscv). Physical IDs are sparse 64-bit
 * values, so they cannot be used as bit positions in NR_CPUS-sized
 * bitmaps; a set is a small array instead. Entries keep insertion order,
 * so the first CPU of a device tree list stays the instance's boot CPU.
 */
typedef u64 mk_phys_cpu_t;

#define MK_PHYS_CPU_INVALID	(~(mk_phys_cpu_t)0)

struct mk_cpu_set {
	unsigned int nr;	/* Entries in use */
	unsigned int cap;	/* Allocated capacity */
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
int mk_cpu_set_format(char *buf, size_t size, const struct mk_cpu_set *set);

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

/**
 * Multikernel IPI interface
 */

/* Maximum data size that can be transferred via IPI */
#define MK_MAX_DATA_SIZE 4096

/* IPI ring buffer size - must be power of 2 for efficient modulo */
#define MK_IPI_RING_SIZE 64

/* Data structure for passing parameters via IPI */
struct mk_ipi_data {
	u64 sender_cpu;          /* Physical ID of the CPU that sent this IPI */
	unsigned int type;      /* User-defined type identifier */
	size_t data_size;        /* Size of the data */
	char buffer[MK_MAX_DATA_SIZE]; /* Actual data buffer */
};

/* IPI ring buffer for queuing messages */
struct mk_ipi_ring {
	atomic_t head;                          /* Producer index */
	atomic_t tail;                          /* Consumer index */
	struct mk_ipi_data entries[MK_IPI_RING_SIZE]; /* Ring buffer entries */
};

/* The spawn boot tree's fixed budget, shared by allocator and writer */
#define MK_MANIFEST_SIZE SZ_256K
/* Room the manifest leaves for a user-provided host tree */
#define MK_HOST_TREE_MAX SZ_128K

/*
 * Doorbell lines of a link, one direction. A line is a pending bit its
 * sender sets and its receiver clears, and the physical CPU the receiver
 * wants the multikernel IPI on for it. Lines are handed out by the parent
 * in blocks of one pending word, which is on a cache line of its own as
 * blocks belong to different devices.
 */
#define MK_DOORBELL_BLOCK	64
#define MK_DOORBELL_BLOCKS	32
#define MK_DOORBELL_LINES	(MK_DOORBELL_BLOCKS * MK_DOORBELL_BLOCK)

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

/*
 * Shared with one child instance. Each ring has producers in one kernel
 * only, so a kernel that dies mid-send can wedge nothing but its own link,
 * which is cleared when the child is executed again.
 */
struct mk_shared_data {
	struct mk_ipi_ring to_child;
	struct mk_ipi_ring to_parent;
	/*
	 * Force-halt marker, host-owned. Armed before the host NMIs the
	 * instance's CPUs and cleared with the rest of this struct when
	 * the instance is re-executed, so it cannot be consumed early the
	 * way a ring message can, and a repeated force halt still reaches
	 * CPUs the first one missed.
	 */
	u32 force_halt;
	struct mk_doorbell_dir db_to_child;
	struct mk_doorbell_dir db_to_parent;
	/* What the architecture's kernels tell each other, last as its size is theirs */
	struct mk_shared_arch arch;
};

struct mk_instance;

/*
 * Each kernel numbers the kernels it talks to its own way, so @from, the
 * kernel whose ring the message came in on, is what an answer goes to,
 * never an ID the sender wrote into the message.
 */
typedef void (*mk_ipi_callback_t)(struct mk_ipi_data *data, struct mk_instance *from,
				  void *ctx);

struct mk_ipi_handler {
	mk_ipi_callback_t callback;
	void *context;
	unsigned int ipi_type;       /* IPI type this handler is registered for */
	struct mk_ipi_handler *next;
};

/**
 * multikernel_register_handler - Register a callback for multikernel IPI
 * @callback: Function to call when IPI is received
 * @ctx: Context pointer passed to the callback
 * @ipi_type: IPI type this handler should process
 *
 * Returns pointer to handler on success, NULL on failure
 */
struct mk_ipi_handler *multikernel_register_handler(mk_ipi_callback_t callback, void *ctx, unsigned int ipi_type);

/**
 * multikernel_unregister_handler - Unregister a multikernel IPI callback
 * @handler: Handler pointer returned from multikernel_register_handler
 */
void multikernel_unregister_handler(struct mk_ipi_handler *handler);

/**
 * mk_ipi_send_by_id - Send data to another instance via IPI
 * @instance_id: Target multikernel instance ID
 * @data: Pointer to data to send
 * @data_size: Size of data
 * @type: User-defined type identifier
 *
 * This function queues the data on the ring to the target instance and
 * sends an IPI to its doorbell CPU. Looking the ID up takes a mutex, so
 * use mk_ipi_send() with interrupts off.
 *
 * Returns 0 on success, negative error code on failure
 */
int mk_ipi_send_by_id(int instance_id, void *data, size_t data_size, unsigned long type);

void generic_multikernel_interrupt(void);

/* Drain the message ring where the doorbell interrupt cannot be taken */
void mk_ipi_poll(void);
bool mk_ipi_in_drain(void);

struct mk_instance;
int mk_ipi_send(struct mk_instance *instance, void *data, size_t data_size,
		unsigned long type);

void mk_ipi_rx_add(struct mk_instance *instance);
void mk_ipi_rx_del(struct mk_instance *instance);

/*
 * Multikernel Messaging System
 */

/**
 * Message type definitions - organized by category
 */

/* Top-level message categories */
#define MK_MSG_IO           0x1000
#define MK_MSG_RESOURCE     0x2000
#define MK_MSG_SYSTEM       0x3000
#define MK_MSG_USER         0x4000
#define MK_MSG_NETWORK      0x5000
#define MK_MSG_PCI          0x6000

/*
 * MK_MSG_IO is the architecture's: how an instance has its host route
 * its interrupts depends on the interrupt controller, so the subtypes
 * and their payloads are defined by the architecture that uses them.
 */

/* Resource management subtypes */
#define MK_RES_CPU_ADD      (MK_MSG_RESOURCE + 1)
#define MK_RES_CPU_REMOVE   (MK_MSG_RESOURCE + 2)
#define MK_RES_MEM_ADD      (MK_MSG_RESOURCE + 3)
#define MK_RES_MEM_REMOVE   (MK_MSG_RESOURCE + 4)
#define MK_RES_QUERY        (MK_MSG_RESOURCE + 5)
#define MK_RES_DEVICE_ADD   (MK_MSG_RESOURCE + 6)
#define MK_RES_DEVICE_REMOVE (MK_MSG_RESOURCE + 7)
#define MK_RES_ACK          (MK_MSG_RESOURCE + 0x100)  /* Response/acknowledgment */

/* System management subtypes */
#define MK_SYS_SHUTDOWN     (MK_MSG_SYSTEM + 2)
#define MK_SYS_SHUTDOWN_ACK (MK_MSG_SYSTEM + 3)
#define MK_SYS_HALTED       (MK_MSG_SYSTEM + 4)  /* Voluntary halt notification */

/* Network/vsock subtypes */
#define MK_NET_VSOCK_PKT    (MK_MSG_NETWORK + 1)  /* vsock packet */
#define MK_NET_DATA_READY   (MK_MSG_NETWORK + 2)  /* Data available notification */

/* PCI config space of a lent function, served by the kernel that lent it */
#define MK_PCI_CFG_READ     (MK_MSG_PCI + 1)
#define MK_PCI_CFG_WRITE    (MK_MSG_PCI + 2)
#define MK_PCI_CFG_ACK      (MK_MSG_PCI + 3)  /* Answer to either */

/**
 * Core message structure
 */
struct mk_message {
	u32 msg_type;           /* Message type identifier */
	u32 msg_subtype;        /* Subtype for specific operations */
	u64 msg_id;             /* Optional message ID for correlation */
	u32 payload_len;        /* Length of payload data */
	u8 payload[];           /* Variable payload (up to remaining IPI buffer) */
};

/**
 * Payload structures for specific message types
 */

/* CPU resource operations */
struct mk_cpu_resource_payload {
	u64 cpu_id;             /* Physical CPU ID */
	u32 numa_node;          /* NUMA node (optional) */
	u32 flags;              /* Reserved */
	int sender_instance_id; /* Sender instance ID for ACK */
};

/* Memory resource operations */
struct mk_mem_resource_payload {
	u64 start_pfn;          /* Starting page frame number */
	u64 nr_pages;           /* Number of pages */
	u32 numa_node;          /* NUMA node */
	u32 mem_type;           /* MK_MEM_* */
	int sender_instance_id; /* Sender instance ID for ACK */
};

/* Memory types: onlined for the kernel's own use, or as movable without it */
#define MK_MEM_NORMAL           0x01

/*
 * A PCI bus as a root bus of another kernel: its windows as the cells of
 * a devicetree "ranges" property, the base of its 1MB ECAM window, and
 * whether its DMA is coherent.
 */
#define MK_PCI_BUS_MAX_WINDOWS	16
#define MK_PCI_BUS_COHERENT	BIT(0)
struct mk_pci_bus_desc {
	u64 ecam;               /* 0 if none */
	u32 flags;              /* MK_PCI_BUS_* */
	u32 nr_ranges;          /* Cells used in ranges */
	__be32 ranges[MK_PCI_BUS_MAX_WINDOWS * 7];
};

#define MK_PCI_LABEL_LEN 32

/* PCI device resource operations */
struct mk_device_resource_payload {
	u16 domain;             /* PCI domain */
	u8 bus;                 /* PCI bus */
	u8 devfn;               /* PCI device and function (combined) */
	u32 flags;              /* Device flags */
	char driver_override[64]; /* Target driver name for binding */
	int sender_instance_id; /* Sender instance ID for ACK */
	/* Device add to a running instance, which may lack the function and its bus */
	u16 vendor;
	u16 device;
	u64 iommu;		/* Its IOMMU unit, from mk_arch_pci_iommu() */
	struct mk_pci_bus_desc bus_desc;
	char label[MK_PCI_LABEL_LEN];	/* Its name where it was pooled, "" if none */
};

/* Device flags */
#define MK_DEVICE_BIND_VFIO     0x01  /* Bind to VFIO driver */
#define MK_DEVICE_BIND_STUB     0x02  /* Bind to pci-stub driver */

/* Resource operation response/ACK */
struct mk_resource_ack {
	u32 operation;          /* Original operation (MK_RES_CPU_ADD, etc.) */
	u32 result;             /* Result code: 0 = success, negative = error */
	u64 resource_id;        /* Physical CPU ID, memory PFN, etc. */
};

/* PCI config space access, request and answer */
struct mk_pci_cfg_payload {
	u64 seq;                /* From mk_request_seq(), echoed in the answer */
	int sender_instance_id;
	u16 domain;
	u8 bus;
	u8 devfn;
	u16 where;              /* Offset in config space */
	u8 size;                /* 1, 2 or 4 bytes */
	u32 val;                /* Value written, or read in the answer */
	int result;             /* Answer: PCIBIOS_* */
};

/* Shutdown request payload */
struct mk_shutdown_payload {
	u32 flags;
	int sender_instance_id;
};

#define MK_SHUTDOWN_GRACEFUL  0x01

/**
 * Message handler callback type
 */
typedef void (*mk_msg_handler_t)(struct mk_instance *from, u32 msg_type, u32 subtype,
				 void *payload, u32 payload_len, void *ctx);

/* Opaque type for pending message tracking */
struct mk_pending_msg;

/**
 * Message API functions
 */

/**
 * mk_send_message - Send a message to another CPU
 * @instance_id: Target multikernel instance ID
 * @msg_type: Message type identifier
 * @subtype: Message subtype
 * @payload: Pointer to payload data (can be NULL)
 * @payload_len: Length of payload data
 *
 * Returns 0 on success, negative error code on failure
 */
int mk_send_message(int instance_id, u32 msg_type, u32 subtype,
		    void *payload, u32 payload_len);

/*
 * The same for a caller that holds a reference to @instance. Looking an
 * instance up by ID sleeps; this does not, so it is the one to use with
 * interrupts off.
 */
struct mk_instance;
int mk_send_message_to(struct mk_instance *instance, u32 msg_type, u32 subtype,
		       void *payload, u32 payload_len);

/*
 * A request that waits for its answer by polling the ring, so it works
 * with interrupts off. The caller puts @seq, from mk_request_seq(), in
 * its payload; the handler of the answer gives it back to
 * mk_request_answer(), which copies the answer in and ends the wait.
 */
u64 mk_request_seq(void);
int mk_request_sync(struct mk_instance *to, u32 msg_type, u32 subtype, u64 seq,
		    void *payload, u32 payload_len, void *answer, u32 answer_len);
void mk_request_answer(u64 seq, const void *answer, u32 answer_len);

/**
 * mk_register_msg_handler - Register handler for specific message type
 * @msg_type: Message type to handle
 * @handler: Handler function
 * @ctx: Context pointer passed to handler
 *
 * Returns 0 on success, negative error code on failure
 */
int mk_register_msg_handler(u32 msg_type, mk_msg_handler_t handler, void *ctx);

/**
 * mk_unregister_msg_handler - Unregister message handler
 * @msg_type: Message type to unregister
 * @handler: Handler function to remove
 *
 * Returns 0 on success, negative error code on failure
 */
int mk_unregister_msg_handler(u32 msg_type, mk_msg_handler_t handler);

/* Pending message tracking for request-response pattern */
struct mk_pending_msg *mk_msg_pending_add(u32 msg_type, u32 operation, u64 resource_id);
bool mk_msg_pending_complete(u32 msg_type, u32 operation, u64 resource_id, int result);
int mk_msg_pending_wait(struct mk_pending_msg *pending, unsigned long timeout_ms);
int mk_msg_pending_wait_interruptible(struct mk_pending_msg *pending,
				      unsigned long timeout_ms);

/* CPU resource management - these wait for operation to complete */
int mk_send_cpu_add(int instance_id, mk_phys_cpu_t cpu_id, u32 numa_node, u32 flags);
int mk_send_cpu_remove(int instance_id, mk_phys_cpu_t cpu_id);

/* Memory resource management */
int mk_send_mem_add(int instance_id, u64 start_pfn, u64 nr_pages,
		    u32 numa_node, u32 mem_type);
int mk_send_mem_remove(int instance_id, u64 start_pfn, u64 nr_pages);

/* PCI device resource management */
int mk_send_device_add(int instance_id, u16 domain, u8 bus, u8 devfn,
		       const char *driver_override, u32 flags);
int mk_send_device_remove(int instance_id, u16 domain, u8 bus, u8 devfn);

/* Messaging system functions */
int __init mk_messaging_init(void);
void mk_messaging_cleanup(void);

/**
 * struct mk_pool_chunk - one physically contiguous piece of the memory pool
 * @list: link in the global chunk list
 * @pages: head page of the contiguous allocation backing the chunk
 * @nr_pages: number of pages in @pages
 * @node: NUMA node the chunk was allocated on
 * @res: /proc/iomem resource, parent of every instance region carved out of it
 */
struct mk_pool_chunk {
	struct list_head list;
	int node;
	bool movable;			/* taken from ZONE_MOVABLE */
	struct resource res;
};

/*
 * The resource pool a kernel manages: what it can assign to child
 * instances. Holds the assignable CPUs and the donated memory; the
 * park area joins it next. Managing a pool is a role, not an
 * identity: any kernel given a baseline becomes a parent, which is
 * what allows spawn kernels to spawn in turn.
 */
struct mk_pool {
	struct mk_cpu_set *cpus;	/* Parked CPUs free to assign */
	struct list_head chunks;	/* Donated memory (struct mk_pool_chunk) */
	struct gen_pool *node_pools[MAX_NUMNODES];
	struct mutex mem_lock;		/* Protects chunks and node_pools */
};

/* The pool this kernel manages; NULL until a baseline creates it */
extern struct mk_pool *mk_pool;

/*
 * The park world's one lock: arch setup, teardown and growth mapping,
 * and every CPU start and park confirmation. Spawn, hotplug repark,
 * parked-confirmation and pool reshaping run from different syscall
 * paths with no common lock, and a CPU start must never overlap the
 * teardown of the park area it starts from. This kernel's, not the
 * pool's: a backup confirms its host's CPUs parked before it has a
 * pool. Nests outside mk_pool->mem_lock: park setup allocates pool
 * memory while holding it.
 */
extern struct mutex mk_park_lock;

int mk_pool_mem_grow(size_t size, int node, phys_addr_t *out_base);
int mk_pool_mem_claim(phys_addr_t start, size_t size, int node);
int mk_pool_mem_shrink(phys_addr_t start, size_t size);
int mk_pool_map(phys_addr_t start, size_t size);
void mk_pool_unmap(phys_addr_t start, size_t size);
extern phys_addr_t multikernel_alloc(size_t size, int node);
extern void multikernel_free(phys_addr_t addr, size_t size);
struct resource *mk_pool_chunk_resource(phys_addr_t addr);
size_t mk_pool_total_bytes(void);
size_t mk_pool_avail_bytes(void);
bool mk_pool_empty(void);
int mk_pool_for_each_chunk(int (*fn)(struct mk_pool_chunk *, void *), void *data);
bool mk_pool_cpus_returned(void);

/* Per-instance memory pool management */
extern void *multikernel_create_instance_pool(int instance_id, size_t pool_size,
					      int min_alloc_order, int node);
extern void multikernel_destroy_instance_pool(void *pool_handle);
extern phys_addr_t multikernel_instance_alloc(void *pool_handle, size_t size, size_t align,
					      phys_addr_t min, phys_addr_t max);
extern void multikernel_instance_free(void *pool_handle, phys_addr_t addr, size_t size);

/**
 * Multikernel Instance States
 */
enum mk_instance_state {
	MK_STATE_EMPTY = 0,     /* Instance directory exists but no DTB */
	MK_STATE_READY,         /* DTB loaded, resources reserved */
	MK_STATE_LOADED,        /* Kernel loaded, ready to start */
	MK_STATE_ACTIVE,        /* Kernel running */
	MK_STATE_FAILED,        /* Error occurred */
	MK_STATE_FENCED,        /* The host, its CPUs parked by this kernel */
};

/**
 * The self instance: the record describing this running kernel.
 * In the host kernel its id is 0; in a spawn kernel it is the
 * spawned instance's id (1, 2, etc.) until it fences its host and
 * takes 0.
 */
extern struct mk_instance *mk_self;

/**
 * The host instance: this spawn's record of the kernel that spawned
 * it, or NULL in the host itself. "Is this the host" is a pointer
 * test against it. Once fenced, the host is out of the instance
 * namespace, and the record only tracks its parked CPUs.
 */
extern struct mk_instance *host_instance;

/**
 * Memory region wrapper
 *
 * This wraps a struct resource with gen_pool_chunk for memory pool management.
 * Used by instance management to track both resource hierarchy and pool chunks.
 */
struct mk_memory_region {
	struct resource res;            /* The actual resource, one instance pool chunk */
	struct list_head list;          /* List entry for management */
};

/**
 * PCI device specification
 *
 * Represents a single PCI device that should be accessible to an instance.
 * Format: vendor:device@domain:bus:slot.func
 */
/*
 * A PCI host bridge as the instance device tree describes it: the
 * kernel that spawned this one knows the platform topology exactly and
 * writes down each root bus an assigned device sits under, so a spawn
 * kernel creates its root buses instead of probing for them. Window
 * flags use the devicetree PCI encoding: bits 25:24 are the space
 * (1 IO, 2 MEM32, 3 MEM64) and bit 30 marks prefetchable.
 */
struct mk_pci_device {
	char label[MK_PCI_LABEL_LEN];	/* Name it had where it was pooled, "" if none */
	u16 vendor;        /* PCI vendor ID */
	u16 device;        /* PCI device ID */
	u16 domain;        /* PCI domain number */
	u8 bus;            /* PCI bus number */
	u8 slot;           /* PCI slot number */
	u8 func;           /* PCI function number */
	struct list_head list;  /* Link to device list */
};

/**
 * Platform device specification
 *
 * Represents a single platform/ACPI device that should be accessible to an instance.
 * Platform devices are identified by ACPI HID (Hardware ID) or device name.
 *
 * Examples:
 *   - i8042 keyboard controller: hid="PNP0303" or name="i8042"
 *   - Serial port: hid="PNP0501"
 *   - RTC: hid="PNP0B00"
 */
#define MK_PLATFORM_DEVICE_ID_LEN 16
#define MK_PLATFORM_DEVICE_NAME_LEN 32
struct mk_platform_device {
	char hid[MK_PLATFORM_DEVICE_ID_LEN];      /* ACPI Hardware ID (e.g., "PNP0303") */
	char name[MK_PLATFORM_DEVICE_NAME_LEN];   /* Platform device name (e.g., "i8042") */
	struct list_head list;                     /* Link to device list */
};

#define MK_VIRTIO_DEV_NAME_LEN 16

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
 * Complete multikernel device tree configuration
 *
 * This structure handles memory size requirements and CPU assignment
 * parsed from device tree blobs.
 */
struct mk_dt_config {
	/* Version for compatibility checking */
	u32 version;

	/* Memory requirements */
	size_t memory_size;              /* Total memory size required */

	/* CPU resources */
	struct mk_cpu_set *cpus;         /* Set of physical CPU IDs */

	/* NUMA node the instance memory comes from, NUMA_NO_NODE if any */
	int numa_node;

	/* PCI device resources */
	struct list_head pci_devices;    /* List of struct mk_pci_device */
	int pci_device_count;            /* Number of PCI devices */
	bool pci_devices_valid;          /* Whether PCI device list is valid */

	/* Platform device resources */
	struct list_head platform_devices;   /* List of struct mk_platform_device */
	int platform_device_count;           /* Number of platform devices */
	bool platform_devices_valid;         /* Whether platform device list is valid */

	struct list_head virtio_devices;     /* List of struct mk_virtio_dev */
	int virtio_device_count;

	/* Extensibility: Reserved fields for future use */
	u32 reserved[6];                 /* Reduced due to added fields */
};

/**
 * Multikernel Instance Structure
 *
 * Each instance represents a potential or active multikernel with
 * its own resource allocation and state management.
 */
struct mk_instance {
	int id;                         /* Kernel-assigned instance ID */
	char *name;                     /* User-provided instance name */
	enum mk_instance_state state;   /* Current state */

	/* Resource management - list of reserved memory regions */
	struct list_head memory_regions;  /* List of struct mk_memory_region */
	int region_count;                  /* Number of memory regions */
	/* Memory pool for this instance */
	void *instance_pool;            /* Handle for instance-specific memory pool */
	size_t pool_size;               /* Size of the instance pool */
	/* Allocations from instance_pool against chunks leaving it */
	struct mutex pool_lock;

	/* CPU resources */
	struct mk_cpu_set *cpus;         /* Set of assigned physical CPU IDs */

	/* PCI device resources */
	struct list_head pci_devices;    /* List of struct mk_pci_device */
	int pci_device_count;            /* Number of PCI devices */
	bool pci_devices_valid;          /* Whether PCI device list is valid */

	/* Platform device resources */
	struct list_head platform_devices;   /* List of struct mk_platform_device */
	int platform_device_count;           /* Number of platform devices */
	bool platform_devices_valid;         /* Whether platform device list is valid */

	struct list_head virtio_devices;     /* struct mk_virtio_dev, served by the host */
	int virtio_device_count;
	void *virtio_table;                  /* struct mk_virtio_table in the control block */
	struct mk_virtio_host *virtio_host;  /* device model state, host side */

	/*
	 * IPI communication buffer. ipi_data is set only while the ring can
	 * be addressed: always for this kernel's own records, and on the host
	 * while an image is loaded for the instance. A child has a ring,
	 * allocated as it is created, only if its chosen node asked for one.
	 */
	struct mk_shared_data *ipi_data; /* IPI shared memory buffer (virtual address) */
	phys_addr_t ipi_phys;           /* IPI buffer physical address */
	u32 ipi_pages;                  /* IPI buffer size in pages */
	struct list_head ipi_rx_node;   /* On the parent's drain list while running */
	struct mk_doorbell_rx *doorbell; /* Lines this kernel takes from the instance */
	/*
	 * Host side only: the page the instance's boot tree is written to at
	 * each exec. It and the IPI ring are allocated on the first load and
	 * freed with the instance; a zero here means the host owns neither.
	 */
	phys_addr_t manifest_phys;
	/*
	 * Doorbell CPU for the instance's inbox. MK_PHYS_CPU_INVALID means
	 * derive it from the instance's first owned CPU (its boot CPU);
	 * a record whose owned set is unknown (the parent's) sets it
	 * explicitly so routing never masquerades as ownership in @cpus.
	 */
	mk_phys_cpu_t ipi_target;
	/* A request to it went unanswered, so nothing more is sent to it */
	bool silent;

	/* Kexec integration */
	/*
	 * Serializes load, unload and start of this instance, and so
	 * protects @kimage and @cmdline. Not the kexec lock: that one is for
	 * the image that replaces this kernel, and it fails instead of
	 * waiting, which would let no two instances be set up at once.
	 */
	struct mutex image_lock;
	struct kimage *kimage;          /* Associated kimage object */
	/*
	 * The command line its current or last run was started with, when
	 * the start brought one to replace the image's. NULL when the run
	 * booted with the image's own.
	 */
	char *cmdline;
	unsigned long cmdline_len;  /* With the terminating NUL */

	/* Arch spawn state, reused across re-spawns, freed on pool destroy */
	struct mk_instance_arch arch;

	/*
	 * Control block: host-owned boot structures the spawn kernel must
	 * never allocate over. Carved from one contiguous range so the spawn
	 * kernel can reserve it from its allocator with a single entry.
	 */
	void *ctrl_va;
	phys_addr_t ctrl_phys;
	size_t ctrl_used;

	/*
	 * CPUs handed to this instance's kernel and not yet seen parked
	 * again. They must be confirmed parked before the image is rewritten
	 * and they pin the pool until they are. Membership is per CPU
	 * because it changes one CPU at a time: hotplug moves CPUs in and out
	 * while the instance runs, and a stopped instance can gain CPUs that
	 * still sit in the host pool.
	 */
	struct mk_cpu_set *cpus_started;

	/*
	 * The host tree user space handed over in the instance-create
	 * overlay's chosen node: the machine's CPUs, RAM and PCI devices as
	 * the loader sees them, kept as a small device tree whose root is
	 * the multikernel,host-tree node. Emitted under the spawn's boot
	 * /chosen; the spawn enumerates its possible CPUs from its cpus
	 * property, and a backup's user space reads the rest after fencing
	 * the host. NULL when not given.
	 */
	void *host_tree;
	size_t host_tree_len;
	bool dumps_host;		/* its host tree carries a vmcore node */
	bool may_fence;			/* its run was started to fence this kernel */
	/* A simple-framebuffer node from that chosen node, or NULL */
	void *framebuffer;

	/* Sysfs representation */
	struct kernfs_node *kn;            /* Kernfs node for this instance */

	/* List management */
	struct list_head list;          /* Link to global instance list */

	/* Reference counting */
	struct kref refcount;           /* Reference count for cleanup */
};

/**
 * Device Tree Parsing Functions
 */

/**
 * mk_dt_parse() - Parse multikernel device tree blob
 * @dtb_data: Device tree blob data
 * @dtb_size: Size of DTB data
 * @config: Output configuration structure
 *
 * Parses a device tree blob and extracts multikernel-specific
 * memory region properties. Supports multiple memory regions
 * specified as:
 * - linux,multikernel-memory = <start1 size1 start2 size2 ...>;
 *
 * Each memory region becomes a struct resource that will be
 * inserted as a child of the pool chunk that holds it.
 *
 * Returns 0 on success, negative error code on failure.
 */
int mk_dt_parse(const void *dtb_data, size_t dtb_size,
		struct mk_dt_config *config);

/**
 * mk_dt_config_init() - Initialize a device tree configuration
 * @config: Configuration structure to initialize
 *
 * Initializes all fields to safe defaults.
 */
void mk_dt_config_init(struct mk_dt_config *config);

/**
 * mk_dt_config_free() - Free device tree configuration resources
 * @config: Configuration to free
 *
 * Frees any dynamically allocated resources in the configuration.
 */
void mk_dt_config_free(struct mk_dt_config *config);

/**
 * Sysfs Interface Functions
 */

/**
 * mk_kernfs_init() - Initialize multikernel kernfs interface
 *
 * Creates /sys/kernel/multikernel/ directory and sets up
 * the kernfs infrastructure for multikernel instances.
 *
 * Returns 0 on success, negative error code on failure.
 */
int mk_kernfs_init(void);

/**
 * mk_instance_find_by_name() - Find an existing instance by name
 * @name: Instance name to find
 *
 * Returns pointer to mk_instance if found, NULL otherwise.
 * Caller must hold appropriate locks.
 */
struct mk_instance *mk_instance_find_by_name(const char *name);

/**
 * mk_instance_get() - Increment reference count
 * @instance: Instance to reference
 *
 * Returns the instance pointer for convenience.
 */
struct mk_instance *mk_instance_get(struct mk_instance *instance);
int mk_instance_alloc_manifest(struct mk_instance *instance);

/**
 * mk_halt_to_pool() - Halt this spawn kernel, returning its CPUs to the pool
 *
 * Notifies the host and parks every CPU in the pool wait loop, keeping
 * the instance re-spawnable. Never returns.
 */
void __noreturn mk_halt_to_pool(void);

/**
 * mk_instance_reserve_resources() - Reserve CPU and memory resources for instance
 * @instance: Instance to reserve resources for
 * @config: Device tree configuration with memory size and CPU assignment
 *
 * Allocates the specified memory size from the multikernel pool, creates
 * memory regions, and copies CPU assignment.
 *
 * Returns 0 on success, negative error code on failure.
 */
int mk_instance_reserve_resources(struct mk_instance *instance,
				  const struct mk_dt_config *config);

/**
 * mk_instance_free_memory() - Free all reserved memory regions
 * @instance: Instance to free memory for
 *
 * Returns all reserved memory regions back to the multikernel pool
 * and removes them from the resource hierarchy.
 */
void mk_instance_free_memory(struct mk_instance *instance);


int mk_instance_transfer_cpus(struct mk_instance *instance,
			       const struct mk_cpu_set *cpus);
int mk_instance_return_cpus(struct mk_instance *instance,
			     const struct mk_cpu_set *cpus);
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
int mk_instance_add_pci_device(struct mk_instance *instance,
			       u16 domain, u8 bus, u8 devfn);
int mk_instance_remove_pci_device(struct mk_instance *instance,
				  u16 domain, u8 bus, u8 devfn);

void *mk_instance_mem_alloc(struct mk_instance *instance, size_t size, size_t align);
void mk_instance_mem_free(struct mk_instance *instance, void *virt_addr, size_t size);

/**
 * String conversion helpers
 */
const char *mk_state_to_string(enum mk_instance_state state);

/**
 * Kexec Integration Functions
 *
 * These functions bridge the gap between the sysfs instance management
 * and the kexec multikernel system.
 */

struct kimage;
int mk_instance_start(struct mk_instance *instance, struct kimage *image);

/*
 * The declarations below are referenced from always-built code (kexec,
 * PCI and platform device probing, SMP setup), so they carry stubs for
 * the CONFIG_MULTIKERNEL=n build.
 */
struct kimage;
struct notifier_block;
struct pci_bus;
struct pci_dev;

#ifdef CONFIG_MULTIKERNEL
bool multikernel_allow_emergency_restart(void);
bool mk_instance_alive(struct mk_instance *instance);
int mk_instance_halt(struct mk_instance *instance, unsigned int timeout_ms);
int mk_instance_force_halt(struct mk_instance *instance);
int mk_fence_host(struct mk_instance *host);
bool mk_has_pending_shutdown(void);
bool mk_force_halt_armed(void);
bool mk_crash_notes_wanted(void);

/* Instance lookup and reference counting */
struct mk_instance *mk_instance_find(int mk_id);
void mk_instance_put(struct mk_instance *instance);
void mk_instance_set_state(struct mk_instance *instance,
			   enum mk_instance_state state);

/*
 * Stop notifiers run in process context once an instance is no longer
 * running, however it stopped, with the instance as their data.
 */
int mk_register_stop_notifier(struct notifier_block *nb);
int mk_unregister_stop_notifier(struct notifier_block *nb);

/* The PCI root buses of a spawn kernel's tree */
#define MK_PCI_HOST_BRIDGE	"multikernel,pci-host-bridge"

/* The ECAM windows of this kernel's buses, for a spawn's tree */
struct resource;
u64 mk_pci_ecam_window(const struct resource *res, u64 first,
		       unsigned int busnr);

/* PCI buses of a spawn kernel, config space reached through its host */
#if defined(CONFIG_PCI) && defined(CONFIG_OF)
int mk_pcifront_init(void);
int mk_pcifront_config(unsigned int domain, unsigned int bus,
		       unsigned int devfn, int where, int size, u32 *val,
		       bool write);
void mk_pcifront_host_fenced(void);
int mk_pcifront_add_function(u16 domain, u8 bus, u8 devfn, u16 vendor,
			     u16 device, u64 iommu, const char *label,
			     const struct mk_pci_bus_desc *desc);
int mk_pcifront_adopt_function(u16 domain, u8 bus, u8 devfn);
#else
static inline int mk_pcifront_init(void)
{
	return 0;
}
static inline int mk_pcifront_config(unsigned int domain, unsigned int bus,
				     unsigned int devfn, int where, int size,
				     u32 *val, bool write)
{
	return -ENODEV;
}
static inline int mk_pcifront_add_function(u16 domain, u8 bus, u8 devfn,
					   u16 vendor, u16 device, u64 iommu,
					   const char *label,
					   const struct mk_pci_bus_desc *desc)
{
	return -ENODEV;
}
static inline int mk_pcifront_adopt_function(u16 domain, u8 bus, u8 devfn)
{
	return -ENODEV;
}
static inline void mk_pcifront_host_fenced(void)
{
}
#endif

bool mk_host_fenced(void);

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

/* Kimage-based access to the instance memory pool */
void *mk_kimage_alloc(struct kimage *image, size_t size, size_t align,
		      phys_addr_t min, phys_addr_t max);
void mk_kimage_free(struct kimage *image, void *virt_addr, size_t size);

/* Device probe filtering against the instance's allowlist */
bool mk_pci_should_probe(struct pci_bus *bus, int devfn);
bool mk_platform_device_allowed(const char *name, const char *hid);

/* Early CPU registration from the manifest (spawn kernels) */
void mk_register_cpus_from_manifest(void);

/* Accept the manifest handed over at boot (spawn kernels) */
void mk_manifest_populate(phys_addr_t fdt_phys, u64 fdt_len);

/* True in a kernel another kernel spawned, i.e. one that booted with a manifest */
bool mk_spawned(void);

/* Build the manifest for a spawn (host, kexec path) */
int mk_manifest_finalize(struct kimage *image);

/* Memory a device keeps using after this kernel is gone; no spawn may reuse it */
int mk_preserve_range(phys_addr_t base, u64 size);
bool mk_range_preserved(phys_addr_t base, u64 size);
#else
static inline bool multikernel_allow_emergency_restart(void)
{
	return true;
}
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
static inline bool mk_pci_should_probe(struct pci_bus *bus, int devfn)
{
	return true;
}
static inline bool mk_platform_device_allowed(const char *name, const char *hid)
{
	return true;
}
static inline int mk_preserve_range(phys_addr_t base, u64 size)
{
	return 0;
}
static inline bool mk_range_preserved(phys_addr_t base, u64 size)
{
	return false;
}
static inline void mk_register_cpus_from_manifest(void)
{
}
static inline void mk_manifest_populate(phys_addr_t fdt_phys, u64 fdt_len)
{
}
static inline bool mk_spawned(void)
{
	return false;
}
#endif

/**
 * Version and Compatibility
 */
#define MK_DT_CONFIG_VERSION_1  1
#define MK_DT_CONFIG_CURRENT    MK_DT_CONFIG_VERSION_1
#define MK_FDT_COMPATIBLE "multikernel-v1"

/**
 * Property Names
 */
#define MK_DT_RESOURCE_MEMORY   "memory-bytes"
#define MK_DT_RESOURCE_CPUS     "cpus"
#define MK_DT_RESOURCE_DEVICES  "devices"
#define MK_DT_RESOURCE_NUMA     "numa-nodes"
#define MK_DT_IPI_BUFFER        "multikernel,ipi-buffer"
/* What the host allows a run, in the /chosen it boots with: MK_BOOT_* */
#define MK_DT_FLAGS             "multikernel,flags"
#define MK_BOOT_MAY_FENCE       BIT(0)	/* KEXEC_MK_START_MAY_FENCE */

/**
 * Manifest Integration Functions
 *
 * These functions build the instance device tree into the manifest on
 * the host side, and restore an instance from it on the spawn side.
 */



/**
 * mk_instance_restore_from_manifest() - Restore this instance from the manifest
 *
 * Called during multikernel initialization to restore DTBs that were
 * placed in the manifest by the host kernel.
 *
 * Returns: 0 on success, negative error code on failure
 */
int __init mk_instance_restore_from_manifest(void);

/*
 * mk_register_cpus_from_manifest() registers CPUs from the manifest during SMP
 * configuration, before topology_init_possible_cpus(); it is declared
 * above with the CONFIG_MULTIKERNEL stubs.
 */

/**
 * PCI Device Enforcement Functions
 */

/**
 * mk_pci_should_probe() - Check if PCI probing should occur at a location
 * @bus: PCI bus
 * @devfn: PCI device/function number
 *
 * Called BEFORE any PCI config space reads to determine if probing
 * should proceed. This prevents config space accesses to devices
 * that are not in the whitelist, avoiding hardware conflicts on bare metal.
 *
 * Returns: true if probing should proceed, false to skip entirely
 *
 * Declared above with the CONFIG_MULTIKERNEL stubs.
 */

/**
 * mk_platform_device_allowed() - Check if a platform device is allowed by DTB allowlist
 * @name: Platform device name (e.g., "i8042", "serial8250")
 * @hid: ACPI Hardware ID if available (e.g., "PNP0303"), can be NULL
 *
 * Checks if the specified platform device is allowed according to the DTB
 * configuration in the self instance. If no self instance exists or no
 * platform device restrictions are configured, all devices are allowed.
 *
 * The check matches against either the device name or ACPI HID for portability.
 *
 * Returns: true if device is allowed, false otherwise
 *
 * Declared above with the CONFIG_MULTIKERNEL stubs.
 */

/*
 * A doorbell is a set of pending bits in shared memory plus the bare
 * multikernel IPI. Every registered scan runs from the IPI handler, in
 * hardirq context, whenever the doorbell CPU is rung.
 */
struct mk_doorbell {
	struct list_head list;
	void (*scan)(struct mk_doorbell *db);
};

void mk_doorbell_register(struct mk_doorbell *db);
void mk_doorbell_unregister(struct mk_doorbell *db);
void mk_doorbell_scan_all(void);

struct irq_affinity_desc;

void mk_doorbell_ring(struct mk_instance *peer, unsigned int line);
unsigned int mk_doorbell_irq(struct mk_instance *peer, unsigned int line,
			     const struct irq_affinity_desc *affinity);

/*
 * A pending word of the virtio device table. The table is little endian,
 * and so is every kernel that shares one, MULTIKERNEL depends on it:
 * a 64-bit word of the table is a bitmap as it stands.
 */
static inline void mk_virtio_set_pending(u64 *word, unsigned int bit)
{
	set_bit(bit, (unsigned long *)word);
}

/* Host-served virtio devices: table in the control block, boot tree nodes */
int mk_virtio_table_alloc(struct mk_instance *instance);
void mk_virtio_table_reset(struct mk_instance *instance);
int mk_virtio_emit_nodes(struct mk_instance *instance, void *fdt);
void mk_virtio_devices_free(struct mk_instance *instance);

/*
 * Host-side device model. A backend module serves one virtio device id
 * for every instance entry that names it. bind runs when the entry
 * exists, start when the driver reached DRIVER_OK with its queues
 * enabled, stop on reset, exec, or teardown, kick from hardirq for a
 * queue the driver rang, config_written after the driver changed config
 * space and before it reads it again. The device model writes @features
 * into the entry before bind; bind fills the config space.
 */
struct mk_virtio_hdev;
struct mk_virtio_host;

struct mk_virtio_backend {
	u32 device_id;
	const char *name;
	u64 features;
	int (*bind)(struct mk_virtio_hdev *hdev);
	void (*unbind)(struct mk_virtio_hdev *hdev);
	int (*start)(struct mk_virtio_hdev *hdev);
	void (*stop_prepare)(struct mk_virtio_hdev *hdev);
	void (*stop)(struct mk_virtio_hdev *hdev);
	void (*kick)(struct mk_virtio_hdev *hdev, unsigned int queue);
	void (*config_written)(struct mk_virtio_hdev *hdev);
	struct list_head list;
};

struct mk_virtio_hdev {
	struct mk_instance *instance;
	struct mk_virtio_entry *entry;
	unsigned int index;
	unsigned int line;	/* first doorbell line of the device's block */
	char name[MK_VIRTIO_DEV_NAME_LEN];
	const struct mk_virtio_backend *backend;
	void *priv;
	bool started;
};

int mk_virtio_register_backend(struct mk_virtio_backend *backend);
void mk_virtio_unregister_backend(struct mk_virtio_backend *backend);
void mk_virtio_hdev_call(struct mk_virtio_hdev *hdev, unsigned int queue);
void mk_virtio_hdev_config_call(struct mk_virtio_hdev *hdev);
int mk_virtio_claim(struct mk_instance *instance, const char *name,
		    const struct mk_virtio_backend *backend, void *priv);
void mk_virtio_unclaim(const struct mk_virtio_backend *backend, void *priv);

void *mk_instance_ctrl_alloc(struct mk_instance *instance, size_t size,
			     size_t align);

/**
 * Architecture interface
 *
 * What an architecture that selects ARCH_SUPPORTS_MULTIKERNEL provides.
 * Everything named mk_arch_*() or arch_*() is the architecture's, and
 * nothing else is.
 *
 * Through <asm/multikernel.h>:
 *
 *  - arch_cpu_physical_id() / arch_cpu_from_physical_id(): translate
 *    between logical CPU numbers and the physical CPU IDs (APIC ID,
 *    MPIDR, hartid) that name CPUs across kernel instances. The second
 *    returns a negative error code for a CPU this kernel has no number
 *    for.
 *  - MK_CTRL_BLOCK_SIZE: size of the per-instance control block that
 *    holds the arch's boot structures (spawn context, trampolines, page
 *    tables), carved from instance memory and reserved from the spawn
 *    kernel's allocator.
 *  - struct mk_instance_arch: the arch's per-instance spawn state
 *    (boot context, trampolines), opaque to the core.
 *  - struct mk_shared_arch: what the arch's kernels tell each other in
 *    the area their message rings live in, opaque to the core.
 *
 * An architecture whose firmware holds parked CPUs and whose kernels boot
 * from a device tree also sets MULTIKERNEL_FW_PARK, and gets the common
 * part of both from <linux/multikernel_fw_park.h>.
 */
struct kimage;
struct pci_bus;
struct pci_dev;
struct pci_host_bridge;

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
 * on x86, SDEI or pseudo-NMI on arm64, SSE on riscv). It may fail to
 * reach a CPU where the architecture has nothing that gets through;
 * mk_arch_confirm_parked() tells, and a graceful shutdown works without.
 */
void mk_arch_force_stop_cpu(struct mk_instance *instance, mk_phys_cpu_t phys_cpu);

/*
 * Build the boot state for @instance from the loaded @image and start
 * its boot CPU, the first CPU it owns, which is parked. Called with
 * mk_park_lock held. The arch keeps its spawn resources in the instance
 * so a re-spawn can reuse them; mk_arch_release_instance() frees them
 * when the instance's memory is torn down, once every CPU the instance
 * started is parked again.
 */
int mk_arch_spawn_instance(struct kimage *image, struct mk_instance *instance);
void mk_arch_release_instance(struct mk_instance *instance);

/* 0 once a CPU has parked, whichever kernel it ran */
int mk_arch_confirm_parked(mk_phys_cpu_t phys_cpu);

/*
 * Map part of the pool, which is hot-removed from this kernel, back at
 * its direct-map address, and unmap it again. See mk_pool_map().
 */
int mk_arch_pool_map(phys_addr_t start, size_t size);
void mk_arch_pool_unmap(phys_addr_t start, size_t size);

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
 * Stop one CPU of a host being fenced and see it parked. The default
 * is mk_arch_force_stop_cpu() and mk_arch_confirm_parked().
 */
int mk_arch_fence_cpu(struct mk_instance *instance, mk_phys_cpu_t phys_cpu);

/* The arch's part in becoming the root of the machine, its host fenced */
void mk_arch_promote(void);

/* An instance is being destroyed */
void mk_arch_instance_destroy(struct mk_instance *instance);

/* Arch properties of a spawn's /chosen; returns a libfdt error code */
int mk_arch_manifest_chosen(void *fdt, struct mk_instance *instance);

/* Take over an IOMMU unit of this kernel's fenced host, by its register base */
int mk_arch_iommu_claim(u64 base);

/* Called as a lease is granted; devres actions on @pdev end with the lease */
int mk_arch_lease_grant(struct mk_instance *instance, struct pci_dev *pdev);

/* Where a device writes MSIs for a CPU, or 0 if they reach it some other way */
phys_addr_t mk_arch_cpu_msi_doorbell(mk_phys_cpu_t phys_cpu);

/*
 * The physical address of the 1MB ECAM window of a bus that firmware
 * other than a device tree describes, or 0 if none
 */
u64 mk_arch_pci_bus_ecam(struct pci_bus *bus);

/* The register base of the IOMMU unit a function sits behind, or 0 if none */
u64 mk_arch_pci_iommu(struct pci_dev *pdev);

/*
 * Arch part of setting up a root bus of a spawn kernel, its bridge not
 * yet registered. An architecture whose PCI code expects its own sysdata
 * on a root bus provides it here, and one whose MSIs leave through a
 * domain of its own ties the bridge to it.
 */
int mk_arch_pcifront_prepare(struct pci_host_bridge *bridge, int domain);

/*
 * With ARCH_HAS_MK_HOST_PARK: the pool park area
 *
 * On architectures that park pool CPUs in software, the park loop and
 * its page tables live in pool memory and pin the chunks they occupy.
 * Architectures whose firmware holds parked CPUs have no such area and
 * use the stubs.
 */
#ifdef CONFIG_ARCH_HAS_MK_HOST_PARK
int mk_arch_pool_park_setup(void);
int mk_arch_pool_chunk_added(phys_addr_t start, size_t size);
bool mk_arch_pool_park_uses(phys_addr_t start, size_t size);
int mk_arch_pool_park_teardown(void);
/* The memory parked CPUs run on, as base,size pairs */
int mk_arch_pool_park_regions(u64 *pairs, int max);
#else
static inline int mk_arch_pool_park_setup(void)
{
	return 0;
}

static inline int mk_arch_pool_chunk_added(phys_addr_t start, size_t size)
{
	return 0;
}

static inline bool mk_arch_pool_park_uses(phys_addr_t start, size_t size)
{
	return false;
}

static inline int mk_arch_pool_park_teardown(void)
{
	return 0;
}

static inline int mk_arch_pool_park_regions(u64 *pairs, int max)
{
	return 0;
}
#endif

/*
 * Wait until every CPU an instance owns is parked. Its kernel image may
 * only be overwritten once this succeeds: a CPU still executing that
 * image when it is rewritten takes the machine down with it.
 */
int mk_instance_confirm_parked(struct mk_instance *instance);

#endif /* _LINUX_MULTIKERNEL_H */
