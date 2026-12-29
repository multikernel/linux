.. SPDX-License-Identifier: GPL-2.0

==========================
Multikernel Device Trees
==========================

Overview
========

Multikernel describes every kernel's share of the machine as a device tree.
Three trees exist, with one shape between them:

* **The baseline**: a request, written once by user space to
  ``/sys/fs/multikernel/device_tree``, naming what this kernel gives to
  the pool it manages.
* **The pool tree**: what ``/sys/fs/multikernel/device_tree`` reads back on
  a kernel that manages a pool, generated from live kernel state.
* **The instance tree**: what ``/sys/fs/multikernel/instances/<name>/device_tree``
  reads back for an instance, and, with a ``/chosen`` node added, the tree a
  spawn kernel boots from.

A spawn kernel is a device tree platform. Its tree is unflattened into the
OF core like a tree from a bootloader, so its PCI root buses are created
from the host bridge nodes, every bus and device below binds to its node
with ``pci_set_of_node()``, the devices it may probe are the ones with a
node, and ``/chosen`` carries the boot handoff the way
``linux,initrd-start`` or ``kaslr-seed`` would. The
flattened copy is kept at ``/sys/firmware/fdt`` and the unflattened tree
at ``/sys/firmware/devicetree/base``, as on any such platform.

The Baseline
============

The baseline is a set of allocation requests: memory sizes per NUMA node,
physical CPU ids, and devices this kernel hands to the pool. It is applied
exactly once; afterwards the pool is changed through overlays (see
``overlays.rst``)::

    /dts-v1/;
    / {
        compatible = "multikernel-v1";
        resources {
            cpus = <0x0 0x1  0x0 0x2  0x0 0x3>;     /* physical ids, u64 each */
            memory@0 {
                size = <0x0 0x20000000>;            /* 512MB, page aligned */
                numa-node-id = <0>;                 /* optional */
            };
            devices {
                pci_0000_09_00_0 {
                    device-type = "pci";
                    pci-id = "0000:09:00.0";
                    vendor-id = <0x1af4>;
                    device-id = <0x1041>;
                    label = "enp9s0";
                };
            };
        };
    };

A memory request names a size and optionally a node; the pool picks the
chunk, taking it out of this kernel. A request may name a range in ``reg``
instead, ``<base-hi base-lo size-hi size-lo>`` in multiples of
``memory-granule``, for RAM that no running kernel has: what a kernel took
over from a fenced predecessor and kept out of its own memory, so the pool
gets it without a hot-remove that pinned pages could defeat. The range
fails with ``-EBUSY`` if it overlaps anything in this kernel's
``/proc/iomem``. Shrinking the pool adds it to this kernel like any chunk. A PCI device is identified by its address in ``pci-id``; the node
name is free, and ``label`` names the device (see Naming below).

The Pool Tree
=============

On a kernel that manages a pool, ``/sys/fs/multikernel/device_tree`` reads
back the pool::

    / {
        compatible = "multikernel-v1";
        #address-cells = <2>;
        #size-cells = <2>;
        id = <0>;
        memory-granule = <0x0 0x400000>;
        resources {
            cpus = <0x0 0x1  0x0 0x2  0x0 0x3>;     /* every pool member */
            cpus-available = <0x0 0x2  0x0 0x3>;    /* the free subset */
            memory@59a00000 {
                device_type = "memory";
                reg = <0x0 0x59a00000  0x0 0x20000000>;
                numa-node-id = <0>;
            };
        };
        pci@0,9 { ... };                            /* see Devices below */
    };

``cpus`` lists every CPU the pool owns, including CPUs lent to instances;
``cpus-available`` lists the free ones. There is one ``memory@<base>`` node
per pool chunk in the standard memory node form. Free pool PCI devices
appear under their host bridge.

``memory-granule`` is the unit memory moves into or out of the kernel
reading the tree in: the base and size of a pool chunk, or of memory added
to or removed from the kernel at run time, are multiples of it. Every
kernel's own ``/sys/fs/multikernel/device_tree`` carries it, a spawn
kernel's included, and an instance tree does not, as it describes another
kernel. It covers whole MAX_PAGE_ORDER blocks, 4M on x86, as the buddy
allocator merges free pages across them.

The Instance Tree
=================

``/sys/fs/multikernel/instances/<name>/device_tree`` reads back what an
instance owns. The root is the instance, named by ``model``::

    / {
        compatible = "multikernel-v1";
        model = "web";
        #address-cells = <2>;
        #size-cells = <2>;
        id = <1>;
        resources {
            memory-base = <0x0 0x59a08000>;
            memory-bytes = <0x0 0x8000000>;
            cpus = <0x0 0x2  0x0 0x3>;
        };
        pci@0,9 { ... };
        chosen {
            multikernel,ipi-buffer;                 /* it asked for a message ring */
        };
    };

``chosen`` holds what the instance was created with and will boot with; it
is empty for an instance that asked for nothing.

Devices
=======

PCI devices are described where the devicetree PCI bus binding puts them:
under the bus they sit on. Each bus that holds a device of the instance is
a root bus of its own, with the instance's devices on it as leaves and
nothing else. The bridges above it are not described: they belong to the
kernel that writes the tree, which keeps driving them::

    pci@0,9 {                                       /* domain 0, bus 9 */
        compatible = "multikernel,pci-host-bridge";
        device_type = "pci";
        #address-cells = <3>;
        #size-cells = <2>;
        linux,pci-domain = <0>;
        bus-range = <0x9 0x9>;
        reg = <0x0 0xb0900000  0x0 0x100000>;       /* the bus's ECAM, when known */
        ranges = <0x02000000 0x0 0xfe800000  0x0 0xfe800000  0x0 0x200000
                  0x43000000 0x0 0xfc800000  0x0 0xfc800000  0x0 0x200000>;
        pci@0,0 {                                   /* the device */
            reg = <0x00090000 0 0 0 0>;             /* bus 9, device 0, fn 0 */
            vendor-id = <0x1af4>;
            device-id = <0x1041>;
            label = "enp9s0";                       /* its name where it was pooled */
        };
    };

Bus, device and function numbers are the real ones, so a device has the
same address in every kernel. The unit address of a device is
``device,function`` in hex and its ``reg`` encodes bus, device and function
in the first cell as the binding prescribes, so ``pci_set_of_node()`` finds
it by devfn under its bus. ``ranges`` uses the standard 7-cell PCI encoding
and holds the windows of the bridge above the bus, or of the host bridge
for a root bus, which cover the BARs of every device on it.

A PCI function handed to a running spawn comes with the same description
of its bus, and the spawn adds the nodes it would have booted with: the
device under its bus, and the bus as a root bus of its own when the
spawn has none.

``reg`` is the ECAM window of the bus, as in the generic ECAM host bridge
binding. A spawn kernel does not use it while the kernel that lent the
devices is alive: it reaches their config space through that kernel, over
the message ring, and goes to the window only once it has fenced that
kernel.

Naming
======

A PCI device's identity is its address. Its name is the ``label`` of its
node: the name it had in the kernel that pooled it, verbatim, such as
``enP1s1f1`` for a network interface or ``nvme0`` for an NVMe
controller. It is authored in the baseline (or a ``device-add`` to the
pool carrying a ``label`` property) and follows the device into every
instance tree and boot tree, and into a running spawn with a hot-added
function. A label is at most 31 characters.

In a spawn kernel a network device is renamed to its label when it
registers, found from the node its device is bound to, as DSA names its
ports, so it keeps the name it had on the host without any user space
involved. Block devices are not renamed: their controller numbering within
an instance is already stable, and their identity across kernels is what
``/dev/disk/by-path`` (the PCI address, unchanged in the spawn) and
``PARTUUID`` are for.

The Boot Tree
=============

A spawn kernel boots from its instance tree. The host generates the tree
into the manifest page at exec time, so it reflects the instance's
resources at the moment it starts, with a ``/chosen`` node carrying what
only the boot handoff knows::

    chosen {
        multikernel,pool-cpus = <...>;              /* CPUs it may receive later, u64 each */
        multikernel,channel = <0x0 0x7800000  0x0 0x1000>; /* shared with the host: address, size */
        multikernel,ipi-pages = <65>;
        multikernel,host-ipi-buffer = <...>;        /* the host's ring */
        multikernel,host-ipi-pages = <...>;

        multikernel,iommus {                        /* the host's IOMMUs, on Intel */
            #address-cells = <2>;
            #size-cells = <2>;
            iommu@fed90000 {
                compatible = "multikernel,vtd";
                reg = <0x0 0xfed90000  0x0 0x1000>;
                linux,pci-domain = <0>;
                multikernel,functions = <0x0 0x8>, <0x900 0x1>; /* rid, count */
            };
        };
        multikernel,iommus {                        /* or, on AMD */
            #address-cells = <2>;
            #size-cells = <2>;
            iommu@fedc0000 {                        /* the first, for all of them */
                compatible = "multikernel,amd-vi";
                reg = <0x0 0xfedc0000  0x0 0x4000>;
                multikernel,ivrs = [49 56 52 53 ...]; /* the firmware's IVRS table */
            };
        };
    };

On arm64 it is user space that describes the IOMMUs, and the ITSes with
them, in the host tree of ``instance-create``::

    multikernel,host-tree {
        iommu@9050000 {
            compatible = "arm,smmu-v3";
            reg = <0x0 0x9050000  0x0 0x20000>;
            #iommu-cells = <1>;
            dma-coherent;
            phandle = <0x6d6b0200>;
        };
        msi-controller@8080000 {
            compatible = "arm,gic-v3-its";
            status = "reserved";                    /* the host's until it is fenced */
            reg = <0x0 0x8080000  0x0 0x20000>;
            msi-controller;
            #msi-cells = <1>;
            phandle = <0x6d6b0100>;
        };
        pci@0 {
            linux,pci-domain = <0>;
            iommu-map = <0x0 0x6d6b0200 0x0 0x10000>; /* rid, SMMU, StreamID, count */
            msi-map = <0x0 0x6d6b0100 0x0 0x10000>;   /* rid, ITS, DeviceID, count */
        };
    };

The maps, with ``iommu-map-mask`` and ``msi-map-mask`` where needed, mean
what they do on a host bridge, for every bus of the PCI domain.

``multikernel,flags`` in that ``chosen`` is what the host allows the run,
and it is there only when a bit is set. The host makes it, and
``instance-create`` does not take it. Bit 0 lets the spawn fence its host:
the run was started with ``KEXEC_MK_START_MAY_FENCE``, and only then does
``KEXEC_MK_IOC_FENCE`` in the spawn do anything but fail with ``EPERM``.

A spawn that may fence also gets ``multikernel,firmware-ram`` on x86: pairs
of base and size, each two cells, of what the firmware called RAM. It
takes them into its own firmware map when it has fenced the host and not
before, so that memory it then maps without owning it, such as a file
system kept through the takeover, counts as RAM and not as a device's.

It gets ``multikernel,ioapics`` there too: pairs of APIC ID and address,
one cell each, of the host's IO-APICs. A fenced host leaves their pins
unmasked, and the spawn masks them as part of the fence, before it takes
over an IOMMU.

``multikernel,channel`` is the memory the host and the instance share, and
is there for every instance. It starts with the flag that tells the
instance to stop, which a force halt raises before it interrupts the CPUs.

The message ring is optional, and follows in the same memory when the size
has room for it. An instance gets one only if the ``chosen`` node of its
``instance-create`` carries an empty ``multikernel,ipi-buffer`` property,
or if it has a virtio device. Without a ring no kernel can send the
instance a message and it can send none, so it cannot be resized or asked
to shut down, PCI functions lent to it do not work, and it does not tell
the host when it halts. It is a static partition, and the only thing the
host can still do to it is force it down.

On x86 the ``SETUP_MULTIKERNEL`` setup_data entry points at the page and
names it as the boot DTB; the pointer rather than a copy is what lets the
tree be finished at exec rather than at load. The kernel unflattens it
before parsing its SMP configuration, so CPU registration, the rings and
everything else read the tree through the usual ``of_*`` helpers.

What a spawn does with its tree:

* creates a PCI root bus per ``multikernel,pci-host-bridge`` node, with
  the node's bus range and windows, whose config space it asks the host
  for;
* probes a PCI slot only when the bus's node has a child at that devfn,
  which admits nothing else on the shared fabric;
* binds every bus and device to its node, so ``dev->of_node`` is set as on
  any devicetree platform;
* names network devices from their node's ``label``;
* on x86, registers each ``multikernel,vtd`` unit as driven by the host,
  and composes the interrupt remapping entries of its devices in the
  unit's ``multikernel,irte-block``, which the host checks against the
  lease and writes. ``multikernel,functions`` says which functions sit
  behind the unit, by requester ID. It passes that on to its own spawns
  unchanged;
* on x86, registers each ``multikernel,amd-vi`` unit as driven by the host,
  with what ``multikernel,msi-map`` says of the functions behind it, and
  remaps the interrupts of its devices in tables of its own. The host
  writes each entry into the table the unit has loaded, once it has checked
  the lease and the CPU. A spawn that takes over has the unit load its
  tables. It passes the node on to its own spawns unchanged.

The pool-CPUs list registers every CPU the instance might be handed later,
because a kernel can only online a CPU whose physical id it enumerated at
boot.
