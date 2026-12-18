// SPDX-License-Identifier: GPL-2.0-only
/*
 * ELF vmlinux loader for kexec
 *
 * Loads an uncompressed vmlinux as the image of a multikernel instance,
 * which is entered at the address its multikernel note gives, without
 * purgatory and without the bzImage decompressor. An ordinary kexec has
 * no use for it: it would enter the kernel where it was linked, not where
 * it was loaded.
 */

#define pr_fmt(fmt)	"kexec-vmlinux: " fmt

#include <linux/elf.h>
#include <linux/errno.h>
#include <linux/kexec.h>
#include <linux/libfdt.h>
#include <linux/minmax.h>
#include <linux/module_signature.h>
#include <linux/multikernel.h>
#include <linux/of_fdt.h>
#include <linux/overflow.h>
#include <linux/printk.h>
#include <linux/sizes.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/unaligned.h>
#include <linux/verification.h>

#include <asm/bootparam.h>
#include <asm/kexec-bzimage64.h>
#include <asm/multikernel.h>
#include <asm/setup.h>

#define MIN_BOOTPARAM_ADDR	0x3000
#define MIN_KERNEL_LOAD_ADDR	0x100000
#define MIN_INITRD_LOAD_ADDR	0x1000000
#define RNG_SEED_LENGTH		512

/* The note of arch/x86/multikernel/direct_boot.S: where a spawn enters */
#define MK_ENTRY_NOTE_NAME	"Linux"
#define MK_ENTRY_NOTE_TYPE	0x4d4b

struct vmlinux_data {
	void *bootparams_buf;
	void *kernel_buf;
};

struct vmlinux_info {
	unsigned long entry;		/* Where a spawn enters, as linked */
	unsigned long load_addr;	/* Lowest address of a PT_LOAD, as linked */
	unsigned long load_size;	/* From there to the end of the highest */
};

/* Where boot_params and what follows it sit in their segment */
struct vmlinux_params {
	unsigned long size;
	unsigned long setup_data_offset;
};

static const Elf64_Phdr *vmlinux_phdrs(const char *buf)
{
	return (const void *)buf + ((const Elf64_Ehdr *)buf)->e_phoff;
}

static bool vmlinux_in_file(const Elf64_Phdr *phdr, unsigned long len)
{
	return phdr->p_offset <= len && phdr->p_filesz <= len - phdr->p_offset;
}

/* The note survives stripping, which a symbol would not */
static unsigned long vmlinux_entry(const char *buf, const Elf64_Phdr *phdr)
{
	const void *ptr = buf + phdr->p_offset;
	const void *end = ptr + phdr->p_filesz;

	while (end - ptr >= sizeof(Elf64_Nhdr)) {
		const Elf64_Nhdr *nhdr = ptr;
		const void *name = nhdr + 1;
		size_t namesz = ALIGN((size_t)nhdr->n_namesz, 4);
		size_t descsz = ALIGN((size_t)nhdr->n_descsz, 4);

		if (namesz + descsz > end - name)
			break;

		if (nhdr->n_type == MK_ENTRY_NOTE_TYPE &&
		    nhdr->n_namesz == sizeof(MK_ENTRY_NOTE_NAME) &&
		    nhdr->n_descsz == sizeof(u64) &&
		    !memcmp(name, MK_ENTRY_NOTE_NAME, sizeof(MK_ENTRY_NOTE_NAME)))
			return get_unaligned((const u64 *)(name + namesz));

		ptr = name + namesz + descsz;
	}
	return 0;
}

static int vmlinux_parse(const char *buf, unsigned long len,
			 struct vmlinux_info *info)
{
	const Elf64_Ehdr *ehdr = (const Elf64_Ehdr *)buf;
	const Elf64_Phdr *phdr = vmlinux_phdrs(buf);
	unsigned long start = ULONG_MAX, end = 0, seg_end;
	int i;

	if (ehdr->e_phentsize != sizeof(*phdr) || ehdr->e_phoff > len ||
	    ehdr->e_phnum * sizeof(*phdr) > len - ehdr->e_phoff) {
		pr_err("Program headers lie outside the file\n");
		return -ENOEXEC;
	}

	memset(info, 0, sizeof(*info));

	for (i = 0; i < ehdr->e_phnum; i++, phdr++) {
		if (phdr->p_type != PT_NOTE && phdr->p_type != PT_LOAD)
			continue;

		if (!vmlinux_in_file(phdr, len)) {
			pr_err("Segment %d lies outside the file\n", i);
			return -ENOEXEC;
		}

		if (phdr->p_type == PT_NOTE) {
			if (!info->entry)
				info->entry = vmlinux_entry(buf, phdr);
			continue;
		}

		if (phdr->p_filesz > phdr->p_memsz ||
		    check_add_overflow(phdr->p_paddr, phdr->p_memsz, &seg_end)) {
			pr_err("Segment %d has a bad size\n", i);
			return -ENOEXEC;
		}
		start = min(start, phdr->p_paddr);
		end = max(end, seg_end);
	}

	if (start >= end) {
		pr_err("No loadable segment\n");
		return -ENOEXEC;
	}
	if (!info->entry || info->entry < start || info->entry >= end) {
		pr_err("No multikernel entry note, or one outside the image\n");
		return -ENOEXEC;
	}

	info->load_addr = start;
	info->load_size = end - start;

	kexec_dprintk("entry=0x%lx load_addr=0x%lx size=0x%lx\n",
		      info->entry, info->load_addr, info->load_size);
	return 0;
}

static int vmlinux_probe(const char *buf, unsigned long len)
{
	const Elf64_Ehdr *ehdr = (const Elf64_Ehdr *)buf;

	if (len < sizeof(*ehdr))
		return -ENOEXEC;

	if (memcmp(ehdr->e_ident, ELFMAG, SELFMAG) ||
	    ehdr->e_ident[EI_CLASS] != ELFCLASS64 ||
	    ehdr->e_machine != EM_X86_64)
		return -ENOEXEC;

	if (ehdr->e_type != ET_EXEC && ehdr->e_type != ET_DYN)
		return -ENOEXEC;

	return 0;
}

/*
 * boot_params, then room for the command line given now and for one a
 * start may bring, then what setup_boot_parameters() chains behind them
 * for a multikernel image.
 */
static void vmlinux_params_layout(struct kimage *image,
				  unsigned long cmdline_len,
				  struct vmlinux_params *layout)
{
	unsigned long size = sizeof(struct boot_params) + cmdline_len +
			     COMMAND_LINE_SIZE;

	layout->setup_data_offset = ALIGN(size, 16);

	size = layout->setup_data_offset +
	       sizeof(struct setup_data) + sizeof(struct mk_setup_data) +
	       sizeof(struct setup_data) + RNG_SEED_LENGTH;

#ifdef CONFIG_OF_FLATTREE
	if (image->force_dtb && initial_boot_params)
		size += sizeof(struct setup_data) +
			fdt_totalsize(initial_boot_params);
#endif
	if (IS_ENABLED(CONFIG_IMA_KEXEC))
		size += sizeof(struct setup_data) +
			sizeof(struct ima_setup_data);
	if (IS_ENABLED(CONFIG_KEXEC_HANDOVER))
		size += sizeof(struct setup_data) + sizeof(struct kho_data);

	layout->size = size;
}

/* A vmlinux has no setup header, so describe one a bootloader would fill in */
static void vmlinux_init_setup_header(struct setup_header *hdr)
{
	hdr->type_of_loader = 0x0D << 4;	/* kexec */
	hdr->boot_flag = 0xAA55;
	hdr->header = 0x53726448;		/* "HdrS" */
	hdr->version = 0x020F;
	hdr->loadflags = LOADED_HIGH | CAN_USE_HEAP | KEEP_SEGMENTS;
	hdr->xloadflags = XLF_KERNEL_64 | XLF_CAN_BE_LOADED_ABOVE_4G;
}

static int vmlinux_load_params(struct kimage *image, struct vmlinux_data *ldata,
			       const struct vmlinux_params *layout,
			       unsigned long *addr)
{
	struct kexec_buf kbuf = {
		.image = image,
		.bufsz = layout->size,
		.memsz = layout->size,
		.buf_align = 16,
		.buf_min = MIN_BOOTPARAM_ADDR,
		.buf_max = ULONG_MAX,
		.top_down = true,
	};
	struct boot_params *params;
	int ret;

	params = kvzalloc(layout->size, GFP_KERNEL);
	if (!params)
		return -ENOMEM;
	ldata->bootparams_buf = params;
	vmlinux_init_setup_header(&params->hdr);

	kbuf.buffer = params;
	ret = kexec_add_buffer(&kbuf);
	if (ret)
		return ret;

	*addr = kbuf.mem;
	kexec_dprintk("Loaded boot_param at 0x%lx\n", kbuf.mem);
	return 0;
}

/*
 * The image is assembled in a buffer of our own, which kexec_add_buffer()
 * only picks a destination for. A multikernel image keeps the buffer after
 * the load, and every start copies the pristine image from it again.
 */
static int vmlinux_load_kernel(struct kimage *image, const char *kernel,
			       const struct vmlinux_info *info,
			       struct vmlinux_data *ldata, unsigned long *addr)
{
	const Elf64_Ehdr *ehdr = (const Elf64_Ehdr *)kernel;
	const Elf64_Phdr *phdr = vmlinux_phdrs(kernel);
	struct kexec_buf kbuf = {
		.image = image,
		.bufsz = info->load_size,
		.memsz = info->load_size,
		.buf_align = SZ_2M,
		.buf_min = MIN_KERNEL_LOAD_ADDR,
		.buf_max = ULONG_MAX,
		.mem = KEXEC_BUF_MEM_UNKNOWN,
	};
	int i, ret;

	ldata->kernel_buf = kvzalloc(info->load_size, GFP_KERNEL);
	if (!ldata->kernel_buf)
		return -ENOMEM;

	kbuf.buffer = ldata->kernel_buf;
	ret = kexec_add_buffer(&kbuf);
	if (ret)
		return ret;

	for (i = 0; i < ehdr->e_phnum; i++, phdr++) {
		if (phdr->p_type != PT_LOAD)
			continue;

		memcpy(ldata->kernel_buf + phdr->p_paddr - info->load_addr,
		       kernel + phdr->p_offset, phdr->p_filesz);
	}

	*addr = kbuf.mem;
	kexec_dprintk("Loaded kernel at 0x%lx\n", kbuf.mem);
	return 0;
}

static int vmlinux_load_initrd(struct kimage *image, struct boot_params *params,
			       char *initrd, unsigned long initrd_len)
{
	struct kexec_buf kbuf = {
		.image = image,
		.buffer = initrd,
		.bufsz = initrd_len,
		.memsz = initrd_len,
		.buf_align = PAGE_SIZE,
		.buf_min = MIN_INITRD_LOAD_ADDR,
		.buf_max = ULONG_MAX,
		.top_down = true,
		.mem = KEXEC_BUF_MEM_UNKNOWN,
	};
	int ret;

	if (!initrd)
		return 0;

	ret = kexec_add_buffer(&kbuf);
	if (ret)
		return ret;

	kexec_dprintk("Loaded initrd at 0x%lx\n", kbuf.mem);
	return setup_initrd(params, kbuf.mem, initrd_len);
}

static void *vmlinux_load(struct kimage *image, char *kernel,
			  unsigned long kernel_len, char *initrd,
			  unsigned long initrd_len, char *cmdline,
			  unsigned long cmdline_len)
{
	unsigned long kernel_addr, params_addr;
	struct vmlinux_params layout;
	struct boot_params *params;
	struct vmlinux_data *ldata;
	struct vmlinux_info info;
	int ret;

	if (image->type != KEXEC_TYPE_MULTIKERNEL)
		return ERR_PTR(-ENOEXEC);

	ret = vmlinux_parse(kernel, kernel_len, &info);
	if (ret)
		return ERR_PTR(ret);

	ldata = kzalloc_obj(*ldata, GFP_KERNEL);
	if (!ldata)
		return ERR_PTR(-ENOMEM);

	vmlinux_params_layout(image, cmdline_len, &layout);
	ret = vmlinux_load_params(image, ldata, &layout, &params_addr);
	if (ret)
		goto err;
	params = ldata->bootparams_buf;

	ret = vmlinux_load_kernel(image, kernel, &info, ldata, &kernel_addr);
	if (ret)
		goto err;

	ret = vmlinux_load_initrd(image, params, initrd, initrd_len);
	if (ret)
		goto err;

	setup_cmdline(image, params, params_addr, sizeof(struct boot_params),
		      cmdline, cmdline_len);

	image->arch.mk_kernel_entry = kernel_addr + info.entry - info.load_addr;
	image->arch.mk_boot_params = params_addr;
	image->start = params_addr;

	/* A spawn gets no EFI state, so there is no EFI memory map to place */
	ret = setup_boot_parameters(image, params, params_addr, 0, 0,
				    layout.setup_data_offset);
	if (ret)
		goto err;

	/* setup_boot_parameters() copied the host's */
	params->hdr.hardware_subarch = X86_SUBARCH_MULTIKERNEL;

	ret = mk_e820_fill(image->mk_instance, params);
	if (ret)
		goto err;

	return ldata;

err:
	kvfree(ldata->kernel_buf);
	kvfree(ldata->bootparams_buf);
	kfree(ldata);
	return ERR_PTR(ret);
}

/* The caller frees @loader_data itself */
static int vmlinux_cleanup(void *loader_data)
{
	struct vmlinux_data *ldata = loader_data;

	if (!ldata)
		return 0;

	kvfree(ldata->bootparams_buf);
	ldata->bootparams_buf = NULL;
	kvfree(ldata->kernel_buf);
	ldata->kernel_buf = NULL;
	return 0;
}

#ifdef CONFIG_KEXEC_VMLINUX_VERIFY_SIG
/*
 * Verify a PKCS#7 signature appended to the image in the module signature
 * format, as produced by scripts/sign-file. An ELF vmlinux has no PE wrapper
 * to carry a signature.
 */
static int vmlinux_verify_sig(const char *kernel, unsigned long kernel_len)
{
	const unsigned long marker_len = sizeof(MODULE_SIG_STRING) - 1;
	struct module_signature ms;
	unsigned long sig_len;
	int ret;

	if (kernel_len <= marker_len + sizeof(ms))
		return -ENODATA;
	if (memcmp(kernel + kernel_len - marker_len, MODULE_SIG_STRING, marker_len))
		return -ENODATA;
	kernel_len -= marker_len;

	memcpy(&ms, kernel + kernel_len - sizeof(ms), sizeof(ms));
	ret = mod_check_sig(&ms, kernel_len, "kexec image");
	if (ret)
		return ret;

	sig_len = be32_to_cpu(ms.sig_len);
	kernel_len -= sizeof(ms) + sig_len;

	ret = verify_pkcs7_signature(kernel, kernel_len,
				     kernel + kernel_len, sig_len,
				     VERIFY_USE_SECONDARY_KEYRING,
				     VERIFYING_MODULE_SIGNATURE,
				     NULL, NULL);
	if (ret == -ENOKEY && IS_ENABLED(CONFIG_INTEGRITY_PLATFORM_KEYRING)) {
		ret = verify_pkcs7_signature(kernel, kernel_len,
					     kernel + kernel_len, sig_len,
					     VERIFY_USE_PLATFORM_KEYRING,
					     VERIFYING_MODULE_SIGNATURE,
					     NULL, NULL);
	}
	return ret;
}
#endif

const struct kexec_file_ops kexec_vmlinux_ops = {
	.probe = vmlinux_probe,
	.load = vmlinux_load,
	.cleanup = vmlinux_cleanup,
#ifdef CONFIG_KEXEC_VMLINUX_VERIFY_SIG
	.verify_sig = vmlinux_verify_sig,
#endif
};
