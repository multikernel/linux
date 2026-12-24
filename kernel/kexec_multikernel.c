// SPDX-License-Identifier: GPL-2.0-only
/*
 * kexec for multikernel: the image of a spawn kernel
 *
 * A multikernel image is loaded into the memory pool of its instance instead
 * of being staged for a reboot, and it is booted next to this kernel, any
 * number of times. User space drives the instance through a file descriptor
 * that kexec_file_load() returns.
 */

#define pr_fmt(fmt)	"kexec_multikernel: " fmt

#include <linux/anon_inodes.h>
#include <linux/cleanup.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/ima.h>
#include <linux/io.h>
#include <linux/kexec.h>
#include <linux/minmax.h>
#include <linux/multikernel.h>
#include <linux/mutex.h>
#include <linux/sched.h>
#include <linux/sizes.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#include <linux/vmalloc.h>

#include <asm/setup.h>

#include "kexec_internal.h"
#include "multikernel/internal.h"

/*
 * Only the destination is picked here. The caller's buffer stays the source
 * and kimage_load_segment() copies it in, as for an ordinary kexec. Keeping
 * the two apart is what lets an instance be booted more than once: booting
 * consumes the destination, so every start copies from the source again.
 */
int kexec_alloc_multikernel(struct kexec_buf *kbuf)
{
	struct kimage *image = kbuf->image;
	phys_addr_t phys;
	void *virt;

	virt = mk_kimage_alloc(image, kbuf->memsz, kbuf->buf_align,
			       kbuf->buf_min, kbuf->buf_max);
	if (!virt) {
		kexec_dprintk("No %lu bytes between 0x%lx and 0x%lx in the pool of instance %d\n",
			      kbuf->memsz, kbuf->buf_min, kbuf->buf_max,
			      image->mk_id);
		return -ENOMEM;
	}

	phys = virt_to_phys(virt);
	if (kimage_is_destination_range(image, phys, phys + kbuf->memsz - 1)) {
		mk_kimage_free(image, virt, kbuf->memsz);
		return -EBUSY;
	}

	kbuf->mem = phys;
	kexec_dprintk("Segment of %lu bytes at %pa\n", kbuf->memsz, &phys);
	return 0;
}

/*
 * A multikernel image only comes through kexec_file_load(), so the source
 * is a kernel buffer. The destination is pool memory, which this kernel
 * does not keep mapped.
 */
int kimage_load_multikernel_segment(struct kimage *image, int idx)
{
	struct kexec_segment *segment = &image->segment[idx];
	size_t bufsz = min(segment->bufsz, segment->memsz);
	size_t done, chunk;
	void *dst;

	dst = memremap(segment->mem, segment->memsz, MEMREMAP_WB);
	if (!dst)
		return -ENOMEM;

	for (done = 0; done < bufsz; done += chunk) {
		chunk = min_t(size_t, bufsz - done, SZ_2M);
		memcpy(dst + done, segment->kbuf + done, chunk);
		cond_resched();
	}
	memset(dst + bufsz, 0, segment->memsz - bufsz);

	memunmap(dst);
	return 0;
}

/*
 * Find the instance named in @flags and take its image lock, for a load or
 * an unload. Waits for a load or a start of the same instance; those of
 * other instances go on meanwhile.
 */
struct mk_instance *kimage_lock_multikernel(unsigned long flags)
{
	int mk_id = KEXEC_FILE_GET_MK_ID(flags);
	struct mk_instance *instance;

	if (mk_id <= 0)
		return ERR_PTR(-EINVAL);

	instance = mk_instance_find(mk_id);
	if (!instance)
		return ERR_PTR(-ENOENT);

	mutex_lock(&instance->image_lock);
	/* It may have been deleted while this waited for the lock */
	if (!mk_instance_alive(instance)) {
		kimage_unlock_multikernel(instance);
		return ERR_PTR(-ENOENT);
	}
	return instance;
}

void kimage_unlock_multikernel(struct mk_instance *instance)
{
	mutex_unlock(&instance->image_lock);
	mk_instance_put(instance);
}

/*
 * Tie a new image to @instance, whose image lock the caller holds. The
 * image holds a reference on the instance until kimage_free_multikernel().
 */
int kimage_init_multikernel(struct kimage *image, struct mk_instance *instance)
{
	int mk_id = instance->id;
	int ret;

	lockdep_assert_held(&instance->image_lock);
	mk_instance_get(instance);

	if (instance->kimage) {
		pr_err("Multikernel instance %d already has an associated kimage\n", mk_id);
		ret = -EBUSY;
		goto out_put;
	}

	ret = mk_instance_alloc_manifest(instance);
	if (ret)
		goto out_put;

	image->type = KEXEC_TYPE_MULTIKERNEL;
	image->mk_instance = instance;
	image->mk_id = mk_id;
	return 0;

out_put:
	mk_instance_put(instance);
	return ret;
}

/*
 * Booting consumes the image: the spawn kernel writes its .data and patches
 * its own text, so the copy in instance memory is spent once it has run.
 * Copy it again from the source buffers kept at load time, so that every
 * start is one of a pristine kernel.
 */
static int kimage_recopy_multikernel(struct kimage *image)
{
	unsigned long i;
	int ret;

	for (i = 0; i < image->nr_segments; i++) {
		if (WARN_ON_ONCE(!image->segment[i].kbuf))
			return -EINVAL;

		ret = kimage_load_segment(image, i);
		if (ret)
			return ret;
	}
	return 0;
}

static int kimage_start_multikernel(struct mk_instance *instance,
				    char *cmdline, unsigned long cmdline_len,
				    bool may_fence)
{
	unsigned long last_cmdline_len;
	mk_phys_cpu_t phys_cpu;
	struct kimage *image;
	char *last_cmdline;
	int ret;

	/*
	 * The boot tree and the leases describe what the instance holds, and a
	 * move into or out of it asks its kernel only once it is active.
	 */
	guard(mutex)(&mk_overlay_mutex);
	guard(mutex)(&instance->image_lock);

	if (!mk_instance_alive(instance))
		return -ENODEV;

	image = instance->kimage;
	if (!image)
		return -ENOEXEC;

	if (READ_ONCE(instance->state) == MK_STATE_ACTIVE)
		return -EBUSY;

	if (mk_cpu_set_empty(&instance->res.cpus)) {
		pr_err("Instance %d has no CPU to start on\n", instance->id);
		return -EINVAL;
	}

	/* Only a CPU this kernel booted has a logical number */
	phys_cpu = mk_cpu_set_first(&instance->res.cpus);
	if (arch_cpu_from_physical_id(phys_cpu) < 0 &&
	    !mk_arch_cpu_unclaimed(phys_cpu)) {
		pr_err("Instance %d: this kernel does not know physical CPU %llu\n",
		       instance->id, phys_cpu);
		return -EINVAL;
	}

	if (may_fence && !instance->host_tree) {
		pr_err("Instance %d has no host tree to take the machine over with\n",
		       instance->id);
		return -EINVAL;
	}

	ret = kimage_recopy_multikernel(image);
	if (ret) {
		pr_err("Failed to copy the image of instance %d again: %d\n",
		       instance->id, ret);
		return ret;
	}

	instance->may_fence = may_fence;

	ret = mk_manifest_finalize(image);
	if (ret) {
		pr_err("Instance %d has no boot tree, refusing to start it: %d\n",
		       instance->id, ret);
		return ret;
	}

	last_cmdline = instance->cmdline;
	last_cmdline_len = instance->cmdline_len;
	instance->cmdline = cmdline;
	instance->cmdline_len = cmdline_len;

	ret = mk_instance_start(instance, image);
	if (ret) {
		/* No run began, so the last one is still the last */
		instance->cmdline = last_cmdline;
		instance->cmdline_len = last_cmdline_len;
		return ret;
	}

	kfree(last_cmdline);
	return 0;
}

static long kexec_mk_ioctl_start(struct file *file, void __user *uarg)
{
	struct mk_instance *instance = file->private_data;
	struct kexec_mk_start start;
	char *cmdline = NULL;
	long ret;

	if (copy_from_user(&start, uarg, sizeof(start)))
		return -EFAULT;
	if ((start.flags & ~KEXEC_MK_START_MAY_FENCE) || start.pad)
		return -EINVAL;
	if (!start.cmdline != !start.cmdline_len)
		return -EINVAL;

	if (start.cmdline) {
		if (start.cmdline_len > COMMAND_LINE_SIZE)
			return -E2BIG;

		cmdline = memdup_user(u64_to_user_ptr(start.cmdline),
				      start.cmdline_len);
		if (IS_ERR(cmdline))
			return PTR_ERR(cmdline);
		if (cmdline[start.cmdline_len - 1] != '\0') {
			kfree(cmdline);
			return -EINVAL;
		}

		ima_kexec_cmdline_file(file, cmdline, start.cmdline_len - 1);
	}

	/* Nothing reports a finished boot yet, so timeout_ms has nothing to bound */
	ret = kimage_start_multikernel(instance, cmdline, start.cmdline_len,
				       start.flags & KEXEC_MK_START_MAY_FENCE);
	if (ret)
		kfree(cmdline);
	return ret;
}

static long kexec_mk_ioctl_halt(struct mk_instance *instance,
				void __user *uarg)
{
	struct kexec_mk_halt halt;

	if (copy_from_user(&halt, uarg, sizeof(halt)))
		return -EFAULT;
	if (halt.flags & ~KEXEC_MK_HALT_FORCE)
		return -EINVAL;

	if (halt.flags & KEXEC_MK_HALT_FORCE)
		return mk_instance_force_halt(instance);

	return mk_instance_halt(instance, halt.timeout_ms);
}

static u32 kexec_mk_state(struct mk_instance *instance)
{
	switch (READ_ONCE(instance->state)) {
	case MK_STATE_ACTIVE:
		return KEXEC_MK_STATE_ACTIVE;
	case MK_STATE_LOADED:
		return KEXEC_MK_STATE_LOADED;
	default:
		return KEXEC_MK_STATE_READY;
	}
}

static long kexec_mk_ioctl_info(struct mk_instance *instance,
				void __user *uarg)
{
	struct kexec_mk_info info = {};
	u32 usize;

	if (get_user(usize, (u32 __user *)uarg))
		return -EFAULT;
	if (usize < KEXEC_MK_INFO_SIZE_VER0)
		return -EINVAL;

	info.size = sizeof(info);
	info.state = kexec_mk_state(instance);

	if (copy_to_user(uarg, &info, min_t(size_t, usize, sizeof(info))))
		return -EFAULT;
	return 0;
}

static long kexec_mk_ioctl_cmdline(struct mk_instance *instance,
				   void __user *uarg)
{
	struct kexec_mk_cmdline __user *ucmd = uarg;
	struct kexec_mk_cmdline cmd;
	struct kimage *image;
	char *copy = NULL;
	u32 len = 1;
	long ret = 0;

	if (copy_from_user(&cmd, ucmd, sizeof(cmd)))
		return -EFAULT;
	if (cmd.flags)
		return -EINVAL;

	/* An unload frees the image, command line included */
	mutex_lock(&instance->image_lock);
	image = instance->kimage;
	if (!image) {
		ret = -ENOEXEC;
	} else if (image->cmdline_buf_len) {
		len = image->cmdline_buf_len;
		copy = kmemdup(image->cmdline_buf, len, GFP_KERNEL);
		if (!copy)
			ret = -ENOMEM;
	}
	mutex_unlock(&instance->image_lock);
	if (ret)
		return ret;

	if (put_user(len, &ucmd->len))
		ret = -EFAULT;
	else if (cmd.len < len)
		ret = -EMSGSIZE;
	else if (copy_to_user(u64_to_user_ptr(cmd.buf), copy ? copy : "", len))
		ret = -EFAULT;

	kfree(copy);
	return ret;
}

static long kexec_mk_ioctl(struct file *file, unsigned int cmd,
			   unsigned long arg)
{
	struct mk_instance *instance = file->private_data;
	void __user *uarg = (void __user *)arg;

	if (!mk_instance_alive(instance))
		return -ENODEV;

	/* A spawn fences its host and has no other say over it */
	if (instance == mk_parent())
		return cmd == KEXEC_MK_IOC_FENCE ?
		       mk_fence_host(instance) : -EOPNOTSUPP;

	switch (cmd) {
	case KEXEC_MK_IOC_START:
		return kexec_mk_ioctl_start(file, uarg);
	case KEXEC_MK_IOC_HALT:
		return kexec_mk_ioctl_halt(instance, uarg);
	case KEXEC_MK_IOC_INFO:
		return kexec_mk_ioctl_info(instance, uarg);
	case KEXEC_MK_IOC_CMDLINE:
		return kexec_mk_ioctl_cmdline(instance, uarg);
	case KEXEC_MK_IOC_FENCE:
		return -EOPNOTSUPP;
	default:
		return -ENOTTY;
	}
}

static int kexec_mk_release(struct inode *inode, struct file *file)
{
	mk_instance_put(file->private_data);
	return 0;
}

static const struct file_operations kexec_mk_fops = {
	.owner		= THIS_MODULE,
	.unlocked_ioctl	= kexec_mk_ioctl,
	.compat_ioctl	= compat_ptr_ioctl,
	.release	= kexec_mk_release,
	.llseek		= noop_llseek,
};

/* The fd holds the instance, not its image or its run: see release */
static int kexec_mk_getfd(struct mk_instance *instance)
{
	int fd;

	mk_instance_get(instance);
	fd = anon_inode_getfd("[mk-instance]", &kexec_mk_fops, instance,
			      O_RDWR | O_CLOEXEC);
	if (fd < 0)
		mk_instance_put(instance);
	return fd;
}

/*
 * The kernel file as it was read is as large as the kernel. A loader that
 * assembles the kernel in a buffer of its own leaves no segment to copy
 * from the file again, and then nothing needs it once the image is loaded.
 */
static void kimage_free_kernel_buf(struct kimage *image)
{
	const void *start = image->kernel_buf;
	const void *end = start + image->kernel_buf_len;
	unsigned long i;

	for (i = 0; i < image->nr_segments; i++) {
		const void *kbuf = image->segment[i].kbuf;

		if (kbuf >= start && kbuf < end)
			return;
	}

	vfree(image->kernel_buf);
	image->kernel_buf = NULL;
}

/*
 * Make a completely loaded image visible to start, unload and IPI, and
 * return a file descriptor for its instance. On an error the image is still
 * the caller's to free.
 *
 * Its load-time buffers are not freed here as they are for other images: an
 * instance is booted more than once and re-copies its segments from them on
 * every start, so they live until kimage_free_multikernel(). All but the
 * kernel file, when no segment is copied from it.
 */
int kimage_publish_multikernel(struct kimage *image)
{
	struct mk_instance *instance = image->mk_instance;
	int fd;

	fd = kexec_mk_getfd(instance);
	if (fd < 0)
		return fd;

	kimage_free_kernel_buf(image);
	instance->kimage = image;
	mk_instance_set_state(instance, MK_STATE_LOADED);
	return fd;
}

static void kimage_unpublish_multikernel(struct kimage *image)
{
	struct mk_instance *instance = image->mk_instance;

	if (instance->kimage != image)
		return;

	instance->kimage = NULL;
	mk_instance_set_state(instance, MK_STATE_READY);
}

/*
 * Hand the image of a stopped instance to the caller, which holds the image
 * lock of @instance and frees the image.
 */
int kimage_unload_multikernel(struct mk_instance *instance,
			      struct kimage **rimage)
{
	struct kimage *image = instance->kimage;
	int mk_id = instance->id;

	lockdep_assert_held(&instance->image_lock);
	if (!image) {
		pr_err("No loaded kernel found for multikernel instance %d\n", mk_id);
		return -ENOENT;
	}

	/* Its segments hold the kernel that a CPU may still be running */
	if (READ_ONCE(instance->state) == MK_STATE_ACTIVE) {
		pr_err("Multikernel instance %d is running, halt it before unloading\n",
		       mk_id);
		return -EBUSY;
	}

	/* Once unloaded, the instance can be destroyed and its ID reused */
	mk_ipi_rx_flush(instance);

	/* Under the image lock, so that no start or ioctl finds it once freed */
	kimage_unpublish_multikernel(image);
	*rimage = image;
	return 0;
}

/* Give the destinations of the segments from @first on back to the instance pool */
void kimage_free_mk_segments(struct kimage *image, unsigned long first)
{
	unsigned long i;

	for (i = first; i < image->nr_segments; i++)
		mk_kimage_free(image, phys_to_virt(image->segment[i].mem),
			       image->segment[i].memsz);
}

/*
 * Release what a multikernel image holds: its segments in the instance pool,
 * its load-time buffers and its reference on the instance. Also unwinds a
 * load that failed before the image was published.
 */
void kimage_free_multikernel(struct kimage *image)
{
	struct mk_instance *instance = image->mk_instance;

	kimage_free_mk_segments(image, 0);

	/* Load-time buffers were kept as the source for each spawn */
	kimage_file_post_load_cleanup(image);

	kimage_unpublish_multikernel(image);
	mk_instance_put(instance);
	image->mk_instance = NULL;
}

/*
 * Open an instance that exists, with or without an image. A descriptor
 * names an instance this kernel spawned, or the host of a spawn, which
 * takes KEXEC_MK_IOC_FENCE and nothing else. There is none for this
 * kernel itself.
 */
int kimage_open_multikernel(unsigned long flags)
{
	struct mk_instance *instance;
	int fd;

	instance = mk_instance_find(KEXEC_FILE_GET_MK_ID(flags));
	if (!instance)
		return -ENOENT;

	if (instance == mk_self)
		fd = -EINVAL;
	else
		fd = kexec_mk_getfd(instance);

	mk_instance_put(instance);
	return fd;
}
