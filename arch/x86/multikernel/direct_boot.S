/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * What a CPU runs between kernels: position-independent code that is copied
 * to where it runs.
 *
 *   multikernel_relocate_kernel	boots a spawn kernel on its first CPU
 *   mk_secondary_trampoline	takes a CPU into a kernel that is running
 *   mk_cell_park			waits in a park table cell
 *
 */

#include <linux/annotate.h>
#include <linux/linkage.h>

#include <asm/asm-offsets.h>
#include <asm/msr.h>
#include <asm/multikernel.h>
#include <asm/nospec-branch.h>
#include <asm/page_types.h>
#include <asm/processor-flags.h>
#include <asm/segment.h>
#include <asm/unwind_hints.h>

/*
 * Flat 64-bit code and data, at __KERNEL_CS and __KERNEL_DS. They come with
 * Accessed set: setting it on first load is a locked write, a split lock
 * (#AC) if a descriptor crosses a cache line and a fault if the table is
 * read-only.
 */
#define MK_GDT_CS	0x00af9b000000ffff
#define MK_GDT_DS	0x00cf93000000ffff

#define COM1_DATA	0x3f8
#define COM1_LSR	0x3fd
#define COM1_LSR_THRE	0x20		/* transmit holding register empty */

	.section .text..multikernel_relocate, "ax"
	.code64

	.globl multikernel_relocate_kernel_start
multikernel_relocate_kernel_start:

/*
 * multikernel_relocate_kernel - Initial spawn boot trampoline
 *
 * Entered from a park cell, see mk_cell_park: at its physical address, on
 * the identity page table, with interrupts off and CR4.PGE and CR4.CET
 * clear.
 *
 * Args: %rdi=identity_cr3, %rsi=boot_params, %rdx=entry, %rcx=trampoline_phys
 * Exit: RDI=identity_cr3, RSI=boot_params, jumps to spawn kernel entry
 */
SYM_CODE_START_NOALIGN(multikernel_relocate_kernel)
	UNWIND_HINT_END_OF_STACK
	ENDBR

	movq	%rdi, %r13
	movq	%rsi, %r15
	movq	%rdx, %r14

	/* A stack at the top of this page, with the GDT's descriptor on it */
	movq	%rcx, %rsp
	andq	$~(PAGE_SIZE - 1), %rsp
	addq	$(PAGE_SIZE - 16), %rsp

	leaq	mk_gdt(%rip), %rax
	movw	$(mk_gdt_end - mk_gdt - 1), (%rsp)
	movq	%rax, 2(%rsp)
	lgdt	(%rsp)

	pushq	$__KERNEL_CS
	leaq	.Lcs_reloaded(%rip), %rax
	pushq	%rax
	lretq

.Lcs_reloaded:
	ANNOTATE_NOENDBR
	UNWIND_HINT_END_OF_STACK

	movl	$__KERNEL_DS, %eax
	movl	%eax, %ds
	movl	%eax, %es
	movl	%eax, %ss
	xorl	%eax, %eax
	movl	%eax, %fs
	movl	%eax, %gs

	xorl	%edx, %edx
	movl	$MSR_GS_BASE, %ecx
	wrmsr
	movl	$MSR_KERNEL_GS_BASE, %ecx
	wrmsr
	movl	$MSR_FS_BASE, %ecx
	wrmsr

	/*
	 * Clearing CR0.WP is a #GP while CR4.CET is set, which it is not:
	 * this CPU comes from its park cell, see mk_cell_park.
	 */
	movq	%cr0, %rax
	andq	$~(X86_CR0_AM | X86_CR0_WP | X86_CR0_TS | X86_CR0_EM), %rax
	orl	$(X86_CR0_PG | X86_CR0_PE), %eax
	movq	%rax, %cr0

	movq	%cr4, %rax
	andl	$(X86_CR4_PAE | X86_CR4_LA57), %eax
	movq	%rax, %cr4

	movq	%cr3, %rax
	movq	%rax, %cr3

	cld
	movq	%r13, %rdi
	movq	%r15, %rsi
	xorl	%eax, %eax
	xorl	%ebx, %ebx
	xorl	%ecx, %ecx
	xorl	%edx, %edx
	xorl	%ebp, %ebp

	ANNOTATE_RETPOLINE_SAFE
	jmp	*%r14
SYM_CODE_END(multikernel_relocate_kernel)

/*
 * mk_secondary_trampoline - Secondary CPU wakeup trampoline
 *
 * Entered from a park cell like multikernel_relocate_kernel, so the
 * switch to identity_cr3 and the jump to trampoline_phys are behind us.
 * What is left is the switch to the page table of the kernel we join,
 * which maps this code at its physical address too.
 *
 * Args: %rdi=identity_cr3, %rsi=entry, %rdx=unused, %rcx=stack,
 *       %r8=trampoline_phys, %r9=spawn_cr3
 */
SYM_CODE_START_NOALIGN(mk_secondary_trampoline)
	UNWIND_HINT_END_OF_STACK
	ENDBR

	movq	%r9, %cr3
	movq	%cr3, %rax
	movq	%rax, %cr3

	/* The stack is mapped from here on */
	movq	%rcx, %rsp
	xorq	%rbp, %rbp

	/*
	 * The entry expects the segment bases INIT leaves, and a paranoid
	 * entry (NMI) before cpu_init() trusts KERNEL_GS_BASE.
	 */
	xorl	%eax, %eax
	xorl	%edx, %edx
	movl	$MSR_GS_BASE, %ecx
	wrmsr
	movl	$MSR_KERNEL_GS_BASE, %ecx
	wrmsr
	movl	$MSR_FS_BASE, %ecx
	wrmsr

	/*
	 * The entry is NOENDBR. That is fine, as the park cell disarmed
	 * IBT, and the kernel we join arms it again for this CPU in
	 * cpu_init().
	 */
	ANNOTATE_RETPOLINE_SAFE
	jmp	*%rsi
SYM_CODE_END(mk_secondary_trampoline)

/*
 * mk_cell_park - Wait in this CPU's park table cell
 *
 * Copied once into the park table's code page, which no kernel ever
 * rewrites, and entered by any kernel at its physical address, on that
 * kernel's init_mm page table. Runs with interrupts disabled on the park
 * table's page table, which maps the table and nothing else, so nothing
 * of the kernel that parked us is in use once the cell reads PARKED.
 *
 * A command is claimed by swapping the cell word from (PARKED, cmd) to
 * (RUNNING, NONE), after its arguments are in registers. The CPU then
 * switches to the waker's identity page table, which maps this page
 * too, and jumps to the waker's trampoline.
 *
 * Args: %rdi=park_cr3, %rsi=cell_phys, %rdx=mwait_usable
 */
	.balign 16
	.globl mk_cell_park_start
mk_cell_park_start:
SYM_CODE_START_NOALIGN(mk_cell_park)
	UNWIND_HINT_END_OF_STACK
	ENDBR

	cli

	movq	%rsi, %r12		/* cell */
	movq	%rdx, %r15		/* MWAIT usable */

	/*
	 * Drop CET with PGE: IBT is armed for the kernel that parks us, and
	 * the trampoline of the kernel that wakes us has ENDBR only if that
	 * one is built with IBT too. Disarm it in the MSR as well: a kernel
	 * without IBT sets CR4.CET again on a secondary, for shadow stacks,
	 * before it looks at the MSR. Only a CPU with CR4.CET has the MSR.
	 */
	movq	%cr4, %rax
	testl	$X86_CR4_CET, %eax
	jz	1f
	movl	$MSR_IA32_S_CET, %ecx
	xorl	%eax, %eax
	xorl	%edx, %edx
	wrmsr
	movq	%cr4, %rax
1:	andq	$~(X86_CR4_PGE | X86_CR4_CET), %rax
	movq	%rax, %cr4

	movq	%rdi, %cr3
	movq	%cr3, %rax
	movq	%rax, %cr3

	/*
	 * The descriptor tables of the kernel that parked us are not
	 * mapped here. Use the cell's own, so that a stray fault stops
	 * this CPU and an NMI returns to the wait loop.
	 */
	leaq	PAGE_SIZE - 64(%r12), %rsp

	leaq	MK_CELL_gdt_entries(%r12), %rdi
	movq	$0, (%rdi)
	movq	$0, 8(%rdi)
	movabsq	$MK_GDT_CS, %rax
	movq	%rax, 16(%rdi)
	movabsq	$MK_GDT_DS, %rax
	movq	%rax, 24(%rdi)
	leaq	MK_CELL_gdt(%r12), %rdx
	movw	$(4 * 8 - 1), (%rdx)
	movq	%rdi, 2(%rdx)
	lgdt	(%rdx)

	leaq	mk_cell_park_fault(%rip), %rax
	leaq	MK_CELL_idt_entries(%r12), %rdi
	movl	$32, %ecx
1:	movw	%ax, (%rdi)		/* offset 15:0 */
	movw	$__KERNEL_CS, 2(%rdi)
	movb	$0, 4(%rdi)		/* no IST */
	movb	$0x8e, 5(%rdi)		/* present, DPL0, interrupt gate */
	movq	%rax, %rdx
	shrq	$16, %rdx
	movw	%dx, 6(%rdi)		/* offset 31:16 */
	shrq	$16, %rdx
	movl	%edx, 8(%rdi)		/* offset 63:32 */
	movl	$0, 12(%rdi)
	addq	$16, %rdi
	decl	%ecx
	jnz	1b

	leaq	mk_cell_park_nmi(%rip), %rax
	leaq	MK_CELL_idt_entries + 2 * 16(%r12), %rdi
	movw	%ax, (%rdi)
	movq	%rax, %rdx
	shrq	$16, %rdx
	movw	%dx, 6(%rdi)
	shrq	$16, %rdx
	movl	%edx, 8(%rdi)

	leaq	MK_CELL_idt_entries(%r12), %rax
	leaq	MK_CELL_idt(%r12), %rdx
	movw	$(32 * 16 - 1), (%rdx)
	movq	%rax, 2(%rdx)
	lidt	(%rdx)

	movq	$MK_PARK_PARKED, MK_CELL_word(%r12)

.Lcell_wait:
	movl	MK_CELL_cmd(%r12), %eax
	testl	%eax, %eax
	jnz	.Lcell_pending

	testq	%r15, %r15
	jz	.Lcell_relax

	leaq	MK_CELL_word(%r12), %rax
	xorl	%ecx, %ecx
	xorl	%edx, %edx
	monitor
	movl	MK_CELL_cmd(%r12), %eax
	testl	%eax, %eax
	jnz	.Lcell_pending
	xorl	%eax, %eax
	xorl	%ecx, %ecx
	mwait
	jmp	.Lcell_wait

.Lcell_relax:
	pause
	jmp	.Lcell_wait

.Lcell_pending:
	cmpl	$MK_PARK_CMD_BOOT, %eax
	je	.Lcell_boot
	cmpl	$MK_PARK_CMD_SECONDARY, %eax
	je	.Lcell_secondary
	jmp	.Lcell_relax

.Lcell_boot:
	/*
	 * multikernel_relocate_kernel(identity_cr3, boot_params, entry,
	 *                             trampoline_phys)
	 */
	movq	MK_CELL_arg + 0 * 8(%r12), %rdi
	movq	MK_CELL_arg + 1 * 8(%r12), %rsi
	movq	MK_CELL_arg + 2 * 8(%r12), %rdx
	movq	MK_CELL_arg + 3 * 8(%r12), %rcx
	movq	%rcx, %r11
	movabsq	$((MK_PARK_CMD_BOOT << 32) | MK_PARK_PARKED), %rax
	jmp	.Lcell_claim

.Lcell_secondary:
	/*
	 * mk_secondary_trampoline(identity_cr3, entry, unused, stack,
	 *                         trampoline_phys, spawn_cr3)
	 */
	movq	MK_CELL_arg + 0 * 8(%r12), %rdi
	movq	MK_CELL_arg + 1 * 8(%r12), %rsi
	movq	MK_CELL_arg + 2 * 8(%r12), %rdx
	movq	MK_CELL_arg + 3 * 8(%r12), %rcx
	movq	MK_CELL_arg + 4 * 8(%r12), %r8
	movq	MK_CELL_arg + 5 * 8(%r12), %r9
	movq	%r8, %r11
	movabsq	$((MK_PARK_CMD_SECONDARY << 32) | MK_PARK_PARKED), %rax

.Lcell_claim:
	/* (PARKED, cmd) -> (RUNNING, NONE); a waker that revoked first wins */
	xorl	%r10d, %r10d
	lock cmpxchgq %r10, MK_CELL_word(%r12)
	jnz	.Lcell_wait

	movq	%rdi, %cr3
	ANNOTATE_RETPOLINE_SAFE
	jmp	*%r11
SYM_CODE_END(mk_cell_park)

/*
 * A stray fault while parked stops this CPU; the machine keeps running.
 * Nothing else can report it, so put a marker straight on COM1.
 */
SYM_CODE_START_LOCAL_NOALIGN(mk_cell_park_fault)
	UNWIND_HINT_END_OF_STACK
	ENDBR
	cli

	leaq	mk_cell_park_msg(%rip), %rsi
1:	lodsb
	testb	%al, %al
	jz	3f
	movb	%al, %ah
	movw	$COM1_LSR, %dx
2:	inb	%dx, %al
	testb	$COM1_LSR_THRE, %al
	jz	2b
	movw	$COM1_DATA, %dx
	movb	%ah, %al
	outb	%al, %dx
	jmp	1b

3:	hlt
	jmp	3b
SYM_CODE_END(mk_cell_park_fault)

/* An NMI, such as a force halt aimed at a CPU already parked, resumes the wait */
SYM_CODE_START_LOCAL_NOALIGN(mk_cell_park_nmi)
	UNWIND_HINT_END_OF_STACK
	ENDBR
	iretq
SYM_CODE_END(mk_cell_park_nmi)

	.section .data..multikernel_relocate, "a"

	.balign 16
mk_gdt:
	.quad	0
	.quad	0
	.quad	MK_GDT_CS
	.quad	MK_GDT_DS
mk_gdt_end:

	/* The park code page copy reaches this at its link-time offset */
mk_cell_park_msg:
	.asciz	"\r\nmultikernel: fault while parked, CPU halted\r\n"

	.globl mk_cell_park_end
mk_cell_park_end:

	.globl multikernel_relocate_kernel_end
multikernel_relocate_kernel_end:

	/* Where a spawn of this kernel enters; it also marks one that can be */
	.section .note.multikernel, "a"
	.balign 4
	.long	2f - 1f
	.long	4f - 3f
	.long	0x4d4b
1:	.asciz	"Linux"
2:	.balign 4
3:	.quad	startup_64 - __START_KERNEL_map
4:	.balign 4
