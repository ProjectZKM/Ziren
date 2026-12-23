// memcpy for the MIPS32 little-endian zkVM guest.
//
//   $4 = dst, $5 = src, $6 = n; returns dst in $2.  Clobbers $1, $3, $7.
//
// Every instruction is a proved cycle, delay slots included, so the common
// case (both pointers word-aligned) runs 19 instructions per 32 bytes and
// the delay slots carry work.  A source that is not word-aligned is read
// with lwl/lwr straight into word stores once the destination is aligned.
// Bytes are copied in ascending address order.
	.text
	.globl	memcpy
	.p2align	2
	.type	memcpy,@function
	.set	nomicromips
	.set	nomips16
	.ent	memcpy
memcpy:
	.frame	$sp,0,$ra
	.mask	0x00000000,0
	.fmask	0x00000000,0
	.set	noreorder
	.set	nomacro
	.set	noat
	or	$1, $4, $5
	andi	$1, $1, 3
	bnez	$1, .Lmemcpy_unaligned
	move	$2, $4
.Lmemcpy_aligned:
	# $4 and $5 word-aligned, $6 bytes left
	sltiu	$1, $6, 32
	bnez	$1, .Lmemcpy_a16
	andi	$7, $6, 31
	subu	$3, $6, $7
	addu	$3, $5, $3
.Lmemcpy_a32:
	lw	$1, 0($5)
	sw	$1, 0($4)
	lw	$1, 4($5)
	sw	$1, 4($4)
	lw	$1, 8($5)
	sw	$1, 8($4)
	lw	$1, 12($5)
	sw	$1, 12($4)
	lw	$1, 16($5)
	sw	$1, 16($4)
	lw	$1, 20($5)
	sw	$1, 20($4)
	lw	$1, 24($5)
	sw	$1, 24($4)
	lw	$1, 28($5)
	addiu	$5, $5, 32
	sw	$1, 28($4)
	bne	$5, $3, .Lmemcpy_a32
	addiu	$4, $4, 32
	beqz	$7, .Lmemcpy_ret
	nop
.Lmemcpy_a16:
	# $7 bytes left, below 32
	andi	$1, $7, 16
	beqz	$1, .Lmemcpy_a8
	andi	$3, $7, 8
	lw	$1, 0($5)
	sw	$1, 0($4)
	lw	$1, 4($5)
	sw	$1, 4($4)
	lw	$1, 8($5)
	sw	$1, 8($4)
	lw	$1, 12($5)
	sw	$1, 12($4)
	addiu	$5, $5, 16
	addiu	$4, $4, 16
.Lmemcpy_a8:
	beqz	$3, .Lmemcpy_a4
	andi	$1, $7, 4
	lw	$3, 0($5)
	sw	$3, 0($4)
	lw	$3, 4($5)
	sw	$3, 4($4)
	addiu	$5, $5, 8
	addiu	$4, $4, 8
.Lmemcpy_a4:
	beqz	$1, .Lmemcpy_a2
	andi	$3, $7, 3
	lw	$1, 0($5)
	sw	$1, 0($4)
	addiu	$5, $5, 4
	addiu	$4, $4, 4
.Lmemcpy_a2:
	# $3 bytes left, below 4
	beqz	$3, .Lmemcpy_ret
	andi	$1, $3, 2
	beqz	$1, .Lmemcpy_a1
	andi	$3, $3, 1
	lhu	$1, 0($5)
	sh	$1, 0($4)
	addiu	$5, $5, 2
	addiu	$4, $4, 2
.Lmemcpy_a1:
	beqz	$3, .Lmemcpy_ret
	nop
	lbu	$1, 0($5)
	jr	$ra
	sb	$1, 0($4)
.Lmemcpy_ret:
	jr	$ra
	nop
.Lmemcpy_unaligned:
	andi	$1, $4, 3
	beqz	$1, .Lmemcpy_dst_aligned
	nop
.Lmemcpy_head:
	# byte copies until dst is word-aligned
	beqz	$6, .Lmemcpy_ret
	nop
	lbu	$1, 0($5)
	addiu	$5, $5, 1
	addiu	$6, $6, -1
	sb	$1, 0($4)
	addiu	$4, $4, 1
	andi	$1, $4, 3
	bnez	$1, .Lmemcpy_head
	nop
.Lmemcpy_dst_aligned:
	andi	$1, $5, 3
	beqz	$1, .Lmemcpy_aligned
	nop
	# dst word-aligned, src not
	sltiu	$1, $6, 16
	bnez	$1, .Lmemcpy_u4
	andi	$7, $6, 15
	subu	$3, $6, $7
	addu	$3, $5, $3
.Lmemcpy_u16:
	lwl	$1, 3($5)
	lwr	$1, 0($5)
	sw	$1, 0($4)
	lwl	$1, 7($5)
	lwr	$1, 4($5)
	sw	$1, 4($4)
	lwl	$1, 11($5)
	lwr	$1, 8($5)
	sw	$1, 8($4)
	lwl	$1, 15($5)
	lwr	$1, 12($5)
	addiu	$5, $5, 16
	sw	$1, 12($4)
	bne	$5, $3, .Lmemcpy_u16
	addiu	$4, $4, 16
.Lmemcpy_u4:
	# $7 bytes left, below 16
	sltiu	$1, $7, 4
	bnez	$1, .Lmemcpy_tail
	nop
.Lmemcpy_u4_loop:
	lwl	$1, 3($5)
	lwr	$1, 0($5)
	addiu	$5, $5, 4
	addiu	$7, $7, -4
	sw	$1, 0($4)
	sltiu	$1, $7, 4
	beqz	$1, .Lmemcpy_u4_loop
	addiu	$4, $4, 4
.Lmemcpy_tail:
	# $7 bytes left, below 4
	beqz	$7, .Lmemcpy_ret
	nop
.Lmemcpy_tail_loop:
	lbu	$1, 0($5)
	addiu	$5, $5, 1
	addiu	$7, $7, -1
	sb	$1, 0($4)
	bnez	$7, .Lmemcpy_tail_loop
	addiu	$4, $4, 1
	jr	$ra
	nop
	.set	at
	.set	macro
	.set	reorder
	.end	memcpy
	.size	memcpy, .-memcpy
