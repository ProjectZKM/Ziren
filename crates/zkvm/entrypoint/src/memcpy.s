// memcpy for the MIPS32 little-endian zkVM guest.
//
//   $4 = dst, $5 = src, $6 = n; returns dst in $2.  Clobbers $1, $3, $7 to $10.
//
// Every instruction is a proved cycle, delay slots included, so the common
// case (both pointers word-aligned) copies each 32 bytes with one U256_COPY
// call, the chip's row for the eight words and four instructions, and the
// delay slots carry work.  The two ranges are equal, and then nothing is
// copied, or do not overlap, so neither do the two slots of a call.  Ranges
// that overlap in part are undefined for memcpy: less than 32 bytes apart,
// the call halts.  With a pointer that is not word-aligned, a copy below 16
// bytes is two or four unaligned words that may overlap, all
// loaded before the first store; a longer one stores up to the first word
// boundary of the destination with one swr, reads the source with lwl/lwr
// into word stores, and ends with one swl.  No byte outside the two ranges
// is written, and no word that holds no byte of them is read.  Stores go in
// ascending address order from 16 bytes.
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
	# a call halts on two slots that overlap, so a range copied onto itself,
	# which the compiler may ask for, returns here
	beq	$4, $5, .Lmemcpy_ret
	subu	$3, $6, $7
	addu	$3, $5, $3
	# each 32 bytes in one U256_COPY call (x = $4, y = $5), which leaves $2
	# holding the call's code; dst is kept in $8.  Inside an unconstrained
	# block, where the call is refused, the words are copied one by one.
	lui	$8, %hi(ZKM_UNCONSTRAINED)
	lw	$8, %lo(ZKM_UNCONSTRAINED)($8)
	bnez	$8, .Lmemcpy_w32
	move	$8, $2
	lui	$2, 0x0101
	ori	$2, $2, 0x0040
.Lmemcpy_a32:
	syscall
	addiu	$5, $5, 32
	bne	$5, $3, .Lmemcpy_a32
	addiu	$4, $4, 32
	beqz	$7, .Lmemcpy_ret
	move	$2, $8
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
.Lmemcpy_w32:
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
	bne	$5, $3, .Lmemcpy_w32
	addiu	$4, $4, 32
	bnez	$7, .Lmemcpy_a16
	nop
	jr	$ra
	nop
.Lmemcpy_unaligned:
	sltiu	$1, $6, 16
	bnez	$1, .Lmemcpy_small
	andi	$1, $4, 3
	beqz	$1, .Lmemcpy_dst_aligned
	addiu	$3, $zero, 4
	# the bytes up to the first word boundary of dst, out of the first source word
	lwl	$7, 3($5)
	lwr	$7, 0($5)
	subu	$3, $3, $1
	swr	$7, 0($4)
	addu	$5, $5, $3
	subu	$6, $6, $3
	addu	$4, $4, $3
.Lmemcpy_dst_aligned:
	andi	$1, $5, 3
	beqz	$1, .Lmemcpy_aligned
	nop
	# dst word-aligned, src not, $6 bytes left, 13 or more
	sltiu	$1, $6, 16
	bnez	$1, .Lmemcpy_u8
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
.Lmemcpy_u8:
	# $7 bytes left, below 16
	andi	$1, $7, 8
	beqz	$1, .Lmemcpy_u4
	andi	$3, $7, 4
	lwl	$1, 3($5)
	lwr	$1, 0($5)
	sw	$1, 0($4)
	lwl	$1, 7($5)
	lwr	$1, 4($5)
	sw	$1, 4($4)
	addiu	$5, $5, 8
	addiu	$4, $4, 8
.Lmemcpy_u4:
	beqz	$3, .Lmemcpy_tail
	andi	$7, $7, 3
	lwl	$1, 3($5)
	lwr	$1, 0($5)
	sw	$1, 0($4)
	addiu	$5, $5, 4
	addiu	$4, $4, 4
.Lmemcpy_tail:
	# $7 bytes left, below 4: the top bytes of the last source word
	beqz	$7, .Lmemcpy_ret
	addu	$5, $5, $7
	addu	$4, $4, $7
	lwl	$1, -1($5)
	lwr	$1, -4($5)
	jr	$ra
	swl	$1, -1($4)
.Lmemcpy_small:
	# below 16 bytes
	sltiu	$1, $6, 4
	bnez	$1, .Lmemcpy_bytes
	addu	$3, $5, $6
	sltiu	$1, $6, 9
	lwl	$8, 3($5)
	lwr	$8, 0($5)
	lwl	$9, -1($3)
	lwr	$9, -4($3)
	bnez	$1, .Lmemcpy_small_store
	addu	$7, $4, $6
	# 9 to 15 bytes: the second word and the one before the last as well
	lwl	$1, 7($5)
	lwr	$1, 4($5)
	lwl	$10, -5($3)
	lwr	$10, -8($3)
	swl	$1, 7($4)
	swr	$1, 4($4)
	swl	$10, -5($7)
	swr	$10, -8($7)
.Lmemcpy_small_store:
	swl	$8, 3($4)
	swr	$8, 0($4)
	swl	$9, -1($7)
	jr	$ra
	swr	$9, -4($7)
.Lmemcpy_bytes:
	# below 4 bytes, $3 = the end of src
	beqz	$6, .Lmemcpy_ret
	addiu	$1, $6, -1
	lbu	$8, 0($5)
	beqz	$1, .Lmemcpy_ret
	sb	$8, 0($4)
	lbu	$8, 1($5)
	lbu	$9, -1($3)
	addu	$7, $4, $6
	sb	$8, 1($4)
	jr	$ra
	sb	$9, -1($7)
	.set	at
	.set	macro
	.set	reorder
	.end	memcpy
	.size	memcpy, .-memcpy
