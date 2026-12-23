// memset for the MIPS32 little-endian zkVM guest.
//
//   $4 = dst, $5 = byte, $6 = n; returns dst in $2.  Clobbers $1, $3, $7.
//
// Every instruction is a proved cycle, delay slots included.  A word-aligned
// destination, the common case, takes 10 instructions per 32 bytes; a zero
// fill skips building the fill word.
	.text
	.globl	memset
	.p2align	2
	.type	memset,@function
	.set	nomicromips
	.set	nomips16
	.ent	memset
memset:
	.frame	$sp,0,$ra
	.mask	0x00000000,0
	.fmask	0x00000000,0
	.set	noreorder
	.set	nomacro
	.set	noat
	andi	$1, $4, 3
	bnez	$1, .Lmemset_head
	move	$2, $4
.Lmemset_aligned:
	# $4 word-aligned, $6 bytes left
	andi	$5, $5, 255
	beqz	$5, .Lmemset_words
	sltiu	$1, $6, 32
	sll	$3, $5, 8
	or	$5, $5, $3
	sll	$3, $5, 16
	or	$5, $5, $3
.Lmemset_words:
	# $5 = the fill word, $1 = (n < 32)
	bnez	$1, .Lmemset_16
	andi	$7, $6, 31
	subu	$3, $6, $7
	addu	$3, $4, $3
.Lmemset_32:
	sw	$5, 0($4)
	sw	$5, 4($4)
	sw	$5, 8($4)
	sw	$5, 12($4)
	sw	$5, 16($4)
	sw	$5, 20($4)
	sw	$5, 24($4)
	addiu	$4, $4, 32
	bne	$4, $3, .Lmemset_32
	sw	$5, -4($4)
.Lmemset_16:
	# $7 bytes left, below 32
	andi	$1, $7, 16
	beqz	$1, .Lmemset_8
	andi	$3, $7, 8
	sw	$5, 0($4)
	sw	$5, 4($4)
	sw	$5, 8($4)
	sw	$5, 12($4)
	addiu	$4, $4, 16
.Lmemset_8:
	beqz	$3, .Lmemset_4
	andi	$1, $7, 4
	sw	$5, 0($4)
	sw	$5, 4($4)
	addiu	$4, $4, 8
.Lmemset_4:
	beqz	$1, .Lmemset_2
	andi	$3, $7, 3
	sw	$5, 0($4)
	addiu	$4, $4, 4
.Lmemset_2:
	# $3 bytes left, below 4
	beqz	$3, .Lmemset_ret
	andi	$1, $3, 2
	beqz	$1, .Lmemset_1
	andi	$3, $3, 1
	sh	$5, 0($4)
	addiu	$4, $4, 2
.Lmemset_1:
	beqz	$3, .Lmemset_ret
	nop
	jr	$ra
	sb	$5, 0($4)
.Lmemset_ret:
	jr	$ra
	nop
.Lmemset_head:
	# byte stores until dst is word-aligned
	beqz	$6, .Lmemset_ret
	nop
	sb	$5, 0($4)
	addiu	$6, $6, -1
	addiu	$4, $4, 1
	andi	$1, $4, 3
	bnez	$1, .Lmemset_head
	nop
	b	.Lmemset_aligned
	nop
	.set	at
	.set	macro
	.set	reorder
	.end	memset
	.size	memset, .-memset
