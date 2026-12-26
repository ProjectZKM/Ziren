// memset for the MIPS32 little-endian zkVM guest.
//
//   $4 = dst, $5 = byte, $6 = n; returns dst in $2.  Clobbers $1, $3, $7, $8.
//
// Every instruction is a proved cycle, delay slots included.  A word-aligned
// destination, the common case, takes 10 instructions per 32 bytes, and a
// zero fill of 64 bytes or more one U256_SET call and two instructions; a
// zero fill skips building the fill word.  Below 16 bytes the fill is two or four
// unaligned word stores that may overlap, for every alignment; from 16 bytes
// a destination that is not word-aligned takes one swr up to the first word
// boundary.  No byte outside the range is written.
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
	sltiu	$1, $6, 16
	bnez	$1, .Lmemset_small
	move	$2, $4
	andi	$1, $4, 3
	bnez	$1, .Lmemset_unaligned
	andi	$5, $5, 255
	# $4 word-aligned, 16 bytes or more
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
	bnez	$5, .Lmemset_32
	addu	$3, $4, $3
	# a zero fill of 64 bytes or more sets each 32 bytes with one U256_SET
	# call of the value 0 ($5), which leaves $2 holding the call's code; dst
	# is kept in $8 and $1 is the last slot.  Inside an unconstrained block,
	# where the call is refused, the words are stored one by one.
	sltiu	$1, $6, 64
	bnez	$1, .Lmemset_32
	lui	$8, %hi(ZKM_UNCONSTRAINED)
	lw	$8, %lo(ZKM_UNCONSTRAINED)($8)
	bnez	$8, .Lmemset_32
	addiu	$1, $3, -32
	move	$8, $2
	lui	$2, 0x0101
	ori	$2, $2, 0x0042
.Lmemset_z32:
	syscall
	bne	$4, $1, .Lmemset_z32
	addiu	$4, $4, 32
	b	.Lmemset_16
	move	$2, $8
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
.Lmemset_unaligned:
	# $1 = dst mod 4, not 0, 16 bytes or more
	beqz	$5, .Lmemset_head
	addiu	$3, $zero, 4
	sll	$7, $5, 8
	or	$5, $5, $7
	sll	$7, $5, 16
	or	$5, $5, $7
.Lmemset_head:
	# the bytes up to the first word boundary
	swr	$5, 0($4)
	subu	$3, $3, $1
	addu	$4, $4, $3
	subu	$6, $6, $3
	b	.Lmemset_words
	sltiu	$1, $6, 32
.Lmemset_small:
	# below 16 bytes
	sltiu	$1, $6, 4
	bnez	$1, .Lmemset_bytes
	addu	$3, $4, $6
	andi	$5, $5, 255
	beqz	$5, .Lmemset_small_fill
	sltiu	$1, $6, 9
	sll	$7, $5, 8
	or	$5, $5, $7
	sll	$7, $5, 16
	or	$5, $5, $7
.Lmemset_small_fill:
	swl	$5, 3($4)
	swr	$5, 0($4)
	swl	$5, -1($3)
	bnez	$1, .Lmemset_ret
	swr	$5, -4($3)
	swl	$5, 7($4)
	swr	$5, 4($4)
	swl	$5, -5($3)
	jr	$ra
	swr	$5, -8($3)
.Lmemset_bytes:
	# below 4 bytes, $3 = the end
	beqz	$6, .Lmemset_ret
	sltiu	$1, $6, 3
	beqz	$1, .Lmemset_three
	sb	$5, 0($4)
	jr	$ra
	sb	$5, -1($3)
.Lmemset_three:
	sb	$5, 1($4)
	jr	$ra
	sb	$5, 2($4)
	.set	at
	.set	macro
	.set	reorder
	.end	memset
	.size	memset, .-memset
