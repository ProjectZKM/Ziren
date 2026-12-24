// memcmp / bcmp for the MIPS32 little-endian zkVM guest.
//
//   $4 = a, $5 = b, $6 = n; returns in $2 zero when the ranges are equal, else
//   the difference of the first differing bytes.  Clobbers $1, $3, $7-$10.
//
// Every instruction is a proved cycle, delay slots included.  Word-aligned
// ranges are compared 16 bytes per iteration (16 instructions).  When either
// pointer is off a word boundary, each word is read with lwl/lwr instead, 16
// bytes per iteration (24 instructions): no byte outside the two ranges is
// read.  A word mismatch is settled by the byte loop, which then stops within
// four bytes.
//
// The word loop for such pointers costs the ranges it does not help: one
// below 16 bytes takes 2 instructions more than the byte loop alone, and a
// longer one that differs in its first word up to 8 more (16 bytes that
// differ in the first: 20 instructions against 12).
	.text
	.globl	memcmp
	.globl	bcmp
	.p2align	2
	.type	memcmp,@function
	.type	bcmp,@function
	.set	nomicromips
	.set	nomips16
	.ent	memcmp
memcmp:
bcmp:
	.frame	$sp,0,$ra
	.set	noreorder
	.set	nomacro
	.set	noat
	or	$1, $4, $5
	andi	$1, $1, 3
	bnez	$1, .Lmemcmp_unaligned
	sltiu	$1, $6, 16
	bnez	$1, .Lmemcmp_words
	andi	$3, $6, 15
	subu	$2, $6, $3
	addu	$2, $4, $2
.Lmemcmp_words4:
	# $2 = end of the 16-byte blocks of a, $3 = bytes after them
	lw	$7, 0($4)
	lw	$8, 0($5)
	bne	$7, $8, .Lmemcmp_byte_loop
	lw	$9, 4($4)
	lw	$10, 4($5)
	bne	$9, $10, .Lmemcmp_diff4
	lw	$7, 8($4)
	lw	$8, 8($5)
	bne	$7, $8, .Lmemcmp_diff8
	lw	$9, 12($4)
	lw	$10, 12($5)
	bne	$9, $10, .Lmemcmp_diff12
	addiu	$5, $5, 16
	addiu	$4, $4, 16
	bne	$4, $2, .Lmemcmp_words4
	nop
	move	$6, $3
.Lmemcmp_words:
	# both word-aligned, $6 bytes left, below 16
	sltiu	$1, $6, 4
	bnez	$1, .Lmemcmp_bytes
	nop
.Lmemcmp_word_loop:
	lw	$7, 0($4)
	lw	$8, 0($5)
	bne	$7, $8, .Lmemcmp_byte_loop
	nop
	addiu	$4, $4, 4
	addiu	$6, $6, -4
	sltiu	$1, $6, 4
	beqz	$1, .Lmemcmp_word_loop
	addiu	$5, $5, 4
.Lmemcmp_bytes:
	beqz	$6, .Lmemcmp_eq
	nop
.Lmemcmp_byte_loop:
	lbu	$7, 0($4)
	lbu	$8, 0($5)
	bne	$7, $8, .Lmemcmp_diff
	addiu	$6, $6, -1
	addiu	$4, $4, 1
	bnez	$6, .Lmemcmp_byte_loop
	addiu	$5, $5, 1
.Lmemcmp_eq:
	jr	$ra
	move	$2, $zero
.Lmemcmp_diff:
	jr	$ra
	subu	$2, $7, $8
.Lmemcmp_diff4:
	addiu	$4, $4, 4
	b	.Lmemcmp_byte_loop
	addiu	$5, $5, 4
.Lmemcmp_diff8:
	addiu	$4, $4, 8
	b	.Lmemcmp_byte_loop
	addiu	$5, $5, 8
.Lmemcmp_diff12:
	# the delay slot has already moved $5 past this block
	addiu	$4, $4, 12
	b	.Lmemcmp_byte_loop
	addiu	$5, $5, -4
.Lmemcmp_unaligned:
	# a pointer off a word boundary, $1 = whether fewer than 16 bytes
	bnez	$1, .Lmemcmp_bytes
	andi	$3, $6, 15
	subu	$2, $6, $3
	addu	$2, $4, $2
.Lmemcmp_unaligned4:
	# $2 = end of the 16-byte blocks of a, $3 = bytes after them
	lwl	$7, 3($4)
	lwr	$7, 0($4)
	lwl	$8, 3($5)
	lwr	$8, 0($5)
	bne	$7, $8, .Lmemcmp_byte_loop
	lwl	$9, 7($4)
	lwr	$9, 4($4)
	lwl	$10, 7($5)
	lwr	$10, 4($5)
	bne	$9, $10, .Lmemcmp_diff4
	lwl	$7, 11($4)
	lwr	$7, 8($4)
	lwl	$8, 11($5)
	lwr	$8, 8($5)
	bne	$7, $8, .Lmemcmp_diff8
	lwl	$9, 15($4)
	lwr	$9, 12($4)
	lwl	$10, 15($5)
	lwr	$10, 12($5)
	bne	$9, $10, .Lmemcmp_diff12
	addiu	$5, $5, 16
	addiu	$4, $4, 16
	bne	$4, $2, .Lmemcmp_unaligned4
	nop
	b	.Lmemcmp_bytes
	move	$6, $3
	.set	at
	.set	macro
	.set	reorder
	.end	memcmp
	.size	memcmp, .-memcmp
