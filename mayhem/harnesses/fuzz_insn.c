/* Fuzz the kernel's x86 instruction decoder (arch/x86/lib/insn.c + inat.c, synced verbatim into
 * tools/arch/x86/lib), which kprobes/uprobes, UMIP, SEV-ES #VC handling and the MMIO emulator run on
 * instruction bytes fetched from user or guest memory. The first input byte selects 32/64-bit mode;
 * the rest is decoded instruction by instruction, the way insn_sanity/objtool walk a text section. */
#include <stdint.h>
#include <stddef.h>
#include <asm/insn.h>
#include <asm/inat.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	enum insn_mode mode;
	struct insn insn;
	size_t off;
	volatile unsigned long sink = 0;

	if (size < 1)
		return -1;
	mode = (data[0] & 1) ? INSN_MODE_64 : INSN_MODE_32;
	data++; size--;

	for (off = 0; off < size;) {
		int left = (int)(size - off), ret;

		ret = insn_decode(&insn, data + off, left, mode);
		if (ret < 0 || !insn.length) {
			off++;		/* undecodable byte: resync on the next one, like objtool does */
			continue;
		}
		sink += (unsigned)insn.opcode.value + (unsigned)insn.modrm.value + (unsigned)insn.sib.value;
		sink += (unsigned)insn.displacement.value + (unsigned)insn.immediate.value +
			(unsigned)insn.immediate2.value;
		sink += (unsigned)insn_rip_relative(&insn) + (unsigned)insn_is_avx(&insn) +
			(unsigned)insn_has_emulate_prefix(&insn);
		sink += (unsigned)insn_offset_rex_prefix(&insn) + (unsigned)insn_offset_vex_prefix(&insn);
		sink += (unsigned)inat_is_group(insn.attr) + (unsigned)inat_has_modrm(insn.attr);
		off += insn.length;
	}
	(void)sink;
	return 0;
}
