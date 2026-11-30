/* Known-answer probe for the x86 instruction decoder: decode fixed encodings, print what it found. */
#include <stdio.h>
#include <asm/insn.h>

static void show(const char *name, const unsigned char *b, int n, enum insn_mode m)
{
	struct insn insn;
	int ret = insn_decode(&insn, b, n, m);

	if (ret < 0) {
		printf("%s: error\n", name);
		return;
	}
	printf("%s: len=%d op=0x%x modrm=0x%x imm=0x%x disp=%d rip=%d\n", name, insn.length,
	       (unsigned)insn.opcode.bytes[0], (unsigned)insn.modrm.value,
	       (unsigned)insn.immediate.value, insn.displacement.value, insn_rip_relative(&insn));
}

int main(void)
{
	static const unsigned char mov[] = { 0x48, 0x89, 0xe5 };
	static const unsigned char nop5[] = { 0x0f, 0x1f, 0x44, 0x00, 0x00 };
	static const unsigned char call[] = { 0xe8, 0x10, 0x00, 0x00, 0x00 };
	static const unsigned char ret[] = { 0xc3 };
	static const unsigned char lea[] = { 0x48, 0x8d, 0x05, 0x78, 0x56, 0x34, 0x12 };
	static const unsigned char mov16[] = { 0x66, 0xb8, 0x34, 0x12 };
	static const unsigned char trunc[] = { 0x48, 0xb8, 0x01, 0x02 };

	show("mov rbp,rsp", mov, sizeof(mov), INSN_MODE_64);
	show("nopl 0(rax,rax)", nop5, sizeof(nop5), INSN_MODE_64);
	show("call rel32", call, sizeof(call), INSN_MODE_64);
	show("ret", ret, sizeof(ret), INSN_MODE_64);
	show("lea rip-rel", lea, sizeof(lea), INSN_MODE_64);
	show("mov ax,imm16 (32-bit)", mov16, sizeof(mov16), INSN_MODE_32);
	show("truncated movabs", trunc, sizeof(trunc), INSN_MODE_64);
	return 0;
}
