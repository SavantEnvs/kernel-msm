/* Fuzz libfdt's overlay engine (scripts/dtc/libfdt/fdt_overlay.c: fixups, local fixups, phandle
 * renumbering, __symbols__ merge), which the bootloader and the kernel's of_overlay users run on
 * overlay blobs (.dtbo) supplied next to the base tree.
 * Input layout: 4-byte big-endian length N of the base blob, N bytes base DTB, the rest overlay DTBO. */
#include <libfdt.h>
#include <limits.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

/* libfdt only promises memory-safe reads on a blob that passed fdt_check_full() (libfdt.h:337; the
 * function lives in upstream dtc's fdt_check.c, which this tree does not ship, so it is reproduced
 * here step for step). fdt_check_header() alone does not check the memory-reserve terminator, that
 * the structure block is a balanced node/property sequence, or the 8/4-byte alignment the DT spec
 * (section 5.2) requires of off_mem_rsvmap/off_dt_struct (libfdt then makes misaligned loads). */
static int check_full(const void *fdt, size_t bufsize)
{
	int err, offset, nextoffset = 0;
	uint32_t tag;
	unsigned int depth = 0;
	const void *prop;
	const char *propname;
	int expect_end = 0;

	if (bufsize < FDT_V17_SIZE)
		return -FDT_ERR_TRUNCATED;
	err = fdt_check_header(fdt);
	if (err)
		return err;
	if (fdt_totalsize(fdt) > bufsize)
		return -FDT_ERR_TRUNCATED;
	if ((fdt_off_mem_rsvmap(fdt) & 7) || (fdt_off_dt_struct(fdt) & 3))
		return -FDT_ERR_BADLAYOUT;

	err = fdt_num_mem_rsv(fdt);
	if (err < 0)
		return err;

	while (1) {
		offset = nextoffset;
		tag = fdt_next_tag(fdt, offset, &nextoffset);
		if (nextoffset < 0)
			return nextoffset;
		if (expect_end && tag != FDT_END)
			return -FDT_ERR_BADSTRUCTURE;

		switch (tag) {
		case FDT_NOP:
			break;
		case FDT_END:
			return depth ? -FDT_ERR_BADSTRUCTURE : 0;
		case FDT_BEGIN_NODE:
			depth++;
			if (depth > INT_MAX)
				return -FDT_ERR_BADSTRUCTURE;
			if (depth == 1) {
				int len;
				const char *name = fdt_get_name(fdt, offset, &len);

				if (!name)
					return len;
				if (*name || len)
					return -FDT_ERR_BADSTRUCTURE;
			}
			break;
		case FDT_END_NODE:
			if (depth == 0)
				return -FDT_ERR_BADSTRUCTURE;
			depth--;
			if (depth == 0)
				expect_end = 1;
			break;
		case FDT_PROP:
			prop = fdt_getprop_by_offset(fdt, offset, &propname, &err);
			if (!prop)
				return err;
			break;
		default:
			return -FDT_ERR_INTERNAL;
		}
	}
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	size_t nbase, nover;
	void *base = NULL, *over = NULL, *in = NULL;
	int bsize, n, depth = 0, off;

	if (size < 4)
		return -1;
	nbase = ((size_t)data[0] << 24) | (data[1] << 16) | (data[2] << 8) | data[3];
	if (nbase > size - 4)
		return -1;
	nover = size - 4 - nbase;
	if (nbase < FDT_V17_SIZE || nover < FDT_V17_SIZE)
		return -1;

	/* fdt_overlay_apply() needs room to grow the base (libfdt.h: "the base device tree must have
	 * enough room"), so open it into a larger buffer. */
	bsize = (int)nbase * 2 + 4096;
	/* Blobs live in their own (8-byte aligned) buffers, as a loader reading them from storage would
	 * have them; data + 4 is not aligned for the 64-bit memory-reserve entries. */
	base = malloc(bsize);
	over = malloc(nover);
	in = malloc(nbase);
	if (!base || !over || !in)
		goto out;
	memcpy(in, data + 4, nbase);
	memcpy(over, data + 4 + nbase, nover);
	if (check_full(in, nbase) || check_full(over, nover))
		goto reject;
	if (fdt_open_into(in, base, bsize))
		goto reject;

	if (fdt_overlay_apply(base, over) == 0) {
		/* The merged tree must still be walkable. */
		for (off = fdt_next_node(base, -1, &depth), n = 0; off >= 0 && depth >= 0;
		     off = fdt_next_node(base, off, &depth), n++)
			(void)fdt_get_phandle(base, off);
		(void)fdt_path_offset(base, "/__symbols__");
	}
out:
	free(in);
	free(base);
	free(over);
	return 0;
reject:
	free(in);
	free(base);
	free(over);
	return -1;
}
