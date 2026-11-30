/* Fuzz the kernel's boot config parser (lib/bootconfig.c, the bootconfig appended to the initrd),
 * built in userspace the way tools/bootconfig does, then walk the resulting tree like the kernel's
 * consumers (init/main.c: xbc_make_cmdline / setup_boot_config) do. */
#include <stdint.h>
#include <linux/bootconfig.h>
#include <stdlib.h>
#include <string.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	const char *msg, *val;
	char key[XBC_KEYLEN_MAX];
	struct xbc_node *leaf, *vnode, *child, *knode;
	int pos, ret;
	char *buf;

	/* xbc_init() takes a writable, NUL-terminated string (lib/bootconfig.c, xbc_init comment),
	 * which it tokenizes in place and keeps referencing until xbc_destroy_all(). */
	buf = malloc(size + 1);
	if (!buf)
		return 0;
	memcpy(buf, data, size);
	buf[size] = '\0';

	ret = xbc_init(buf, &msg, &pos);
	if (ret < 0) {
		free(buf);
		return -1;
	}

	xbc_for_each_key_value(leaf, val) {
		ret = xbc_node_compose_key(leaf, key, sizeof(key));
		if (ret < 0)
			continue;
		(void)xbc_find_node(key);
		(void)xbc_find_value(key, &vnode);
		vnode = xbc_node_get_child(leaf);
		if (vnode && xbc_node_is_array(vnode))
			xbc_array_for_each_value(vnode, val)
				(void)strlen(val);
	}

	xbc_node_for_each_child(xbc_root_node(), child) {
		xbc_node_for_each_subkey(child, leaf)
			(void)xbc_node_get_data(leaf);
		(void)xbc_node_compose_key_after(xbc_root_node(), child, key, sizeof(key));
	}

	/* What init/main.c does: kernel.* and init.* subtrees become the command line. */
	knode = xbc_find_node("kernel");
	if (knode)
		xbc_node_for_each_key_value(knode, leaf, val) {
			if (xbc_node_compose_key_after(knode, leaf, key, sizeof(key)) < 0)
				continue;
			vnode = xbc_node_get_child(leaf);
			if (vnode)
				xbc_array_for_each_value(vnode, val)
					(void)strlen(val);
		}

	xbc_destroy_all();
	free(buf);
	return 0;
}
