// SPDX-License-Identifier: GPL-2.0-or-later

#include <libnvme.h>

#include <shared/uint128-util.h>

#include "lm-print.h"
#include "nvme-print.h"

#define lm_print(name, flags, ...) \
	nvme_print_decoder(lm_print_ops(flags), name, true, flags, \
			   ##__VA_ARGS__)

static struct lm_print_ops *lm_print_ops(nvme_print_flags_t flags)
{
	struct lm_print_ops *ops = NULL;

	if (flags & JSON || nvme_is_output_format_json())
		ops = lm_get_json_print_ops(flags);
	else if (flags & BINARY)
		ops = lm_get_binary_print_ops(flags);
	else
		ops = lm_get_stdout_print_ops(flags);

	return ops;
}

/*
 * The length of the NVMe Controller State in @data: NVMECSS dwords
 * (Figure 431), but no more than the @len bytes after the header.
 */
size_t lm_nvme_controller_state_len(struct nvme_lm_controller_state_data *data,
				    size_t len)
{
	shr_uint128_t nvmecss = le128_to_cpu(data->hdr.nvmecss);

	if (nvmecss.words[0] || nvmecss.words[1] || nvmecss.words[2] ||
	    nvmecss.words[3] > len / 4)
		return len;
	return (size_t)nvmecss.words[3] * 4;
}

/*
 * The number of the @n entries of @size bytes of a list that the @len bytes
 * left hold. They are taken from @len. A list that is cut short ends the
 * data: no bytes are left for the lists that follow it.
 */
int lm_list_entries(size_t *len, int n, size_t size)
{
	if (*len < n * size) {
		n = *len / size;
		*len = 0;
		return n;
	}
	*len -= n * size;

	return n;
}

void lm_show_controller_state_data(struct nvme_lm_controller_state_data *data, size_t len,
				   __u32 offset, nvme_print_flags_t flags)
{
	lm_print(controller_state_data, flags, data, len, offset);
}

void lm_show_controller_data_queue(struct nvme_lm_ctrl_data_queue_fid_data *data,
				   nvme_print_flags_t flags)
{
	lm_print(controller_data_queue, flags, data);
}
