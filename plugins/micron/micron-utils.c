// SPDX-License-Identifier: LGPL-2.1-or-later
/*
 * Copyright (c) 2025 Micron Technology, Inc.
 *
 * Authors: Broc Going <bgoing@micron.com>
 */

#include <errno.h>
#include <string.h>

#include <libnvme.h>

#include "micron-utils.h"

#define AER_CLEAR_NOT_PERMITTED_MSG \
	"Clearing the PCIe AER correctable error status is not permitted by the kernel (kernel lockdown?)"
#define AER_CLEAR_READ_ONLY_MSG \
	"Clearing the PCIe AER correctable error status is not possible: sysfs is mounted read-only"
#define AER_CLEAR_ACCESS_DENIED_MSG \
	"Clearing the PCIe AER correctable error status is not possible: access to PCI config space denied"
#define AER_CLEAR_NO_AER_MSG \
	"Clearing the PCIe AER correctable error status is not possible: no PCI config space or PCIe AER capability found"

const char *micron_pcie_aer_unreachable_msg(int err)
{
	switch (err) {
	case -EPERM:
		return AER_CLEAR_NOT_PERMITTED_MSG;
	case -EROFS:
		return AER_CLEAR_READ_ONLY_MSG;
	case -EACCES:
		return AER_CLEAR_ACCESS_DENIED_MSG;
	case -ENOENT:
		return AER_CLEAR_NO_AER_MSG;
	default:
		return NULL;
	}
}

char *micron_get_ctrl_name(struct libnvme_transport_handle *hdl)
{
	const char *name = libnvme_transport_handle_get_name(hdl);
	char *ctrl_name = NULL;

	if (libnvme_transport_handle_is_ctrl(hdl)) {
		ctrl_name = strdup(name);
	} else {
		const char *p = strlen(name) > 4 ? strchr(name + 4, 'n') : NULL;

		ctrl_name = p ? strndup(name, p - name) : strdup(name);
	}

	return ctrl_name;
}

char *micron_get_ns_name(struct libnvme_transport_handle *hdl)
{
	const char *name = libnvme_transport_handle_get_name(hdl);
	char *ns_name = NULL;

	if (libnvme_transport_handle_is_ns(hdl)) {
		ns_name = strdup(name);
	} else {
		if (asprintf(&ns_name, "%sn1", name) < 0)
			return NULL;
	}

	return ns_name;
}
