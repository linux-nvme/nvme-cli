// SPDX-License-Identifier: GPL-2.0-or-later

#include <string.h>

#include <libnvme.h>

#include <ccan/endian/endian.h>
#include <shared/unaligned-util.h>

#include "lm-print.h"
#include "nvme-print.h"

static struct json_object *json_iosq(const void *p)
{
	struct nvme_lm_io_submission_queue_data sq;
	struct json_object *sq_obj = json_create_object();

	memcpy(&sq, p, sizeof(sq));
	json_object_add_value_uint64(sq_obj, "io submission prp entry 1",
				     le64_to_cpu(sq.iosqprp1));
	json_object_add_value_uint(sq_obj, "io submission queue size",
				   le16_to_cpu(sq.iosqqsize));
	json_object_add_value_uint(sq_obj, "io submission queue identifier",
				   le16_to_cpu(sq.iosqqid));
	json_object_add_value_uint(sq_obj, "io completion queue identifier",
				   le16_to_cpu(sq.iosqcqid));
	json_object_add_value_uint(sq_obj, "io submission queue attributes",
				   le16_to_cpu(sq.iosqa));
	json_object_add_value_uint(sq_obj, "io submission queue head pointer",
				   le16_to_cpu(sq.iosqhp));
	json_object_add_value_uint(sq_obj, "io submission queue tail pointer",
				   le16_to_cpu(sq.iosqtp));

	return sq_obj;
}

static struct json_object *json_iocq(const void *p)
{
	struct nvme_lm_io_completion_queue_data cq;
	struct json_object *cq_obj = json_create_object();

	memcpy(&cq, p, sizeof(cq));
	json_object_add_value_uint64(cq_obj, "io completion prp entry 1",
				     le64_to_cpu(cq.iocqprp1));
	json_object_add_value_uint(cq_obj, "io completion queue size",
				   le16_to_cpu(cq.iocqqsize));
	json_object_add_value_uint(cq_obj, "io completion queue identifier",
				   le16_to_cpu(cq.iocqqid));
	json_object_add_value_uint(cq_obj, "io completion queue head pointer",
				   le16_to_cpu(cq.iocqhp));
	json_object_add_value_uint(cq_obj, "io completion queue tail pointer",
				   le16_to_cpu(cq.iocqtp));
	json_object_add_value_uint(cq_obj, "io completion queue attributes",
				   le32_to_cpu(cq.iocqa));

	return cq_obj;
}

/* The queue states are read through a copy: they need not be aligned. */
static void json_io_queues(struct json_object *nvmecs, const __u8 **p,
			   size_t *len, int niosq, int niocq)
{
	const size_t sqlen = sizeof(struct nvme_lm_io_submission_queue_data);
	const size_t cqlen = sizeof(struct nvme_lm_io_completion_queue_data);
	struct json_object *iosqs = json_create_array();
	struct json_object *iocqs = json_create_array();
	int n, i;

	json_object_add_value_uint(nvmecs, "number of io submission queues",
				   niosq);
	json_object_add_value_uint(nvmecs, "number of io completion queues",
				   niocq);
	json_object_add_value_array(nvmecs, "io submission queue list", iosqs);
	json_object_add_value_array(nvmecs, "io completion queue list", iocqs);

	n = lm_list_entries(len, niosq, sqlen);
	for (i = 0; i < n; i++)
		json_array_add_value_object(iosqs, json_iosq(*p + i * sqlen));
	*p += n * sqlen;

	n = lm_list_entries(len, niocq, cqlen);
	for (i = 0; i < n; i++)
		json_array_add_value_object(iocqs, json_iocq(*p + i * cqlen));
	*p += n * cqlen;
}

static void json_nvmecs_v0(struct json_object *nvmecs, const void *buf,
			   size_t len)
{
	const struct nvme_lm_nvme_controller_state_data_header *hdr = buf;
	const __u8 *p = buf;

	p += sizeof(*hdr);
	len -= sizeof(*hdr);
	json_io_queues(nvmecs, &p, &len, le16_to_cpu(hdr->niosq),
		       le16_to_cpu(hdr->niocq));
}

static struct json_object *json_pending_event(const void *p)
{
	struct nvme_lm_pending_event_data ev;
	struct json_object *ev_obj = json_create_object();

	memcpy(&ev, p, sizeof(ev));
	json_object_add_value_uint(ev_obj, "completion queue entry dword 0",
				   le32_to_cpu(ev.cqed0));
	json_object_add_value_uint(ev_obj, "completion queue entry dword 1",
				   le32_to_cpu(ev.cqed1));

	return ev_obj;
}

static void json_nvmecs_v1(struct json_object *nvmecs, const void *buf,
			   size_t len)
{
	const struct nvme_lm_nvme_controller_state_data_header_v1 *hdr = buf;
	const size_t evlen = sizeof(struct nvme_lm_pending_event_data);
	struct json_object *cids, *events;
	const __u8 *p = buf;
	int noaerc, nper, n, i;

	if (len < sizeof(*hdr))
		return;

	noaerc = le16_to_cpu(hdr->noaerc);
	nper = le16_to_cpu(hdr->nper);
	json_object_add_value_uint(nvmecs, "number of outstanding aer commands",
				   noaerc);
	json_object_add_value_uint(nvmecs, "number of pending events to report",
				   nper);
	json_object_add_value_uint(nvmecs, "admin migration attributes",
				   hdr->ama);
	json_object_add_value_uint(nvmecs, "admin queue attributes",
				   le32_to_cpu(hdr->aqa));
	json_object_add_value_uint64(nvmecs,
				     "admin submission queue base address",
				     le64_to_cpu(hdr->asq));
	json_object_add_value_uint(nvmecs,
				   "admin submission queue head pointer",
				   le16_to_cpu(hdr->asqhp));
	json_object_add_value_uint(nvmecs,
				   "admin submission queue tail pointer",
				   le16_to_cpu(hdr->asqtp));
	json_object_add_value_uint64(nvmecs,
				     "admin completion queue base address",
				     le64_to_cpu(hdr->acq));
	json_object_add_value_uint(nvmecs,
				   "admin completion queue head pointer",
				   le16_to_cpu(hdr->acqhp));
	json_object_add_value_uint(nvmecs,
				   "admin completion queue tail pointer",
				   le16_to_cpu(hdr->acqtp));
	json_object_add_value_uint(nvmecs, "interrupt mask",
				   le32_to_cpu(hdr->intm));
	json_object_add_value_uint(nvmecs, "controller configuration",
				   le32_to_cpu(hdr->cc));
	json_object_add_value_uint(nvmecs, "controller status",
				   le32_to_cpu(hdr->csts));

	p += sizeof(*hdr);
	len -= sizeof(*hdr);
	json_io_queues(nvmecs, &p, &len, le16_to_cpu(hdr->niosq),
		       le16_to_cpu(hdr->niocq));

	cids = json_create_array();
	json_object_add_value_array(nvmecs, "outstanding aer command list",
				    cids);
	n = lm_list_entries(&len, noaerc, sizeof(__le16));
	for (i = 0; i < n; i++) {
		struct json_object *obj = json_create_object();
		__u16 cid = shr_get_unaligned_le16(p + i * sizeof(__le16));

		json_object_add_value_uint(obj, "aer command identifier", cid);
		json_array_add_value_object(cids, obj);
	}
	p += n * sizeof(__le16);

	events = json_create_array();
	json_object_add_value_array(nvmecs, "pending events to report list",
				    events);
	n = lm_list_entries(&len, nper, evlen);
	for (i = 0; i < n; i++)
		json_array_add_value_object(events,
					    json_pending_event(p + i * evlen));
}

static void json_controller_state_data(struct nvme_lm_controller_state_data *data, size_t len,
				      __u32 offset)
{
	if (offset) {
		nvme_show_error("cannot understand non-zero offset");
		return;
	}

	if (len < sizeof(data->hdr)) {
		nvme_show_error("WARNING: Header truncated");
		return;
	}
	len -= sizeof(data->hdr);
	len = lm_nvme_controller_state_len(data, len);

	struct json_object *root = json_create_object();
	struct json_object *nvmecs;
	__u16 ver = le16_to_cpu(data->data.hdr.ver);

	json_object_add_value_uint(root, "version",
				   le16_to_cpu(data->hdr.ver));
	json_object_add_value_uint(root, "controller state attributes",
				   data->hdr.csattr);
	json_object_add_value_uint128(root, "nvme controller state size",
				      le128_to_cpu(data->hdr.nvmecss));
	json_object_add_value_uint128(root, "vendor specific size",
				      le128_to_cpu(data->hdr.vss));

	if (len < sizeof(data->data.hdr))
		goto print;

	nvmecs = json_create_object();
	json_object_add_value_object(root, "nvme controller state", nvmecs);

	json_object_add_value_uint(nvmecs, "version", ver);
	if (ver == 0)
		json_nvmecs_v0(nvmecs, &data->data, len);
	else if (ver == 1)
		json_nvmecs_v1(nvmecs, &data->data, len);

print:
	json_print_object(root, NULL);
	printf("\n");
	json_free_object(root);
}

static void json_controller_data_queue(struct nvme_lm_ctrl_data_queue_fid_data *data)
{
	struct json_object *root = json_create_object();

	json_object_add_value_uint(root, "head_pointer", le32_to_cpu(data->hp));
	json_object_add_value_uint(root, "tail_pointer_trigger", le32_to_cpu(data->tpt));

	json_print_object(root, NULL);
	printf("\n");
	json_free_object(root);
}

static struct lm_print_ops json_print_ops = {
	.controller_state_data = json_controller_state_data,
	.controller_data_queue = json_controller_data_queue
};

struct lm_print_ops *lm_get_json_print_ops(nvme_print_flags_t flags)
{
	json_print_ops.flags = flags;
	return &json_print_ops;
}
