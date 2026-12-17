// SPDX-License-Identifier: GPL-2.0-or-later

#include <inttypes.h>
#include <string.h>

#include <libnvme.h>

#include <ccan/endian/endian.h>
#include <shared/uint128-util.h>
#include <shared/unaligned-util.h>

#include "lm-print.h"
#include "nvme-print.h"

static struct lm_print_ops stdout_print_ops;

static void stdout_iosqa(__u16 iosqa)
{
	printf("  [2:1] : 0x%x Queue Priority (IOSQQPRIO)\n",
	       NVME_GET(iosqa, LM_IOSQPRIO));
	printf("  [0:0] : 0x%x Queue %sPhysically Contiguous (IOSQPC)\n",
	       NVME_GET(iosqa, LM_IOSQPC),
	       NVME_GET(iosqa, LM_IOSQPC) ? "" : "NOT ");
}

static void stdout_iocqa(__u32 iocqa)
{
	printf("  [31:16] : 0x%x %s\n", NVME_GET(iocqa, LM_IOCQIV),
	       "I/O Completion Queue Interrupt Vector (IOCQIV)");
	printf("  [2:2] : 0x%x Slot 0 Phase Tag (S0PT)\n",
	       NVME_GET(iocqa, LM_S0PT));
	printf("  [1:1] : 0x%x Interrupts %sEnabled (IOCQIEN)\n",
	       NVME_GET(iocqa, LM_IOCQIEN),
	       NVME_GET(iocqa, LM_IOCQIEN) ? "" : "NOT ");
	printf("  [0:0] : 0x%x Queue %sPhysically Contiguous (IOCQPC)\n",
	       NVME_GET(iocqa, LM_IOCQPC),
	       NVME_GET(iocqa, LM_IOCQPC) ? "" : "NOT ");
}

static void stdout_iosq(int i, const void *p, int human)
{
	struct nvme_lm_io_submission_queue_data sq;
	__u16 iosqa;

	memcpy(&sq, p, sizeof(sq));
	iosqa = le16_to_cpu(sq.iosqa);

	printf("\nNVMe I/O Submission Queue Data [%d]:\n", i);
	printf("%-45s: 0x%"PRIx64"\n", "PRP Entry 1 (IOSQPRP1)",
	       le64_to_cpu(sq.iosqprp1));
	printf("%-45s: 0x%x\n", "Queue Size (IOSQQSIZE)",
	       le16_to_cpu(sq.iosqqsize));
	printf("%-45s: 0x%x\n", "Identifier (IOSQQID)",
	       le16_to_cpu(sq.iosqqid));
	printf("%-45s: 0x%x\n", "Completion Queue Identifier (IOSQCQID)",
	       le16_to_cpu(sq.iosqcqid));
	printf("%-45s: 0x%x\n", "Attributes (IOSQA)", iosqa);
	if (human)
		stdout_iosqa(iosqa);
	printf("%-45s: 0x%x\n", "I/O Submission Queue Head Pointer (IOSQHP)",
	       le16_to_cpu(sq.iosqhp));
	printf("%-45s: 0x%x\n", "I/O Submission Queue Tail Pointer (IOSQTP)",
	       le16_to_cpu(sq.iosqtp));
}

static void stdout_iocq(int i, const void *p, int human)
{
	struct nvme_lm_io_completion_queue_data cq;
	__u32 iocqa;

	memcpy(&cq, p, sizeof(cq));
	iocqa = le32_to_cpu(cq.iocqa);

	printf("\nNVMe I/O Completion Queue Data [%d]:\n", i);
	printf("%-45s: 0x%"PRIx64"\n",
	       "I/O Completion PRP Entry 1 (IOCQPRP1)",
	       le64_to_cpu(cq.iocqprp1));
	printf("%-45s: 0x%x\n", "I/O Completion Queue Size (IOCQQSIZE)",
	       le16_to_cpu(cq.iocqqsize));
	printf("%-45s: 0x%x\n", "I/O Completion Queue Identifier (IOCQQID)",
	       le16_to_cpu(cq.iocqqid));
	printf("%-45s: 0x%x\n", "I/O Completion Queue Head Pointer (IOCQHP)",
	       le16_to_cpu(cq.iocqhp));
	printf("%-45s: 0x%x\n", "I/O Completion Queue Tail Pointer (IOCQTP)",
	       le16_to_cpu(cq.iocqtp));
	printf("%-45s: 0x%x\n", "I/O Completion Queue Attributes (IOCQA)",
	       iocqa);
	if (human)
		stdout_iocqa(iocqa);
}

/* The queue states are read through a copy: they need not be aligned. */
static void stdout_io_queues(const __u8 **p, size_t *len, int niosq,
			     int niocq, int human)
{
	const size_t sqlen = sizeof(struct nvme_lm_io_submission_queue_data);
	const size_t cqlen = sizeof(struct nvme_lm_io_completion_queue_data);
	int n, i;

	printf("%-45s: %d\n", "Number of I/O Submission Queues (NIOSQ)", niosq);
	printf("%-45s: %d\n", "Number of I/O Completion Queues (NIOCQ)", niocq);

	n = lm_list_entries(len, niosq, sqlen);
	if (n < niosq)
		nvme_show_error("WARNING: I/O Submission Queues truncated");
	for (i = 0; i < n; i++)
		stdout_iosq(i, *p + i * sqlen, human);
	*p += n * sqlen;

	n = lm_list_entries(len, niocq, cqlen);
	if (n < niocq)
		nvme_show_error("WARNING: I/O Completion Queues truncated");
	for (i = 0; i < n; i++)
		stdout_iocq(i, *p + i * cqlen, human);
	*p += n * cqlen;
}

static void stdout_nvmecs_v0(const void *buf, size_t len, int human)
{
	const struct nvme_lm_nvme_controller_state_data_header *hdr = buf;
	const __u8 *p = buf;

	p += sizeof(*hdr);
	len -= sizeof(*hdr);
	stdout_io_queues(&p, &len, le16_to_cpu(hdr->niosq),
			 le16_to_cpu(hdr->niocq), human);
}

static void stdout_pending_event(int i, const void *p)
{
	struct nvme_lm_pending_event_data ev;

	memcpy(&ev, p, sizeof(ev));
	printf("\nPending Event [%d]:\n", i);
	printf("%-45s: 0x%x\n", "Completion Queue Entry Dword 0 (CQED0)",
	       le32_to_cpu(ev.cqed0));
	printf("%-45s: 0x%x\n", "Completion Queue Entry Dword 1 (CQED1)",
	       le32_to_cpu(ev.cqed1));
}

static void stdout_nvmecs_v1(const void *buf, size_t len, int human)
{
	const struct nvme_lm_nvme_controller_state_data_header_v1 *hdr = buf;
	const size_t evlen = sizeof(struct nvme_lm_pending_event_data);
	const __u8 *p = buf;
	int noaerc, nper, n, i;
	char label[40];
	__u32 aqa;

	if (len < sizeof(*hdr)) {
		nvme_show_error(
			"WARNING: NVMe Controller State Data Structure truncated");
		return;
	}

	noaerc = le16_to_cpu(hdr->noaerc);
	nper = le16_to_cpu(hdr->nper);
	aqa = le32_to_cpu(hdr->aqa);

	printf("%-45s: %d\n", "Number of Outstanding AER Commands (NOAERC)",
	       noaerc);
	printf("%-45s: %d\n", "Number of Pending Events to Report (NPER)",
	       nper);
	printf("%-45s: 0x%x\n", "Admin Migration Attributes (AMA)", hdr->ama);
	if (human)
		printf("  [0:0] : 0x%x Slot 0 Phase Tag (S0PT)\n",
		       NVME_LM_AMA_S0PT(hdr->ama));
	printf("%-45s: 0x%x\n", "Admin Queue Attributes (AQA)", aqa);
	if (human) {
		printf("  [27:16] : 0x%x Admin Completion Queue Size (ACQS)\n",
		       NVME_AQA_ACQS(aqa));
		printf("  [11:0] : 0x%x Admin Submission Queue Size (ASQS)\n",
		       NVME_AQA_ASQS(aqa));
	}
	printf("%-45s: 0x%"PRIx64"\n",
	       "Admin Submission Queue Base Address (ASQ)",
	       le64_to_cpu(hdr->asq));
	printf("%-45s: 0x%x\n", "Admin Submission Queue Head Pointer (ASQHP)",
	       le16_to_cpu(hdr->asqhp));
	printf("%-45s: 0x%x\n", "Admin Submission Queue Tail Pointer (ASQTP)",
	       le16_to_cpu(hdr->asqtp));
	printf("%-45s: 0x%"PRIx64"\n",
	       "Admin Completion Queue Base Address (ACQ)",
	       le64_to_cpu(hdr->acq));
	printf("%-45s: 0x%x\n", "Admin Completion Queue Head Pointer (ACQHP)",
	       le16_to_cpu(hdr->acqhp));
	printf("%-45s: 0x%x\n", "Admin Completion Queue Tail Pointer (ACQTP)",
	       le16_to_cpu(hdr->acqtp));
	printf("%-45s: 0x%x\n", "Interrupt Mask (INTM)",
	       le32_to_cpu(hdr->intm));
	printf("%-45s: 0x%x\n", "Controller Configuration (CC)",
	       le32_to_cpu(hdr->cc));
	printf("%-45s: 0x%x\n", "Controller Status (CSTS)",
	       le32_to_cpu(hdr->csts));

	p += sizeof(*hdr);
	len -= sizeof(*hdr);
	stdout_io_queues(&p, &len, le16_to_cpu(hdr->niosq),
			 le16_to_cpu(hdr->niocq), human);

	n = lm_list_entries(&len, noaerc, sizeof(__le16));
	if (n < noaerc)
		nvme_show_error("WARNING: Outstanding AER Commands truncated");
	if (n)
		printf("\nOutstanding AER Command List:\n");
	for (i = 0; i < n; i++) {
		snprintf(label, sizeof(label), "AER Command Identifier [%d]",
			 i);
		printf("%-45s: 0x%x\n", label,
		       shr_get_unaligned_le16(p + i * sizeof(__le16)));
	}
	p += n * sizeof(__le16);

	n = lm_list_entries(&len, nper, evlen);
	if (n < nper)
		nvme_show_error("WARNING: Pending Events truncated");
	for (i = 0; i < n; i++)
		stdout_pending_event(i, p + i * evlen);
}

static void stdout_controller_state_data(struct nvme_lm_controller_state_data *data, size_t len,
					 __u32 offset)
{
	if (offset) {
		nvme_show_error("cannot understand non-zero offset");
		return;
	}

	int human = stdout_print_ops.flags & VERBOSE;

	if (sizeof(struct nvme_lm_controller_state_data_header) <= len) {
		printf("Header:\n");
		printf("%-45s: 0x%x\n", "Version (VER)",
		       le16_to_cpu(data->hdr.ver));
		printf("%-45s: 0x%x\n", "Controller State Attributes (CSATTR)", data->hdr.csattr);
		if (human)
			printf("  [0:0] : 0x%x Controller %sSuspended\n",
				data->hdr.csattr & 1, data->hdr.csattr & 1 ? "" : "NOT ");
		printf("%-45s: %s\n", "NVMe Controller State Size (NVMECSS)",
		       uint128_t_to_string(le128_to_cpu(data->hdr.nvmecss)));
		printf("%-45s: %s\n", "Vendor Specific Size (VSS)",
		       uint128_t_to_string(le128_to_cpu(data->hdr.vss)));

		len -= sizeof(struct nvme_lm_controller_state_data_header);
		len = lm_nvme_controller_state_len(data, len);
	} else {
		nvme_show_error("WARNING: Header truncated");
		len = 0;
	}

	if (!len)
		return;

	if (sizeof(struct nvme_lm_nvme_controller_state_data_header) <= len) {
		int ver = le16_to_cpu(data->data.hdr.ver);

		printf("\nNVMe Controller State Data Structure:\n");
		printf("%-45s: 0x%x\n", "Version (VER)", ver);
		if (ver == 0)
			stdout_nvmecs_v0(&data->data, len, human);
		else if (ver == 1)
			stdout_nvmecs_v1(&data->data, len, human);
		else
			nvme_show_error("WARNING: version %d not decoded", ver);
	} else
		nvme_show_error("WARNING: NVMe Controller State Data Structure truncated");
}

static void stdout_show_controller_data_queue(struct nvme_lm_ctrl_data_queue_fid_data *data)
{
	printf("Head Pointer: 0x%x\n", le32_to_cpu(data->hp));
	printf("Tail Pointer Trigger: 0x%x\n", le32_to_cpu(data->tpt));
}

static struct lm_print_ops stdout_print_ops = {
	.controller_state_data = stdout_controller_state_data,
	.controller_data_queue = stdout_show_controller_data_queue
};

struct lm_print_ops *lm_get_stdout_print_ops(nvme_print_flags_t flags)
{
	stdout_print_ops.flags = flags;
	return &stdout_print_ops;
}
