// SPDX-License-Identifier: LGPL-2.1-or-later
/*
 * This file is part of libnvme.
 *
 * Copyright (c) 2021 SUSE Software Solutions
 * Authors: Hannes Reinecke <hare@suse.de>
 *
 * Copyright (c) 2026, Dell Technologies Inc. or its subsidiaries.
 * Authors: Martin Belanger <Martin.Belanger@dell.com>
 */
%begin %{
/* WORKAROUND: The top-level meson.build defines the macro "fallthrough", which
               clashes with the same macro defined in Python.h.
 */
#undef fallthrough

#include <Python.h>

/* WORKAROUND: Py_NewRef() was introduced in Python 3.10. SWIG >= 4.1 generates
               calls to it in its runtime boilerplate, which breaks older
               distributions (e.g. SLES 15.6/15.7 with Python 3.6).
 */
#if PY_VERSION_HEX < 0x030a0000
static inline PyObject *Py_NewRef(PyObject *obj)
{
	Py_INCREF(obj);
	return obj;
}
#endif

%}

%define MODULE_DOCSTRING
"Python bindings for libnvme3 — the Linux NVMe management library.\n"
"\n"
"Classes\n"
"-------\n"
"GlobalCtx     Root context; owns the device tree and configuration.\n"
"Host          Host (initiator) identity — NQN, host ID, credentials.\n"
"Subsystem     An NVMe subsystem visible to a host.\n"
"Ctrl          An NVMe or NVMe-oF controller; connect, discover, disconnect.\n"
"Namespace     A namespace within a subsystem or controller.\n"
"\n"
"Functions\n"
"---------\n"
"read_hostnqn(ctx)   The configured host NQN: the GlobalCtx default if\n"
"                    one is set, otherwise /etc/nvme/hostnqn.\n"
"read_hostid(ctx)    The configured host ID, resolved the same way.\n"
"host_get_ids(ctx, hostnqn_arg=None, hostid_arg=None)\n"
"                    The identity a connect will use, fully resolved:\n"
"                    the _arg values (a command-line override, if the\n"
"                    application has one), then the first host in the\n"
"                    tree, then the two functions above, then derived\n"
"                    or generated. Returns a (hostnqn, hostid) tuple.\n"
"\n"
"Scan attached NVMe devices::\n"
"\n"
"    import nvme\n"
"    ctx = nvme.GlobalCtx()\n"
"    for host in ctx.hosts():\n"
"        for sub in host.subsystems():\n"
"            for ctrl in sub.controllers():\n"
"                print(ctrl.name, ctrl.transport)\n"
"\n"
"Discover NVMe-oF controllers at a remote target::\n"
"\n"
"    with nvme.Ctrl(ctx, {\n"
"        'subsysnqn': nvme.NVME_DISC_SUBSYS_NAME,\n"
"        'transport': 'tcp',\n"
"        'traddr':    '192.168.1.100',\n"
"        'trsvcid':   '8009',\n"
"    }) as c:\n"
"        c.connect(host)\n"
"        log = c.discover()\n"
"\n"
"All classes support the context manager protocol (the ``with`` statement).\n"
%enddef
%module(docstring=MODULE_DOCSTRING) nvme
%feature("autodoc", "1");

%include "exception.i"

%allowexception;

PyObject *read_hostnqn(struct libnvme_global_ctx *ctx);
PyObject *read_hostid(struct libnvme_global_ctx *ctx);
PyObject *host_get_ids(struct libnvme_global_ctx *ctx,
		       const char *hostnqn_arg = NULL,
		       const char *hostid_arg = NULL);

/*******************************************************************************
 * This is the single C implementation block. All pure C code — headers,
 * #defines, static helpers, and callback implementations — belongs here.
 * Do not introduce additional %{...%} blocks elsewhere in this file.
 * SWIG-specific directives (%typemap, %extend, %exception, %include)
 * follow this block.
 ******************************************************************************/
%{
#include <ccan/list/list.h>
#include <ccan/endian/endian.h>
#include <libnvme.h>
#include "nvme/cleanup.h"
#include "nvme/private.h"
#include "nvme/private-fabrics.h"
#include "fctx_field_tables.h"

#define STR_OR_NONE(str) (!(str) ? "None" : str)

static PyObject *NvmeError             = NULL;
static PyObject *NvmeConnectError      = NULL;
static PyObject *NvmeDisconnectError   = NULL;
static PyObject *NvmeDiscoverError     = NULL;
static PyObject *NvmeNotConnectedError = NULL;
static PyObject *fctx_known_keys       = NULL;

/* @err is a negative errno or a positive NVMe status. */
static void raise_nvme(PyObject *cls, int err)
{
	const char *s;
	PyObject *args;

	if (err < 0)
		s = libnvme_strerror(-err);
	else
		s = libnvme_status_to_string(err, false);
	args = Py_BuildValue("(is)", err, s);
	PyErr_SetObject(cls, args);
	Py_DECREF(args);
}

static void raise_not_connected(void)
{
	PyErr_SetString(NvmeNotConnectedError, "Not connected");
}

static void PyDict_SetItemStringDecRef(PyObject *p, const char *key, PyObject *val)
{
	PyDict_SetItemString(p, key, val); /* Does NOT steal reference to val .. */
	Py_XDECREF(val);                   /* .. therefore decrement ref. count. */
}

static const char *dict_get_str(PyObject *dict, const char *key)
{
	PyObject *val = PyDict_GetItemString(dict, key);

	if (!val || val == Py_None)
		return NULL;
	return PyUnicode_AsUTF8(val);
}

/*
 * Write scalar fields of libnvme_fabrics_config (queue sizes, timeouts,
 * boolean flags) from the Python dict.  Field coverage is driven entirely
 * by the auto-generated sentinel tables in fctx_field_tables.h, so adding
 * a new scalar field to the struct requires no change here.
 */
static void set_fctx_fabrics_config(struct libnvmf_context *fctx,
				    PyObject *dict)
{
	struct libnvme_fabrics_config *cfg;
	const struct fctx_field *fp;
	PyObject *val;

	cfg = &fctx->ctrl_params.cfg;

	for (fp = libnvme_fabrics_config_int_fields; fp->key; fp++) {
		val = PyDict_GetItemString(dict, fp->key);
		if (val)
			*(int *)((char *)cfg + fp->off) =
				(int)PyLong_AsLong(val);
	}
	for (fp = libnvme_fabrics_config_long_fields; fp->key; fp++) {
		val = PyDict_GetItemString(dict, fp->key);
		if (val)
			*(long *)((char *)cfg + fp->off) =
				PyLong_AsLong(val);
	}
	for (fp = libnvme_fabrics_config_bool_fields; fp->key; fp++) {
		val = PyDict_GetItemString(dict, fp->key);
		if (val)
			*(bool *)((char *)cfg + fp->off) =
				(bool)PyObject_IsTrue(val);
	}
}

typedef struct { const char *key; const char **val; } str_fields_t;

/*
 * Set host identity and credential fields on fctx from the Python dict.
 * This covers hostnqn, hostid, the TLS/crypto key names, and the persistent
 * flag — fields that require higher-level libnvmf_context_set_*() helpers
 * rather than direct struct assignment.
 */
static int set_fctx_host_params(struct libnvme_global_ctx *ctx,
				struct libnvmf_context *fctx,
				const char *transport,
				PyObject *dict)
{
	const char *hostnqn = NULL, *hostid = NULL;
	const char *hostkey = NULL, *ctrlkey = NULL;
	const char *keyring = NULL, *tls_key = NULL, *tls_key_identity = NULL;
	const char *persistent = NULL;
	int err;
	str_fields_t tbl[] = {
		{"hostnqn",          &hostnqn},
		{"hostid",           &hostid},
		{"hostkey",          &hostkey},
		{"ctrlkey",          &ctrlkey},
		{"keyring",          &keyring},
		{"tls_key",          &tls_key},
		{"tls_key_identity", &tls_key_identity},
		{"persistent",       &persistent},
		{NULL, NULL}, /* sentinel */
	};
	str_fields_t *p;

	for (p = tbl; p->key; p++)
		*p->val = dict_get_str(dict, p->key);

	if (persistent && libnvmf_context_set_persistent(fctx, persistent)) {
		PyErr_Format(PyExc_ValueError,
			"invalid 'persistent' value '%s' (expected 'no', 'auto', or 'force')",
			persistent);
		return -1;
	}

	/* Fall back to the ctx default only when the dict supplies neither
	 * field. Never splice a dict-given hostnqn with a ctx-default
	 * hostid (or vice versa) -- that pairing was never validated
	 * together. This mirrors the Host() constructor's use of the ctx
	 * default; neither does the full lookup-and-generate chain here:
	 * unlike scan_topology(), constructing a fabrics context is exactly
	 * the caller-facing policy decision libnvmf_host_get_ids() exists
	 * to keep out of the library.
	 */
	if (!hostnqn && !hostid) {
		hostnqn = ctx->hostnqn;
		hostid = ctx->hostid;
	}

	/* PCIe (and apple-nvme) have no host identity concept -- a fabrics
	 * transport is a policy decision the caller must have already made
	 * by the time it constructs a Ctrl, not something to discover only
	 * when connect()/discover() is later called on it.
	 */
	if (!hostnqn && libnvme_transport_is_fabric(transport)) {
		PyErr_Format(PyExc_ValueError,
			"transport '%s' requires a hostnqn (set it in the "
			"dict, or as GlobalCtx.hostnqn)", transport);
		return -1;
	}

	if (hostnqn || hostid) {
		bool hostid_missing = !hostid;

		err = libnvmf_context_set_hostnqn(fctx, hostnqn, hostid);
		if (err) {
			/* The only way this specific combination fails is a
			 * hostid that can't be derived from hostnqn (it's
			 * only derivable from a uuid:-form hostnqn) -- say so,
			 * instead of surfacing the bare errno from below.
			 */
			if (hostid_missing && hostnqn)
				PyErr_Format(PyExc_ValueError,
					"hostid not given and could not be "
					"derived from hostnqn '%s' (expected "
					"a uuid: suffix)", hostnqn);
			else
				raise_nvme(NvmeError, err);
			return -1;
		}
	}

	if (hostkey || ctrlkey || keyring || tls_key || tls_key_identity)
		libnvmf_context_set_crypto(fctx, hostkey, ctrlkey, keyring,
					   tls_key, tls_key_identity);

	return 0;
}

/*
 * Populate a libnvmf_context from a Python dict of ctrl config key/value pairs.
 *
 * Validates the two required keys ('subsysnqn' and 'transport'), sets the
 * connection endpoint, then delegates field population to two helpers:
 *   - set_fctx_fabrics_config(): scalar fields of libnvme_fabrics_config
 *   - set_fctx_host_params():    host identity and credential fields
 *
 * Returns 0 on success, -1 with a Python exception set on error.
 * Unknown keys are rejected via fctx_known_keys (built at module init).
 */
static int set_fctx_from_dict(struct libnvme_global_ctx *ctx,
			      struct libnvmf_context *fctx, PyObject *dict)
{
	const char *subsysnqn, *transport;

	subsysnqn = dict_get_str(dict, "subsysnqn");
	transport = dict_get_str(dict, "transport");

	if (!subsysnqn || !transport) {
		PyErr_SetString(PyExc_KeyError,
				"'subsysnqn' and 'transport' are required");
		return -1;
	}

	libnvmf_context_set_connection(fctx, subsysnqn, transport,
				       dict_get_str(dict, "traddr"),
				       dict_get_str(dict, "trsvcid"),
				       dict_get_str(dict, "host_traddr"),
				       dict_get_str(dict, "host_iface"));

	if (set_fctx_host_params(ctx, fctx, transport, dict))
		return -1;
	set_fctx_fabrics_config(fctx, dict);

	/* Reject any key not present in fctx_known_keys (built at module init).
	 * PySet_Contains() is O(1) per key via the frozen known-keys set.
	 */
	if (fctx_known_keys) {
		Py_ssize_t pos = 0;
		PyObject *key, *value;

		while (PyDict_Next(dict, &pos, &key, &value)) {
			if (!PySet_Contains(fctx_known_keys, key)) {
				PyErr_Format(PyExc_KeyError,
					     "unknown ctrl config key: '%U'",
					     key);
				return -1;
			}
		}
	}

	return 0;
}

/*============================================================================*/

PyObject *read_hostnqn(struct libnvme_global_ctx *ctx)
{
	char *val = libnvmf_read_hostnqn(ctx);
	PyObject *obj = Py_BuildValue("s", val);

	free(val);

	return obj;
}

PyObject *read_hostid(struct libnvme_global_ctx *ctx)
{
	char *val = libnvmf_read_hostid(ctx);
	PyObject *obj = Py_BuildValue("s", val);

	free(val);

	return obj;
}

PyObject *host_get_ids(struct libnvme_global_ctx *ctx,
		       const char *hostnqn_arg,
		       const char *hostid_arg)
{
	char *hostnqn = NULL, *hostid = NULL;
	PyObject *obj;
	int err;

	err = libnvmf_host_get_ids(ctx, hostnqn_arg, hostid_arg,
				   &hostnqn, &hostid);
	if (err) {
		raise_nvme(NvmeError, err);
		return NULL;
	}

	obj = Py_BuildValue("(ss)", hostnqn, hostid);

	free(hostnqn);
	free(hostid);

	return obj;
}

/*============================================================================*/

/* ---- NBFT ---- */
static PyObject *ssns_to_dict(struct libnbft_subsystem_ns *ss)
{
	unsigned int i;
	PyObject *output = PyDict_New();
	PyObject *hfis = PyList_New(ss->num_hfis);

	for (i = 0; i < ss->num_hfis; i++)
		PyList_SetItem(hfis, i, PyLong_FromLong(ss->hfis[i]->index - 1)); /* steals ref. to object - no need to decref */

	PyDict_SetItemStringDecRef(output, "hfi_indexes", hfis);

	PyDict_SetItemStringDecRef(output, "trtype", PyUnicode_FromString(ss->transport));
	PyDict_SetItemStringDecRef(output, "traddr", PyUnicode_FromString(ss->traddr));
	PyDict_SetItemStringDecRef(output, "trsvcid", PyUnicode_FromString(ss->trsvcid));
	PyDict_SetItemStringDecRef(output, "subsys_port_id", PyLong_FromLong(ss->subsys_port_id));
	PyDict_SetItemStringDecRef(output, "nsid", PyLong_FromLong(ss->nsid));

	{
		PyObject *nid;
		switch (ss->nid_type) {
		case LIBNBFT_NID_TYPE_EUI64:
			PyDict_SetItemStringDecRef(output, "nid_type", PyUnicode_FromString("eui64"));
			nid = PyUnicode_FromFormat("%02x%02x%02x%02x%02x%02x%02x%02x",
						   ss->nid[0], ss->nid[1], ss->nid[2], ss->nid[3],
						   ss->nid[4], ss->nid[5], ss->nid[6], ss->nid[7]);
			break;

		case LIBNBFT_NID_TYPE_NGUID:
			PyDict_SetItemStringDecRef(output, "nid_type", PyUnicode_FromString("nguid"));
			nid = PyUnicode_FromFormat("%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x",
						   ss->nid[0], ss->nid[1], ss->nid[2], ss->nid[3],
						   ss->nid[4], ss->nid[5], ss->nid[6], ss->nid[7],
						   ss->nid[8], ss->nid[9], ss->nid[10], ss->nid[11],
						   ss->nid[12], ss->nid[13], ss->nid[14], ss->nid[15]);
			break;

		case LIBNBFT_NID_TYPE_NS_UUID:
		{
			char uuid_str[NVME_UUID_LEN_STRING];
			PyDict_SetItemStringDecRef(output, "nid_type", PyUnicode_FromString("uuid"));
			libnvme_uuid_to_string(ss->nid, uuid_str);
			nid = PyUnicode_FromString(uuid_str);
			break;
		}

		default:
			nid = NULL;
			break;
		}
		if (nid)
			PyDict_SetItemStringDecRef(output, "nid", nid);
	}

	if (ss->subsys_nqn)
		PyDict_SetItemStringDecRef(output, "subsys_nqn", PyUnicode_FromString(ss->subsys_nqn));

	PyDict_SetItemStringDecRef(output, "controller_id", PyLong_FromLong(ss->controller_id));
	PyDict_SetItemStringDecRef(output, "asqsz", PyLong_FromLong(ss->asqsz));

	if (ss->dhcp_root_path_string)
		PyDict_SetItemStringDecRef(output, "dhcp_root_path_string", PyUnicode_FromString(ss->dhcp_root_path_string));

	PyDict_SetItemStringDecRef(output, "trflags", PyLong_FromLong(ss->trflags));
	PyDict_SetItemStringDecRef(output, "naed", PyLong_FromLong(ss->naed));
	PyDict_SetItemStringDecRef(output, "cipeec", PyLong_FromLong(ss->cipeec));
	PyDict_SetItemStringDecRef(output, "cto", PyLong_FromLong(ss->cto));
	PyDict_SetItemStringDecRef(output, "nceec", PyLong_FromLong(ss->nceec));
	PyDict_SetItemStringDecRef(output, "flags", PyLong_FromLong(ss->flags));

	return output;
}

static PyObject *hfi_to_dict(struct libnbft_hfi *hfi)
{
	PyObject *output = PyDict_New();

	PyDict_SetItemStringDecRef(output, "trtype", PyUnicode_FromString(hfi->transport));

	if (!strcmp(hfi->transport, "tcp")) {
		PyDict_SetItemStringDecRef(output, "pcidev",
					   PyUnicode_FromFormat("%x:%x:%x.%x",
								((hfi->tcp_info.pci_sbdf & 0xffff0000) >> 16),
								((hfi->tcp_info.pci_sbdf & 0x0000ff00) >> 8),
								((hfi->tcp_info.pci_sbdf & 0x000000f8) >> 3),
								((hfi->tcp_info.pci_sbdf & 0x00000007) >> 0)));

		PyDict_SetItemStringDecRef(output, "mac_addr",
					   PyUnicode_FromFormat("%02x:%02x:%02x:%02x:%02x:%02x",
								hfi->tcp_info.mac_addr[0],
								hfi->tcp_info.mac_addr[1],
								hfi->tcp_info.mac_addr[2],
								hfi->tcp_info.mac_addr[3],
								hfi->tcp_info.mac_addr[4],
								hfi->tcp_info.mac_addr[5]));

		PyDict_SetItemStringDecRef(output, "vlan", PyLong_FromLong(hfi->tcp_info.vlan));
		PyDict_SetItemStringDecRef(output, "ip_origin", PyLong_FromLong(hfi->tcp_info.ip_origin));
		PyDict_SetItemStringDecRef(output, "ipaddr", PyUnicode_FromString(hfi->tcp_info.ipaddr));
		PyDict_SetItemStringDecRef(output, "subnet_mask_prefix", PyLong_FromLong(hfi->tcp_info.subnet_mask_prefix));
		PyDict_SetItemStringDecRef(output, "gateway_ipaddr", PyUnicode_FromString(hfi->tcp_info.gateway_ipaddr));
		PyDict_SetItemStringDecRef(output, "route_metric", PyLong_FromLong(hfi->tcp_info.route_metric));
		PyDict_SetItemStringDecRef(output, "primary_dns_ipaddr", PyUnicode_FromString(hfi->tcp_info.primary_dns_ipaddr));
		PyDict_SetItemStringDecRef(output, "secondary_dns_ipaddr", PyUnicode_FromString(hfi->tcp_info.secondary_dns_ipaddr));
		PyDict_SetItemStringDecRef(output, "dhcp_server_ipaddr", PyUnicode_FromString(hfi->tcp_info.dhcp_server_ipaddr));

		if (hfi->tcp_info.host_name)
			PyDict_SetItemStringDecRef(output, "host_name", PyUnicode_FromString(hfi->tcp_info.host_name));

		PyDict_SetItemStringDecRef(output, "flags", PyLong_FromLong(hfi->tcp_info.flags));
		PyDict_SetItemStringDecRef(output, "pcie_seg_num", PyLong_FromLong(hfi->tcp_info.pcie_seg_num));
		PyDict_SetItemStringDecRef(output, "dhcp_iaid", PyLong_FromLong(hfi->tcp_info.dhcp_iaid));
		{
			PyObject *duid = PyBytes_FromStringAndSize((const char *)hfi->tcp_info.dhcp_duid,
								   hfi->tcp_info.dhcp_duid_len);
			PyDict_SetItemStringDecRef(output, "dhcp_duid", duid);
		}
		PyDict_SetItemStringDecRef(output, "dhcp_duid_len", PyLong_FromLong(hfi->tcp_info.dhcp_duid_len));
	}

	return output;
}

static PyObject *discovery_to_dict(struct libnbft_discovery *disc)
{
	PyObject *output = PyDict_New();

	if (disc->security)
		PyDict_SetItemStringDecRef(output, "security_index", PyLong_FromLong(disc->security->index));
	if (disc->hfi)
		PyDict_SetItemStringDecRef(output, "hfi_index", PyLong_FromLong(disc->hfi->index - 1));
	if (disc->uri)
		PyDict_SetItemStringDecRef(output, "uri", PyUnicode_FromString(disc->uri));
	if (disc->nqn)
		PyDict_SetItemStringDecRef(output, "nqn", PyUnicode_FromString(disc->nqn));

	return output;
}

static PyObject *nbft_to_pydict(struct libnbft_info *nbft)
{
	PyObject *output = PyDict_New();

	{
		PyObject *host = PyDict_New();

		if (nbft->host.nqn)
			PyDict_SetItemStringDecRef(host, "nqn", PyUnicode_FromString(nbft->host.nqn));
		if (nbft->host.id) {
			char uuid_str[NVME_UUID_LEN_STRING];
			libnvme_uuid_to_string((unsigned char *)nbft->host.id, uuid_str);
			PyDict_SetItemStringDecRef(host, "id", PyUnicode_FromString(uuid_str));
		}

		PyDict_SetItemStringDecRef(host, "flags", PyLong_FromLong(nbft->host.flags));

		PyDict_SetItemStringDecRef(output, "host", host);
	}

	{
		size_t ss_num = 0;
		struct libnbft_subsystem_ns **ss;
		PyObject *subsystem;

		/* First, let's find how many entries there are */
		for (ss = nbft->subsystem_ns_list; ss && *ss; ss++)
			ss_num++;

		/* Now, let's fill the list using "(*ss)->index - 1"
		   as the index for writing to the list */
		subsystem = PyList_New(ss_num);
		for (ss = nbft->subsystem_ns_list; ss && *ss; ss++)
			PyList_SetItem(subsystem, (*ss)->index - 1, ssns_to_dict(*ss)); /* steals ref. to object - no need to decref */

		PyDict_SetItemStringDecRef(output, "subsystem", subsystem);
	}

	{
		size_t hfi_num = 0;
		struct libnbft_hfi **hfi;
		PyObject *hfis;

		/* First, let's find how many entries there are */
		for (hfi = nbft->hfi_list; hfi && *hfi; hfi++)
			hfi_num++;

		/* Now, let's fill the list using "(*hfi)->index - 1"
		   as the index for writing to the list */
		hfis = PyList_New(hfi_num);
		for (hfi = nbft->hfi_list; hfi && *hfi; hfi++)
			PyList_SetItem(hfis, (*hfi)->index-1, hfi_to_dict(*hfi)); /* steals ref. to object - no need to decref */

		PyDict_SetItemStringDecRef(output, "hfi", hfis);
	}

	{
		size_t disc_num = 0;
		struct libnbft_discovery **disc;
		PyObject *discovery;

		/* First, let's find how many entries there are */
		for (disc = nbft->discovery_list; disc && *disc; disc++)
			disc_num++;

		/* Now, let's fill the list using "(*disc)->index - 1"
		   as the index for writing to the list */
		discovery = PyList_New(disc_num);
		for (disc = nbft->discovery_list; disc && *disc; disc++)
			PyList_SetItem(discovery, (*disc)->index - 1, discovery_to_dict(*disc)); /* steals ref. to object - no need to decref */

		PyDict_SetItemStringDecRef(output, "discovery", discovery);
	}

	/* Security profiles are currently not implemented. */

	return output;
}

PyObject *nbft_get(struct libnvme_global_ctx *ctx, const char *filename)
{
	struct libnbft_info *nbft;
	PyObject *output;
	int ret;

	ret = libnvmf_read_nbft(ctx, &nbft, filename);
	if (ret) {
		Py_RETURN_NONE;
	}

	output = nbft_to_pydict(nbft);
	libnvmf_free_nbft(ctx, nbft);
	return output;
}

/* ---- Config ---- */
static void _config_collect_param(const char *key, const char *value,
				  void *user_data)
{
	PyObject *val = PyUnicode_FromString(value);

	if (val) {
		PyDict_SetItemString((PyObject *)user_data, key, val);
		Py_DECREF(val);
	}
}

static PyObject *_config_conn_to_dict(const struct libnvmf_config_conn *conn)
{
	const struct libnvmf_params *params;
	PyObject *params_dict;
	PyObject *dict = PyDict_New();
	const char *val;

	if (!dict)
		return NULL;

	PyDict_SetItemStringDecRef(dict, "is_dc",
				   PyBool_FromLong(libnvmf_config_conn_is_dc(conn)));
	PyDict_SetItemStringDecRef(dict, "transport",
				   PyUnicode_FromString(libnvmf_config_conn_get_transport(conn)));
	PyDict_SetItemStringDecRef(dict, "traddr",
				   PyUnicode_FromString(libnvmf_config_conn_get_traddr(conn)));
	PyDict_SetItemStringDecRef(dict, "subsysnqn",
				   PyUnicode_FromString(libnvmf_config_conn_get_subsysnqn(conn)));
	PyDict_SetItemStringDecRef(dict, "source",
				   PyUnicode_FromString(libnvmf_config_conn_get_source(conn)));

	val = libnvmf_config_conn_get_trsvcid(conn);
	if (val)
		PyDict_SetItemStringDecRef(dict, "trsvcid", PyUnicode_FromString(val));

	val = libnvmf_config_conn_get_host_traddr(conn);
	if (val)
		PyDict_SetItemStringDecRef(dict, "host_traddr", PyUnicode_FromString(val));

	val = libnvmf_config_conn_get_host_iface(conn);
	if (val)
		PyDict_SetItemStringDecRef(dict, "host_iface", PyUnicode_FromString(val));

	val = libnvmf_config_conn_get_hostnqn(conn);
	if (val)
		PyDict_SetItemStringDecRef(dict, "hostnqn", PyUnicode_FromString(val));

	val = libnvmf_config_conn_get_hostid(conn);
	if (val)
		PyDict_SetItemStringDecRef(dict, "hostid", PyUnicode_FromString(val));

	val = libnvmf_config_conn_get_hostsymname(conn);
	if (val)
		PyDict_SetItemStringDecRef(dict, "hostsymname", PyUnicode_FromString(val));

	params = libnvmf_config_conn_get_params(conn);
	if (params) {
		params_dict = PyDict_New();
		if (params_dict) {
			libnvmf_params_for_each(params, _config_collect_param,
						params_dict);
			if (PyDict_Size(params_dict) > 0)
				PyDict_SetItemStringDecRef(dict, "params", params_dict);
			else
				Py_DECREF(params_dict);
		}
	}

	return dict;
}

static void _config_collect_conn(const struct libnvmf_config_conn *conn,
				 void *user_data)
{
	PyObject *list = (PyObject *)user_data;
	PyObject *dict;

	if (PyErr_Occurred())
		return;

	dict = _config_conn_to_dict(conn);
	if (dict) {
		PyList_Append(list, dict);
		Py_DECREF(dict);
	}
}

static DEFINE_CLEANUP_FUNC(cleanup_libnvmf_config, struct libnvmf_config *,
			   libnvmf_config_free)
#define __cleanup_config __cleanup(cleanup_libnvmf_config)

PyObject *config_read(struct libnvme_global_ctx *ctx, const char *file)
{
	__cleanup_config struct libnvmf_config *config = NULL;
	PyObject *list;
	int ret;

	ret = libnvmf_config_read(ctx, file, &config);
	if (ret < 0) {
		PyErr_Format(PyExc_OSError, "config_read failed: %s",
			     strerror(-ret));
		return NULL;
	}

	list = PyList_New(0);
	if (!list)
		return NULL;

	libnvmf_config_conn_for_each(config, _config_collect_conn, list);

	if (PyErr_Occurred()) {
		Py_DECREF(list);
		return NULL;
	}
	return list;
}

static PyObject *_config_params_to_dict(const struct libnvmf_params *params)
{
	PyObject *dict = PyDict_New();

	/* No such *Defaults section is not an error: nothing is defaulted. */
	if (dict && params)
		libnvmf_params_for_each(params, _config_collect_param, dict);

	return dict;
}

PyObject *config_defaults(struct libnvme_global_ctx *ctx, const char *file)
{
	__cleanup_config struct libnvmf_config *config = NULL;
	PyObject *dict, *dc, *ioc;
	int ret;

	ret = libnvmf_config_read(ctx, file, &config);
	if (ret < 0) {
		PyErr_Format(PyExc_OSError, "config_defaults failed: %s",
			     strerror(-ret));
		return NULL;
	}

	/*
	 * A NULL @via_dc asks for the top-level scope: the defaults that apply
	 * to a controller with no configured origin. A drop-in's own overlay
	 * is deliberately not reachable here -- an orchestrator that finds a
	 * controller over mDNS has no way to know which drop-in it belongs to.
	 */
	dc = _config_params_to_dict(
		libnvmf_config_resolve_discovered(config, NULL, true));
	ioc = _config_params_to_dict(
		libnvmf_config_resolve_discovered(config, NULL, false));

	dict = (dc && ioc) ? PyDict_New() : NULL;
	if (!dict) {
		Py_XDECREF(dc);
		Py_XDECREF(ioc);
		return NULL;
	}

	PyDict_SetItemStringDecRef(dict, "dc", dc);
	PyDict_SetItemStringDecRef(dict, "ioc", ioc);

	return dict;
}

PyObject *config_discovered_params(struct libnvme_global_ctx *ctx,
				   const char *nqn, bool is_dc,
				   const char *hostnqn, const char *file)
{
	__cleanup_config struct libnvmf_config *config = NULL;
	const struct libnvmf_params *params;
	int ret;

	ret = libnvmf_config_read(ctx, file, &config);
	if (ret < 0) {
		PyErr_Format(PyExc_OSError, "config_discovered_params failed: %s",
			     strerror(-ret));
		return NULL;
	}

	ret = libnvmf_config_get_discovered_params(config, hostnqn, is_dc, nqn,
						   &params);
	if (ret == -ENOENT)
		Py_RETURN_NONE;
	if (ret < 0) {
		PyErr_Format(PyExc_OSError, "config_discovered_params failed: %s",
			     strerror(-ret));
		return NULL;
	}

	return _config_params_to_dict(params);
}

PyObject *config_host(struct libnvme_global_ctx *ctx, const char *file)
{
	__cleanup_config struct libnvmf_config *config = NULL;
	PyObject *dict;
	const char *val;
	int ret;

	ret = libnvmf_config_read(ctx, file, &config);
	if (ret < 0) {
		PyErr_Format(PyExc_OSError, "config_host failed: %s",
			     strerror(-ret));
		return NULL;
	}

	dict = PyDict_New();
	if (!dict)
		return NULL;

	/*
	 * Only what the file actually names. An absent key is omitted rather
	 * than reported as empty, so the caller can tell "not configured"
	 * from "configured to nothing" and fall back accordingly.
	 */
	val = libnvmf_config_get_hostnqn(config);
	if (val)
		PyDict_SetItemStringDecRef(dict, "hostnqn",
					   PyUnicode_FromString(val));

	val = libnvmf_config_get_hostid(config);
	if (val)
		PyDict_SetItemStringDecRef(dict, "hostid",
					   PyUnicode_FromString(val));

	val = libnvmf_config_get_hostsymname(config);
	if (val)
		PyDict_SetItemStringDecRef(dict, "hostsymname",
					   PyUnicode_FromString(val));

	return dict;
}

void config_validate(struct libnvme_global_ctx *ctx, const char *file)
{
	int ret;

	ret = libnvmf_config_validate(ctx, file);
	if (ret < 0)
		PyErr_Format(PyExc_OSError, "config_validate failed: %s",
			     strerror(-ret));
}

void registry_update(struct libnvme_global_ctx *ctx,
		     const char *device, const char *attr, const char *value)
{
	int ret;

	ret = libnvmf_registry_update(ctx, device, attr, value);
	if (ret == -EINVAL)
		PyErr_SetString(PyExc_ValueError,
				"invalid device or attribute name");
	else if (ret < 0)
		PyErr_Format(PyExc_OSError,
			     "registry_update failed: %s", strerror(-ret));
}

void registry_delete(struct libnvme_global_ctx *ctx, const char *device)
{
	int ret;

	ret = libnvmf_registry_delete(ctx, device);
	if (ret == -EINVAL)
		PyErr_SetString(PyExc_ValueError, "invalid device name");
	else if (ret == -ENOENT)
		PyErr_Format(PyExc_FileNotFoundError,
			     "registry entry not found: %s", device);
	else if (ret < 0)
		PyErr_Format(PyExc_OSError,
			     "registry_delete(%s) failed: %s",
			     device, strerror(-ret));
}

PyObject *registry_retrieve(struct libnvme_global_ctx *ctx,
			    const char *device, const char *attr)
{
	char *value = NULL;
	PyObject *str;
	int ret;

	ret = libnvmf_registry_retrieve(ctx, device, attr, &value);
	if (ret == -ENOENT)
		Py_RETURN_NONE;
	if (ret == -EINVAL) {
		PyErr_SetString(PyExc_ValueError,
				"invalid device or attribute name");
		return NULL;
	}
	if (ret < 0) {
		PyErr_Format(PyExc_OSError,
			     "registry_retrieve failed: %s", strerror(-ret));
		return NULL;
	}
	str = PyUnicode_FromString(value);
	free(value);
	return str;
}

static int _registry_collect_device(const char *device, void *user_data)
{
	PyObject *str = PyUnicode_FromString(device);

	if (str) {
		PyList_Append((PyObject *)user_data, str);
		Py_DECREF(str);
	}
	return 0;
}

PyObject *registry_devices(struct libnvme_global_ctx *ctx)
{
	PyObject *list = PyList_New(0);
	int ret;

	if (!list)
		return NULL;
	ret = libnvmf_registry_device_for_each(ctx, _registry_collect_device, list);
	if (ret < 0) {
		Py_DECREF(list);
		PyErr_Format(PyExc_OSError,
			     "registry_devices failed: %s", strerror(-ret));
		return NULL;
	}
	if (PyErr_Occurred()) {
		Py_DECREF(list);
		return NULL;
	}
	return list;
}

static void _registry_collect_attr(const char *attr, const char *value,
				   void *user_data)
{
	PyObject *val = PyUnicode_FromString(value);

	if (val) {
		PyDict_SetItemString((PyObject *)user_data, attr, val);
		Py_DECREF(val);
	}
}

PyObject *registry_device_attrs(struct libnvme_global_ctx *ctx,
				const char *device)
{
	PyObject *dict = PyDict_New();
	int ret;

	if (!dict)
		return NULL;
	ret = libnvmf_registry_attr_for_each(ctx, device,
					     _registry_collect_attr, dict);
	if (ret == -EINVAL) {
		Py_DECREF(dict);
		PyErr_SetString(PyExc_ValueError, "invalid device name");
		return NULL;
	}
	if (ret < 0 && ret != -ENOENT) {
		Py_DECREF(dict);
		PyErr_Format(PyExc_OSError,
			     "registry_device_attrs failed: %s",
			     strerror(-ret));
		return NULL;
	}
	if (PyErr_Occurred()) {
		Py_DECREF(dict);
		return NULL;
	}
	return dict;
}

static void _exclusion_collect_name(const char *name, void *user_data)
{
	PyObject *str = PyUnicode_FromString(name);

	if (str) {
		PyList_Append((PyObject *)user_data, str);
		Py_DECREF(str);
	}
}

PyObject *exclusion_lists(struct libnvme_global_ctx *ctx)
{
	PyObject *list = PyList_New(0);
	int ret;

	if (!list)
		return NULL;
	ret = libnvmf_exclusion_list_for_each(ctx, _exclusion_collect_name, list);
	if (ret < 0) {
		Py_DECREF(list);
		PyErr_Format(PyExc_OSError,
			     "exclusion_lists failed: %s", strerror(-ret));
		return NULL;
	}
	if (PyErr_Occurred()) {
		Py_DECREF(list);
		return NULL;
	}
	return list;
}

static void _exclusion_collect_entry(const char *entry, void *user_data)
{
	PyObject *str = PyUnicode_FromString(entry);

	if (str) {
		PyList_Append((PyObject *)user_data, str);
		Py_DECREF(str);
	}
}

PyObject *exclusion_entries(struct libnvme_global_ctx *ctx, const char *name)
{
	PyObject *list = PyList_New(0);
	int ret;

	if (!list)
		return NULL;
	ret = libnvmf_exclusion_entry_for_each(ctx, name,
					       _exclusion_collect_entry, list);
	if (ret == -ENOENT)
		return list;	/* no such list -> empty result */
	if (ret < 0) {
		Py_DECREF(list);
		PyErr_Format(PyExc_OSError,
			     "exclusion_entries failed: %s", strerror(-ret));
		return NULL;
	}
	if (PyErr_Occurred()) {
		Py_DECREF(list);
		return NULL;
	}
	return list;
}

/*
 * NOTE: SWIG exposes this to Python as _exclusion_match() -- see the
 * "%rename(_exclusion_match)" in the declarations section below.  The
 * public exclusion_match() is the keyword-default wrapper in %pythoncode,
 * which forwards here.
 */
PyObject *exclusion_match(struct libnvme_global_ctx *ctx,
			  const char *transport, const char *traddr,
			  const char *trsvcid, const char *subsysnqn,
			  const char *host_traddr, const char *host_iface,
			  const char *hostnqn, const char *hostid)
{
	struct libnvmf_tid *tid;
	bool matched;
	int ret;

	ret = libnvmf_tid_from_fields(transport, traddr, trsvcid, subsysnqn,
				      host_traddr, host_iface, hostnqn, hostid,
				      &tid);
	if (ret) {
		PyErr_Format(PyExc_OSError, "exclusion_match failed: %s",
			     strerror(-ret));
		return NULL;
	}
	matched = libnvmf_exclusion_match(ctx, tid);
	libnvmf_tid_free(tid);
	return PyBool_FromLong(matched);
}
%} /* --------- end C implementation block --------- */

/*============================================================================*/

%init %{
	PyObject *_exc = PyImport_ImportModule("libnvme3._exceptions");
	if (_exc == NULL) {
		PyErr_SetString(PyExc_ImportError,
				"failed to import libnvme3._exceptions");
	} else {
		NvmeError             = PyObject_GetAttrString(_exc,
							       "NvmeError");
		NvmeConnectError      = PyObject_GetAttrString(_exc,
							       "ConnectError");
		NvmeDisconnectError   = PyObject_GetAttrString(_exc,
							       "DisconnectError");
		NvmeDiscoverError     = PyObject_GetAttrString(_exc,
							       "DiscoverError");
		NvmeNotConnectedError = PyObject_GetAttrString(_exc,
							       "NotConnectedError");

		Py_DECREF(_exc);

		if (NvmeError == NULL ||
		    NvmeConnectError == NULL ||
		    NvmeDisconnectError == NULL ||
		    NvmeDiscoverError == NULL ||
		    NvmeNotConnectedError == NULL) {
			PyErr_SetString(PyExc_ImportError,
					"failed to initialize libnvme3 exceptions");
		}
	}

	/* Build the frozenset of all known ctrl config dict keys. */
	static const char * const _hand_written_keys[] = {
		"subsysnqn", "transport", "traddr", "trsvcid",
		"host_traddr", "host_iface",
		"hostnqn", "hostid",
		"hostkey", "ctrlkey", "keyring", "tls_key", "tls_key_identity",
		"persistent",
		NULL,
	};
	{
		const char * const *kp;
		PyObject *_tmp = PySet_New(NULL);
		for (kp = libnvme_fabrics_config_keys; *kp; kp++) {
			PyObject *_s = PyUnicode_FromString(*kp);
			PySet_Add(_tmp, _s);
			Py_DECREF(_s);
		}
		for (kp = _hand_written_keys; *kp; kp++) {
			PyObject *_s = PyUnicode_FromString(*kp);
			PySet_Add(_tmp, _s);
			Py_DECREF(_s);
		}
		fctx_known_keys = PyFrozenSet_New(_tmp);
		Py_DECREF(_tmp);
	}
%}

%pythoncode %{
import os
import sys

# Must match __libnvme_ref_debug_init() in tree.c.
_REF_DEBUG = os.environ.get('LIBNVME_REF_DEBUG', '') not in ('', '0')

from libnvme3._exceptions import (
	NvmeError,
	ConnectError,
	DisconnectError,
	DiscoverError,
	NotConnectedError,
)

def registry_entries(ctx):
	"""Yield (device, attrs) for each live registry entry.

	Wraps the C registry iterators: registry_devices() applies the /dev
	stale-entry check and registry_device_attrs() reads each entry's
	attributes -- all file access happens in libnvme.

	ctx: nvme.GlobalCtx instance

	Yields:
		tuple: (device, attrs) where device is the kernel device name
		(e.g. 'nvme3') and attrs is a dict of attribute name to value.
	"""
	for device in registry_devices(ctx):
		yield device, registry_device_attrs(ctx, device)

def exclusion_match(ctx, transport=None, traddr=None, trsvcid=None,
		    subsysnqn=None, host_traddr=None, host_iface=None,
		    hostnqn=None, hostid=None):
	"""Return True if any exclusion entry matches the given parameters.

	Thin wrapper over the C libnvmf_exclusion_match(): the connection's
	transport ID is built and matched entirely inside libnvme, so the
	directory scan, minimal-match and address-equality semantics all live
	in one place.

	ctx: nvme.GlobalCtx instance.
	transport, traddr, trsvcid, subsysnqn, host_traddr, host_iface,
	hostnqn, hostid: connection parameters (all optional, default None).

	Returns:
		True if excluded, False otherwise.
	"""
	return _exclusion_match(ctx, transport, traddr, trsvcid, subsysnqn,
				host_traddr, host_iface, hostnqn, hostid)
%}

/*############################################################################*/

/* All typemaps must be defined before the %include statements below so that
 * they are in scope when SWIG processes the struct and method declarations.
 */

/* Override SWIG's default char * struct-member setter.  SWIG's built-in
 * uses memcpy(malloc(...)) which leaks the old value and triggers
 * -Wdiscarded-qualifiers for const char *.  Use free + strdup instead.
 */
%typemap(memberin) char * {
	free($1);
	$1 = $input ? strdup($input) : NULL;
}
%typemap(memberin) const char * {
	free((char *)$1);
	$1 = $input ? strdup($input) : NULL;
}

/* Convert a Python dict to a struct libnvmf_context * automatically.
 * arg1 is the libnvme_global_ctx * (first argument of the enclosing function).
 * The context is created here and freed by %typemap(freearg) after the call.
 */
%typemap(in) struct libnvmf_context * (struct libnvmf_context *temp = NULL) {
	if (!PyDict_Check($input)) {
		PyErr_SetString(PyExc_TypeError,
				"expected a dict for fabrics context argument");
		SWIG_fail;
	}
	if (libnvmf_context_create(arg1, NULL, NULL, NULL, NULL, &temp)) {
		PyErr_SetString(PyExc_RuntimeError,
				"failed to create fabrics context");
		SWIG_fail;
	}
	if (set_fctx_from_dict(arg1, temp, $input)) {
		libnvmf_context_free(temp);
		temp = NULL;
		SWIG_fail;
	}
	$1 = temp;
}

%typemap(freearg) struct libnvmf_context * {
	libnvmf_context_free($1);
}

%typemap(out) uint8_t [8] {
	$result = PyBytes_FromStringAndSize((char *)$1, 8);
};

%typemap(out) uint8_t [16] {
	$result = PyBytes_FromStringAndSize((char *)$1, 16);
};

%typemap(newfree) struct nvmf_discovery_log * {
	free($1);
}

%typemap(out) struct nvmf_discovery_log * {
	struct nvmf_discovery_log *log = $1;
	int numrec = log ? log->numrec : 0;
	int i;
	PyObject *obj = PyList_New(numrec);
	if (!obj) return NULL;

	for (i = 0; i < numrec; i++) {
		struct nvmf_disc_log_entry *e = &log->entries[i];
		PyObject *entry = PyDict_New(), *val;

		val = PyUnicode_FromString(libnvmf_trtype_str(e->trtype));
		PyDict_SetItemStringDecRef(entry, "trtype", val);

		val = PyUnicode_FromString(libnvmf_adrfam_str(e->adrfam));
		PyDict_SetItemStringDecRef(entry, "adrfam", val);

		val = PyUnicode_FromString(e->traddr);
		PyDict_SetItemStringDecRef(entry, "traddr", val);
		val = PyUnicode_FromString(e->trsvcid);
		PyDict_SetItemStringDecRef(entry, "trsvcid", val);
		val = PyUnicode_FromString(e->subnqn);
		PyDict_SetItemStringDecRef(entry, "subnqn", val);

		val = PyUnicode_FromString(libnvmf_subtype_str(e->subtype));
		PyDict_SetItemStringDecRef(entry, "subtype", val);

		val = PyUnicode_FromString(libnvmf_treq_str(e->treq));
		PyDict_SetItemStringDecRef(entry, "treq", val);

		if (e->trtype == NVMF_TRTYPE_TCP) {
			PyObject *tsas = PyDict_New();

			val = PyUnicode_FromString(
				libnvmf_sectype_str(e->tsas.tcp.sectype));
			PyDict_SetItemStringDecRef(tsas, "sectype", val);
			PyDict_SetItemStringDecRef(entry, "tsas", tsas);
		} else if (e->trtype == NVMF_TRTYPE_RDMA) {
			PyObject *tsas = PyDict_New();

			val = PyUnicode_FromString(
				libnvmf_qptype_str(e->tsas.rdma.qptype));
			PyDict_SetItemStringDecRef(tsas, "qptype", val);

			val = PyUnicode_FromString(
				libnvmf_prtype_str(e->tsas.rdma.prtype));
			PyDict_SetItemStringDecRef(tsas, "prtype", val);

			val = PyUnicode_FromString(
				libnvmf_cms_str(e->tsas.rdma.cms));
			PyDict_SetItemStringDecRef(tsas, "cms", val);
			PyDict_SetItemStringDecRef(entry, "tsas", tsas);
		}

		val = PyLong_FromLong(e->portid);
		PyDict_SetItemStringDecRef(entry, "portid", val);
		val = PyLong_FromLong(e->cntlid);
		PyDict_SetItemStringDecRef(entry, "cntlid", val);
		val = PyLong_FromLong(e->asqsz);
		PyDict_SetItemStringDecRef(entry, "asqsz", val);
		val = PyLong_FromLong(e->eflags);
		PyDict_SetItemStringDecRef(entry, "eflags", val);
		PyList_SetItem(obj, i, entry); /* steals ref. to object - no need to decref */
	}
	$result = obj;
};

/* These %include statements must be located after the main %{...%} block and
 * all %typemap directives above, so that typemaps are in scope when SWIG
 * processes the struct and method declarations in the included files.
 */
%include "nvme-manual-bridges.i"
%include "accessors.i"
%include "attr-accessors.i"
%include "accessors-fabrics.i"

/* Propagate any Python exception set inside the helper function.
 * raise_nvme() sets the exception; SWIG_fail jumps to the fail: label
 * in the wrapper (not in the extracted SWIGINTERN helper), so it must
 * live here rather than inside the %extend function body. */
%exception libnvme_ctrl::connect {
	$action
	if (PyErr_Occurred()) SWIG_fail;
}
%exception libnvme_ctrl::disconnect {
	$action
	if (PyErr_Occurred()) SWIG_fail;
}
%exception libnvme_ctrl::discover {
	$action
	if (PyErr_Occurred()) SWIG_fail;
}

#include "tree.h"
#include "fabrics.h"

%feature("autodoc", "Read an NBFT binary table from disk.\n"
		"\n"
		"Args:\n"
		"    filename: Path to the NBFT binary file.\n"
		"\n"
		"Returns:\n"
		"    A dict containing the NBFT data, or None on failure.") nbft_get;
PyObject *nbft_get(struct libnvme_global_ctx *ctx, const char *filename);

%exception config_read {
	$action
	if (PyErr_Occurred()) SWIG_fail;
}
PyObject *config_read(struct libnvme_global_ctx *ctx, const char *file = NULL);

%exception config_defaults {
	$action
	if (PyErr_Occurred()) SWIG_fail;
}
%feature("autodoc", "Read the default connection parameters from a "
		"configuration.\n"
		"\n"
		"These are the defaults for a controller with no configured\n"
		"origin -- one found over mDNS, or learned from a discovery\n"
		"log page -- taken from the top-level file. A drop-in's own\n"
		"overlay is not included. config_discovered_params() gives\n"
		"the parameters for a drop-in.\n"
		"\n"
		"Args:\n"
		"    file: Path to the main configuration file, or None for\n"
		"          the default.\n"
		"\n"
		"Returns:\n"
		"    {'dc': {...}, 'ioc': {...}} -- the [Discovery Controller\n"
		"    Defaults] and [I/O Controller Defaults] parameters, each\n"
		"    an empty dict when the section is absent.")
		config_defaults;
PyObject *config_defaults(struct libnvme_global_ctx *ctx,
			  const char *file = NULL);

%exception config_discovered_params {
	$action
	if (PyErr_Occurred()) SWIG_fail;
}
%feature("autodoc", "Read the connection parameters of a discovered "
		"controller from a configuration.\n"
		"\n"
		"The parameters come from the file whose [Host] section has\n"
		"hostnqn: the defaults of that file for a discovery\n"
		"controller or an I/O controller. If the file also has a\n"
		"[Discovery Controller] (is_dc True) or [Subsystem] (is_dc\n"
		"False) section with nqn, its kxchap-secret and\n"
		"kxchap-ctrl-secret replace the defaults.\n"
		"\n"
		"Args:\n"
		"    nqn: NQN of the discovered controller, or None.\n"
		"    is_dc: True for a discovery controller.\n"
		"    hostnqn: Host NQN that selects the file, or None for the\n"
		"             top-level file. For a controller found through\n"
		"             a discovery controller, the host NQN of that\n"
		"             discovery controller's connection.\n"
		"    file: Path to the main configuration file, or None for\n"
		"          the default.\n"
		"\n"
		"Returns:\n"
		"    A dict of parameters, or None when no file of the\n"
		"    configuration has hostnqn.")
		config_discovered_params;
PyObject *config_discovered_params(struct libnvme_global_ctx *ctx,
				   const char *nqn, bool is_dc = false,
				   const char *hostnqn = NULL,
				   const char *file = NULL);

%exception config_host {
	$action
	if (PyErr_Occurred()) SWIG_fail;
}
%feature("autodoc", "Read the top-level host identity from a "
		"configuration.\n"
		"\n"
		"The default persona, as written in the top-level file's\n"
		"[Host] section. A drop-in's persona belongs to that\n"
		"drop-in's own connections and is not reported here.\n"
		"\n"
		"Each connection carries the identity it is made under, but a\n"
		"configuration may name a persona and configure no\n"
		"connections at all -- a host that connects only what it\n"
		"discovers. This is how that identity is read.\n"
		"\n"
		"Args:\n"
		"    file: Path to the main configuration file, or None for\n"
		"          the default.\n"
		"\n"
		"Returns:\n"
		"    A dict with 'hostnqn', 'hostid' and 'hostsymname', each\n"
		"    present only when the file names it.")
		config_host;
PyObject *config_host(struct libnvme_global_ctx *ctx,
		      const char *file = NULL);

%exception config_validate {
	$action
	if (PyErr_Occurred()) SWIG_fail;
}
void config_validate(struct libnvme_global_ctx *ctx, const char *file = NULL);

%exception registry_update {
	$action
	if (PyErr_Occurred()) SWIG_fail;
}
void registry_update(struct libnvme_global_ctx *ctx,
		     const char *device, const char *attr, const char *value);

%exception registry_delete {
	$action
	if (PyErr_Occurred()) SWIG_fail;
}
void registry_delete(struct libnvme_global_ctx *ctx,
		     const char *device);

%exception registry_retrieve {
	$action
	if (PyErr_Occurred()) SWIG_fail;
}
PyObject *registry_retrieve(struct libnvme_global_ctx *ctx,
			    const char *device, const char *attr);

%exception registry_devices {
	$action
	if (PyErr_Occurred()) SWIG_fail;
}
PyObject *registry_devices(struct libnvme_global_ctx *ctx);

%exception registry_device_attrs {
	$action
	if (PyErr_Occurred()) SWIG_fail;
}
PyObject *registry_device_attrs(struct libnvme_global_ctx *ctx,
				const char *device);

%exception exclusion_lists {
	$action
	if (PyErr_Occurred()) SWIG_fail;
}
PyObject *exclusion_lists(struct libnvme_global_ctx *ctx);

%exception exclusion_entries {
	$action
	if (PyErr_Occurred()) SWIG_fail;
}
PyObject *exclusion_entries(struct libnvme_global_ctx *ctx, const char *name);

/*
 * Wrap the C exclusion_match() (defined in the %{ %} block above) as
 * _exclusion_match(); the public exclusion_match() in %pythoncode wraps that
 * to give the connection fields optional keyword defaults.
 */
%rename(_exclusion_match) exclusion_match;
%exception exclusion_match {
	$action
	if (PyErr_Occurred()) SWIG_fail;
}
PyObject *exclusion_match(struct libnvme_global_ctx *ctx,
			  const char *transport, const char *traddr,
			  const char *trsvcid, const char *subsysnqn,
			  const char *host_traddr, const char *host_iface,
			  const char *hostnqn, const char *hostid);

/* The git version of the loaded libnvme, libnvme3.__git_version__ */
%inline %{
const char *_git_version(void)
{
	return libnvme_get_version(LIBNVME_VERSION_GIT);
}
%}

%rename(_libnvme_first_subsystem)   libnvme_first_subsystem;
%rename(_libnvme_next_subsystem)    libnvme_next_subsystem;
%rename(_libnvme_subsystem_first_ctrl) libnvme_subsystem_first_ctrl;
%rename(_libnvme_subsystem_next_ctrl)  libnvme_subsystem_next_ctrl;
%rename(_libnvme_subsystem_first_ns)   libnvme_subsystem_first_ns;
%rename(_libnvme_subsystem_next_ns)    libnvme_subsystem_next_ns;
%rename(_libnvme_ctrl_first_ns)     libnvme_ctrl_first_ns;
%rename(_libnvme_ctrl_next_ns)      libnvme_ctrl_next_ns;
struct libnvme_subsystem *libnvme_first_subsystem(struct libnvme_host *h);
struct libnvme_subsystem *libnvme_next_subsystem(struct libnvme_host *h, struct libnvme_subsystem *s);
struct libnvme_ctrl *libnvme_subsystem_first_ctrl(struct libnvme_subsystem *s);
struct libnvme_ctrl *libnvme_subsystem_next_ctrl(struct libnvme_subsystem *s, struct libnvme_ctrl *c);
struct libnvme_ns *libnvme_subsystem_first_ns(struct libnvme_subsystem *s);
struct libnvme_ns *libnvme_subsystem_next_ns(struct libnvme_subsystem *s, struct libnvme_ns *n);
struct libnvme_ns *libnvme_ctrl_first_ns(struct libnvme_ctrl *c);
struct libnvme_ns *libnvme_ctrl_next_ns(struct libnvme_ctrl *c, struct libnvme_ns *n);

/*
 * %newobject rather than setting thisown in Python: SWIG only balances its
 * own refcount for proxies that own their pointer from creation.
 */
%newobject libnvme_next_host_ref_at;
%rename(_next_host_ref_at) libnvme_next_host_ref_at;
struct libnvme_host *libnvme_next_host_ref_at(struct libnvme_global_ctx *ctx, struct libnvme_host *h, const char *file, int line);

%extend libnvme_global_ctx {
	%feature("autodoc", "__init__(self, owner=None, hostnqn=None, hostid=None)\n"
		"\n"
		"Create the root context for the libnvme device tree.\n"
		"\n"
		"The device tree starts empty. Call scan_topology() to\n"
		"populate it.\n"
		"Supports use as a context manager (``with GlobalCtx() as ctx:``).\n"
		"\n"
		"Args:\n"
		"    owner: Orchestrator identity (e.g. 'stas', 'nbft').\n"
		"           Pass None if this process does not participate\n"
		"           in the ownership registry.\n"
		"    hostnqn: Default host NQN. Pass None to use\n"
		"           $SYSCONFDIR/nvme/hostnqn.\n"
		"    hostid: Default host identifier. Pass None to use\n"
		"           $SYSCONFDIR/nvme/hostid.") libnvme_global_ctx;
	libnvme_global_ctx(const char *owner = NULL,
			   const char *hostnqn = NULL,
			   const char *hostid = NULL) {
		struct libnvme_global_ctx *ctx;

		ctx = libnvme_create_global_ctx();
		if (!ctx)
			return NULL;
		libnvme_set_logging_file(ctx, stdout);

		if (owner)
			libnvme_set_owner(ctx, owner);

		if (hostnqn)
			libnvme_set_hostnqn(ctx, hostnqn);
		if (hostid)
			libnvme_set_hostid(ctx, hostid);

		return ctx;
	}
	~libnvme_global_ctx() {
		libnvme_free_global_ctx($self);
	}
	struct libnvme_global_ctx* __enter__() {
		return $self;
	}
	struct libnvme_global_ctx* __exit__(PyObject *type, PyObject *value, PyObject *traceback) {
		return $self;
	}
	%feature("autodoc", "Set the libnvme logging verbosity.\n"
		"\n"
		"Args:\n"
		"    level: One of 'debug-verbose', 'debug', 'info', 'warning', or 'err'.") log_level;
	void log_level(const char *level) {
		int log_level = LIBNVME_DEFAULT_LOGLEVEL;
		if (!strcmp(level, "debug-verbose")) log_level = LIBNVME_LOG_DEBUG_VERBOSE;
		else if (!strcmp(level, "debug")) log_level = LIBNVME_LOG_DEBUG;
		else if (!strcmp(level, "info")) log_level = LIBNVME_LOG_INFO;
		else if (!strcmp(level, "warning")) log_level = LIBNVME_LOG_WARN;
		else if (!strcmp(level, "err")) log_level = LIBNVME_LOG_ERR;
		libnvme_set_logging_level($self, log_level, false, false);
	}
	%pythoncode %{
	def hosts(self):
	    """Yield each Host in this context."""
	    h = None
	    while True:
	        if _REF_DEBUG:
	            _frame = sys._getframe(1)
	            file, line = _frame.f_code.co_filename, _frame.f_lineno
	        else:
	            file, line = None, 0
	        h = _next_host_ref_at(self, h, file, line)
	        if h is None:
	            return
	        yield h
	%}
	%feature("autodoc", "Scan the NVMe topology and add what is found to "
		"the device tree.\n"
		"\n"
		"Only adds: a device already in the tree is updated in place, "
		"and nothing is removed. Objects held by the caller stay "
		"valid.") scan_topology;
	void scan_topology() {
		libnvme_scan_topology($self, NULL, NULL);
	}
	%feature("autodoc", "Discard the device tree and scan the NVMe "
		"topology again.\n"
		"\n"
		"Destructive: the whole tree is dropped before the scan. A "
		"subsystem, controller or namespace the caller still holds "
		"becomes invalid, unless its Host is also held. A held Host "
		"stays valid, but is no longer part of the tree: connecting "
		"through it fails, and a hosts() loop in progress ends. Use "
		"it to drop devices that have gone away; use scan_topology() "
		"to pick up new ones.") refresh_topology;
	void refresh_topology() {
		libnvme_refresh_topology($self);
	}
	%feature("autodoc", "Redirect libnvme's on-disk files (registry, exclusion "
		"list, ...) under a /tmp sandbox, for testing.\n"
		"\n"
		"Args:\n"
		"    path: Sandbox directory under /tmp (must contain no '..').\n"
		"\n"
		"Returns:\n"
		"    0 on success, or a negative errno if the path is rejected.") set_test_base_dir;
	int set_test_base_dir(const char *path) {
		return libnvme_set_test_base_dir($self, path);
	}
	%feature("autodoc", "Read sysfs (/sys/class/nvme, ...) below @path, "
		"for testing.\n"
		"\n"
		"Args:\n"
		"    path: Directory that holds the test sysfs tree, or None.\n"
		"\n"
		"Returns:\n"
		"    0 on success, or a negative errno.") set_test_sysfs_dir;
	int set_test_sysfs_dir(const char *path) {
		return libnvme_set_test_sysfs_dir($self, path);
	}
}



%pythonprepend libnvme_host::libnvme_host(struct libnvme_global_ctx *ctx,
				   const char *hostnqn,
				   const char *hostid,
				   const char *hostkey,
				   const char *hostsymname,
				   const char *_file,
				   int _line) {
	if _REF_DEBUG:
	    _frame = sys._getframe(1)
	    _file, _line = _frame.f_code.co_filename, _frame.f_lineno}
%pythonappend libnvme_host::libnvme_host(struct libnvme_global_ctx *ctx,
				   const char *hostnqn,
				   const char *hostid,
				   const char *hostkey,
				   const char *hostsymname,
				   const char *_file,
				   int _line) {
	self.__parent = ctx  # Keep a reference to parent to ensure garbage collection happens in the right order}
%extend libnvme_host {
	%feature("autodoc", "__init__(self, ctx, hostnqn=None, hostid=None, hostkey=None, hostsymname=None)\n"
		"\n"
		"Create a host (initiator) identity object.\n"
		"\n"
		"Supports use as a context manager (``with Host(ctx) as h:``).\n"
		"\n"
		"Args:\n"
		"    ctx:         Global context.\n"
		"    hostnqn:     Host NQN. Defaults to the system-wide value.\n"
		"    hostid:      Host UUID. Defaults to the system-wide value.\n"
		"    hostkey:     KX-HMAC-CHAP host key.\n"
		"    hostsymname: Symbolic host name.") libnvme_host;
	libnvme_host(struct libnvme_global_ctx *ctx,
		     const char *hostnqn = NULL,
		     const char *hostid = NULL,
		     const char *hostkey = NULL,
		     const char *hostsymname = NULL,
		     const char *_file = NULL,
		     int _line = 0) {
		struct libnvme_host *h;
		int err;

		if (!hostnqn)
			hostnqn = ctx->hostnqn;
		if (!hostid)
			hostid = ctx->hostid;

		libnvme_topology_guard(ctx);

		err = libnvme_get_host_ref_at(ctx, hostnqn, hostid, &h,
					      _file, _line);
		if (err)
			return NULL;

		if (hostsymname)
			libnvme_host_set_hostsymname(h, hostsymname);
		if (hostkey)
			libnvme_host_set_kxchap_host_key(h, hostkey);

		return h;
	}
	~libnvme_host() {
		libnvme_host_unref_at($self, "<gc>", 0);
	}
	struct libnvme_host* __enter__() {
		return $self;
	}
	struct libnvme_host* __exit__(PyObject *type, PyObject *value, PyObject *traceback) {
		return $self;
	}
	PyObject* __str__() {
		return PyUnicode_FromFormat("nvme.Host(%s,%s)", STR_OR_NONE($self->hostnqn), STR_OR_NONE($self->hostid));
	}
	%pythoncode %{
	def subsystems(self):
	    """Yield each Subsystem under this host."""
	    s = _libnvme_first_subsystem(self)
	    while s:
	        yield s
	        s = _libnvme_next_subsystem(self, s)
	%}
}


%pythonappend libnvme_subsystem::libnvme_subsystem(struct libnvme_global_ctx *ctx,
					     struct libnvme_host *host,
					     const char *subsysnqn,
					     const char *name) {
    self.__parent = host  # Keep a reference to parent to ensure garbage collection happens in the right order}
%extend libnvme_subsystem {
	%feature("autodoc", "__init__(self, ctx, host, subsysnqn, name=None)\n"
		"\n"
		"Look up or create a subsystem entry under the given host.\n"
		"\n"
		"Args:\n"
		"    ctx:       Global context.\n"
		"    host:      Parent Host object.\n"
		"    subsysnqn: Subsystem NQN.\n"
		"    name:      Optional subsystem device name.") libnvme_subsystem;
	libnvme_subsystem(struct libnvme_global_ctx *ctx,
			  struct libnvme_host *host,
			  const char *subsysnqn,
			  const char *name = NULL) {
		struct libnvme_subsystem *s;

		if (libnvme_get_subsystem(ctx, host, name, subsysnqn, &s))
			return NULL;

		return s;
	}
	~libnvme_subsystem() {
		/* tree-owned, do not free */
	}
	struct libnvme_subsystem* __enter__() {
		return $self;
	}
	struct libnvme_subsystem* __exit__(PyObject *type, PyObject *value, PyObject *traceback) {
		return $self;
	}
	PyObject *__str__() {
		return PyUnicode_FromFormat("nvme.Subsystem(%s,%s)", STR_OR_NONE($self->name), STR_OR_NONE($self->subsysnqn));
	}
	%pythoncode %{
	def controllers(self):
	    """Yield each Ctrl under this subsystem."""
	    c = _libnvme_subsystem_first_ctrl(self)
	    while c:
	        yield c
	        c = _libnvme_subsystem_next_ctrl(self, c)
	%}
	%pythoncode %{
	def namespaces(self):
	    """Yield each Namespace under this subsystem."""
	    ns = _libnvme_subsystem_first_ns(self)
	    while ns:
	        yield ns
	        ns = _libnvme_subsystem_next_ns(self, ns)
	%}
	%immutable host;
	struct libnvme_host *host;
}


%pythonappend libnvme_ctrl::connect(struct libnvme_host *h) {
    self.__host = h  # Keep a reference to parent to ensure ctrl obj gets GCed before host}
%pythonappend libnvme_ctrl::load_from_device(struct libnvme_host *h, int instance) {
    self.__host = h  # Keep a reference to parent to ensure ctrl obj gets GCed before host}
%extend libnvme_ctrl {
	%feature("autodoc", "__init__(self, ctx, cfg)\n"
		"\n"
		"Create a new NVMe-oF controller object.\n"
		"\n"
		"``cfg`` is a flat dict — all keys are at the top level, no nesting.\n"
		"An unknown key raises KeyError immediately.\n"
		"\n"
		"  cfg keys:\n"
		"\n"
		"    Required:\n"
		"      subsysnqn (str)  -- Subsystem NQN\n"
		"      transport (str)  -- Transport type: 'tcp', 'rdma', 'loop', 'fc'\n"
		"\n"
		"    Connection (optional):\n"
		"      traddr (str)       -- Transport address\n"
		"      trsvcid (str)      -- Service ID (port number)\n"
		"      host_traddr (str)  -- Host transport address\n"
		"      host_iface (str)   -- Host network interface\n"
		"\n"
		"    Fabrics config (optional):\n"
		"      queue_size (int)             -- IO queue entries\n"
		"      nr_io_queues (int)           -- Number of IO queues\n"
		"      reconnect_delay (int)        -- Reconnect interval in seconds\n"
		"      ctrl_loss_tmo (int)          -- Controller loss timeout in seconds\n"
		"      fast_io_fail_tmo (int)       -- Fast I/O fail timeout in seconds\n"
		"      keep_alive_tmo (int)         -- Keep-alive timeout in seconds\n"
		"      nr_write_queues (int)        -- Queues reserved for writes only\n"
		"      nr_poll_queues (int)         -- Queues reserved for polling\n"
		"      tos (int)                    -- Type of service\n"
		"      keyring_id (int)             -- Keyring ID for key lookup\n"
		"      tls_key_id (int)             -- TLS PSK key ID\n"
		"      tls_configured_key_id (int)  -- TLS PSK key ID for connect command\n"
		"      duplicate_connect (bool)     -- Allow duplicate connections\n"
		"      disable_sqflow (bool)        -- Disable SQ flow control\n"
		"      hdr_digest (bool)            -- Header digest (TCP only)\n"
		"      data_digest (bool)           -- Data digest (TCP only)\n"
		"      tls (bool)                   -- Enable TLS (TCP only)\n"
		"      concat (bool)                -- Secure concatenation (TCP only)\n"
		"\n"
		"    Host identity (optional):\n"
		"      hostnqn (str)  -- Host NQN, overrides the system-wide default\n"
		"      hostid (str)   -- Host ID, overrides the system-wide default\n"
		"\n"
		"    Authentication and TLS (optional):\n"
		"      hostkey (str)           -- Host DH-HMAC-CHAP key\n"
		"      ctrlkey (str)           -- Controller DH-HMAC-CHAP key\n"
		"      keyring (str)           -- Keyring identifier\n"
		"      tls_key (str)           -- TLS key, or 'pin:<value>' for PIN-derived key\n"
		"      tls_key_identity (str)  -- TLS key identity string\n"
		"\n"
		"    Persistence (optional):\n"
		"      persistent (str)  -- 'no', 'auto', or 'force': keep the\n"
		"                           connection alive after process exit;\n"
		"                           'auto' does so only where the target's\n"
		"                           own EPCSD flag supports it\n"
		"\n"
		"  Examples::\n"
		"\n"
		"    import nvme\n"
		"\n"
		"    ctx = nvme.GlobalCtx()\n"
		"\n"
		"    # Discover controllers at a remote target\n"
		"    with nvme.Ctrl(ctx, {\n"
		"        'subsysnqn': 'nqn.2014-08.org.nvmexpress.discovery',\n"
		"        'transport': 'tcp',\n"
		"        'traddr':    '192.168.1.100',\n"
		"        'trsvcid':   '8009',\n"
		"    }) as c:\n"
		"        log = c.discover()\n"
		"\n"
		"    # Connect to a subsystem with TLS and header digest\n"
		"    host = nvme.Host(ctx)\n"
		"    with nvme.Ctrl(ctx, {\n"
		"        'subsysnqn':  'nqn.2019-08.org.nvmexpress:uuid:...',\n"
		"        'transport':  'tcp',\n"
		"        'traddr':     '192.168.1.100',\n"
		"        'trsvcid':    '4420',\n"
		"        'hdr_digest': True,\n"
		"        'tls':        True,\n"
		"    }) as c:\n"
		"        c.connect(host)\n"
	) libnvme_ctrl;
	libnvme_ctrl(struct libnvme_global_ctx *ctx, struct libnvmf_context *fctx) {
		struct libnvme_ctrl *c;

		if (libnvmf_create_ctrl(ctx, fctx, &c)) {
			PyErr_SetString(PyExc_RuntimeError,
					"failed to create ctrl");
			return NULL;
		}
		return c;
	}
	~libnvme_ctrl() {
		libnvme_free_ctrl($self);
	}
	struct libnvme_ctrl* __enter__() {
		return $self;
	}
	struct libnvme_ctrl* __exit__(PyObject *type, PyObject *value, PyObject *traceback) {
		if (libnvme_ctrl_get_name($self))
			libnvmf_disconnect_ctrl($self);
		return $self;
	}

	%feature("autodoc", "Bind this controller object to an existing kernel NVMe device.\n"
		"\n"
		"Associates the object with the kernel device identified by\n"
		"``instance`` (e.g. 0 for /dev/nvme0).\n"
		"\n"
		"Args:\n"
		"    h:        Host object.\n"
		"    instance: Kernel device instance number.\n"
		"\n"
		"Returns:\n"
		"    True on success, False on failure.") load_from_device;
	bool load_from_device(struct libnvme_host *h, int instance) {
		return libnvme_init_ctrl(h, $self, instance) == 0;
	}

	%feature("autodoc", "Connect this controller to an NVMe-oF target.\n"
		"\n"
		"Establishes the kernel connection. This call may block while\n"
		"performing network operations. Other Python threads continue\n"
		"to run during this time.\n"
		"\n"
		"Args:\n"
		"    h: Host object to associate with the connection.\n"
		"\n"
		"Raises:\n"
		"    ConnectError: Connection failed.") connect;
	void connect(struct libnvme_host *h) {
		int ret;

		Py_BEGIN_ALLOW_THREADS  /* Release Python GIL */
		ret = libnvmf_add_ctrl(h, $self);
		Py_END_ALLOW_THREADS    /* Reacquire Python GIL */

		if (ret) {
			raise_nvme(NvmeConnectError, ret);
			return;
		}
	}
	%feature("autodoc", "Rescan this controller and refresh its namespace list.") rescan;
	void rescan() {
		libnvme_rescan_ctrl($self);
	}
	%feature("autodoc", "Disconnect this controller from the NVMe-oF target.\n"
		"\n"
		"Raises:\n"
		"    NotConnectedError: Controller is not currently connected.\n"
		"    DisconnectError: Disconnect failed.") disconnect;
	void disconnect() {
		int ret;
		const char *dev;

		dev = libnvme_ctrl_get_name($self);
		if (!dev) {
			raise_not_connected();
			return;
		}
		Py_BEGIN_ALLOW_THREADS  /* Release Python GIL */
		ret = libnvmf_disconnect_ctrl($self);
		Py_END_ALLOW_THREADS    /* Reacquire Python GIL */
		if (ret < 0) {
			raise_nvme(NvmeDisconnectError, ret);
			return;
		}
	}

	bool _registration_supported() {
		return libnvmf_is_registration_supported($self);
	}
	bool _connected() {
		return libnvme_ctrl_get_name($self) != NULL;
	}
	%pythoncode %{
	@property
	def connected(self):
		"""True if this controller is currently connected."""
		return self._connected()
	@property
	def registration_supported(self):
		"""True if this controller supports explicit host registration."""
		return self._registration_supported()
	%}

	%feature("autodoc", "Register this controller with the NVMe-oF DIM service.\n"
		"\n"
		"Returns:\n"
		"    None on success, or an error string describing the failure.") registration_control;
	PyObject *registration_control(enum nvmf_dim_tas tas) {
		__u32 result;
		int   status;

		Py_BEGIN_ALLOW_THREADS  /* Release Python GIL */
		    status = libnvmf_register_ctrl($self, NVMF_DIM_TAS_REGISTER, &result);
		Py_END_ALLOW_THREADS    /* Reacquire Python GIL */

		if (status != NVME_SC_SUCCESS) {
			/* On error, return an error message */
			return (status < 0) ?
			    PyUnicode_FromFormat("Status:0x%04x - %s", status, libnvme_status_to_string(status, false)) :
			    PyUnicode_FromFormat("Result:0x%04x, Status:0x%04x - %s", result, status, libnvme_status_to_string(status, false));
		}

		/* On success, return None */
		Py_RETURN_NONE;
	}

	%feature("autodoc", "Retrieve the discovery log page from a connected discovery controller.\n"
		"\n"
		"This call may block while performing network operations.\n"
		"Other Python threads continue to run during this time.\n"
		"\n"
		"Args:\n"
		"    lsp:         Log Specific Parameter (default 0).\n"
		"    max_retries: Maximum number of retries (default 6).\n"
		"\n"
		"Returns:\n"
		"    A list of discovery log entries. Each entry is a dictionary\n"
		"    describing a reachable controller or referral, with keys such\n"
		"    as ``trtype``, ``traddr``, ``trsvcid``, ``subnqn``, and\n"
		"    ``subtype``.\n"
		"\n"
		"Raises:\n"
		"    NotConnectedError: Controller is not connected.\n"
		"    DiscoverError: Discovery failed.") discover;
	%newobject discover;
	struct nvmf_discovery_log *discover(int lsp = 0, int max_retries = 6) {
		struct nvmf_discovery_log *logp = NULL;
		struct libnvmf_discovery_args *args = NULL;
		int ret;

		if (!libnvme_ctrl_get_name($self)) {
			raise_not_connected();
			return NULL;
		}
		ret = libnvmf_discovery_args_new(&args);
		if (ret) {
			raise_nvme(NvmeDiscoverError, ret);
			return NULL;
		}
		libnvmf_discovery_args_set_lsp(args, lsp);
		libnvmf_discovery_args_set_max_retries(args, max_retries);
		Py_BEGIN_ALLOW_THREADS  /* Release Python GIL */
		    ret = libnvmf_get_discovery_log($self, args, &logp);
		Py_END_ALLOW_THREADS    /* Reacquire Python GIL */
		libnvmf_discovery_args_free(args);

		if (ret || logp == NULL) {
			raise_nvme(NvmeDiscoverError, ret);
			return NULL;
		}
		return logp;
	}

	%feature("autodoc", "Fetch the Supported Log Pages log.\n"
		"\n"
		"Args:\n"
		"    rae: Retain Asynchronous Events (default True).\n"
		"\n"
		"Returns:\n"
		"    A list of integers, one per Log Identifier, encoding its\n"
		"    supported features.\n"
		"\n"
		"Raises:\n"
		"    NvmeError: The command failed.") get_supported_log_pages;
	PyObject *get_supported_log_pages(bool rae = true) {
		struct nvme_supported_log_pages log;
		struct libnvme_passthru_cmd cmd;
		PyObject *obj = NULL;
		int ret = 0;

		Py_BEGIN_ALLOW_THREADS  /* Release Python GIL */
		    nvme_init_get_log_supported_log_pages(&cmd, NVME_CSI_NVM, &log);
		    ret = libnvme_get_log(libnvme_ctrl_get_transport_handle($self), &cmd, rae, NVME_LOG_PAGE_PDU_SIZE);
		Py_END_ALLOW_THREADS    /* Reacquire Python GIL */

		if (ret) {
			raise_nvme(NvmeError, ret);
			return NULL;
		}

		obj = PyList_New(NVME_LOG_SUPPORTED_LOG_PAGES_MAX);
		if (!obj) return NULL;

		for (int i = 0; i < NVME_LOG_SUPPORTED_LOG_PAGES_MAX; i++)
			PyList_SetItem(obj, i, PyLong_FromLong(le32_to_cpu(log.lid_support[i]))); /* steals ref. to object - no need to decref */

		return obj;
	}

	PyObject* __str__() {
		return $self->address ?
		       PyUnicode_FromFormat("nvme.Ctrl(transport=%s,%s)", STR_OR_NONE($self->transport), STR_OR_NONE($self->address)) :
		       PyUnicode_FromFormat("nvme.Ctrl(transport=%s)", STR_OR_NONE($self->transport));
	}

	%pythoncode %{
	def namespaces(self):
	    """Yield each Namespace under this controller."""
	    ns = _libnvme_ctrl_first_ns(self)
	    while ns:
	        yield ns
	        ns = _libnvme_ctrl_next_ns(self, ns)
	%}
}


%pythonappend libnvme_ns::libnvme_ns(struct libnvme_subsystem *s,
			       unsigned int nsid) {
    self.__parent = s  # Keep a reference to parent to ensure garbage collection happens in the right order}
%extend libnvme_ns {
	%feature("autodoc", "__init__(self, subsystem, nsid)\n"
		"\n"
		"Look up a namespace by ID within a subsystem.\n"
		"\n"
		"Args:\n"
		"    subsystem: Parent Subsystem object.\n"
		"    nsid:      Namespace identifier.") libnvme_ns;
	libnvme_ns(struct libnvme_subsystem *s,
		unsigned int nsid) {
		return libnvme_subsystem_lookup_namespace(s, nsid);
	}
	~libnvme_ns() {
		/* tree-owned, do not free */
	}
	struct libnvme_ns* __enter__() {
		return $self;
	}
	struct libnvme_ns* __exit__(PyObject *type, PyObject *value, PyObject *traceback) {
		return $self;
	}
	PyObject *__str__() {
		return PyUnicode_FromFormat("nvme.Namespace(%u)", $self->nsid);
	}
}


// We want to swig all the #define and enum from nvme-types.h, but none of the structs.
#pragma SWIG nowarn=503             // Supress warnings about unnamed struct
#define __attribute__(x)
%rename($ignore, %$isclass) "";     // ignore all classes/structs
%rename($ignore, %$isfunction) "";  // ignore all functions
%rename($ignore, %$isunion) "";     // ignore all unions
%rename($ignore, %$isvariable) "";  // ignore all variables

%include "../src/nvme/nvme-types-base-common.h"
%include "../src/nvme/nvme-types-base.h"
%include "../src/nvme/nvme-types-base-id.h"
%include "../src/nvme/nvme-types-base-feat.h"
%include "../src/nvme/nvme-types-base-log.h"
%include "../src/nvme/nvme-types-fabrics.h"
%include "../src/nvme/nvme-types-mi.h"
%include "../src/nvme/nvme-types-zns.h"
