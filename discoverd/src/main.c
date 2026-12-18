// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * This file is part of nvme-cli.
 * Copyright (c) 2026 Dell Technologies Inc. or its subsidiaries.
 *
 * Authors: Martin Belanger <martin.belanger@dell.com>
 */

#include <dirent.h>
#include <errno.h>
#include <getopt.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ifaddrs.h>

#include <systemd/sd-bus.h>
#include <systemd/sd-daemon.h>
#include <systemd/sd-event.h>

#include <ccan/list/list.h>
#include <ccan/str/str.h>

#include <daemon-util/log.h>
#include <daemon-util/resolve.h>
#include <daemon-util/work.h>
#include <daemon-util/signals.h>
#include <shared/array-util.h>
#include <shared/cleanup-util.h>
#include <shared/sig-util.h>
#include <shared/string-util.h>
#include <shared/time-util.h>
#include <nvme/config.h>
#include <nvme/exclusion.h>
#include <nvme/fabrics.h>
#include <nvme/lib.h>
#include <nvme/registry.h>
#include <nvme/util.h>

#include "inventory.h"
#include "json-util.h"
#include "config.h"
#include "control.h"
#include "ctx.h"
#include "dlp.h"
#include "events.h"
#include "fc.h"
#include "mdns.h"
#include "state.h"
#include "sysfs.h"
#include "tid.h"
#include "units.h"

// Exponential backoff for failed (re)connect attempts: 1s, 2s, 4s, ... capped
// at 5 min. A DC found only through mDNS or FC kickstart additionally gives
// up after dc-giveup-timeout (default 72hours) of unbroken failure and is
// dropped from tracking: no admin asked for it. Everything an admin asked
// for retries forever: the NBFT, the configuration, and what a DLP lists.
#define RETRY_INITIAL_DELAY_SEC 1
#define RETRY_MAX_DELAY_SEC     300

// Name lookups of the fabrics configuration that run at the same time.
#define RESOLVE_WORKERS		8
#define DLP_WORKERS		4

struct active_ctrl {
	struct list_node entry;
	char *unit_name;    // "nvme-discoverd-<12hex>.service"
	char *devname;      // "nvmeX"; NULL until confirmed in sysfs
	struct libnvmf_tid *tid;
	bool is_dc;
	unsigned int attempts;   // consecutive failed (re)connect attempts
	uint64_t giveup_at_usec; // 0 = no deadline armed (ctrl_arm_giveup)
	sd_event_source *retry_timer; // NULL when no retry pending

	// The NCC bit of this IOC's DLP entry, at the last read of the DLP.
	bool ncc;
	// Retries stopped for NCC, until NCC is cleared (ncc_stop()).
	bool ncc_stopped;

	/*
	 * EPCSD this DC's own referral entry carried in its parent's
	 * Discovery Log Page, if this DC was reached via referral. Fallback
	 * for when this DC's own self entry (SUBTYPE 03h) turns out to be
	 * absent from its own Discovery Log Page. Unset for primary DCs
	 * (statically configured, mDNS-discovered, or NBFT) — they have no
	 * parent.
	 */
	bool parent_epcsd_known;
	bool parent_epcsd; // meaningful only if parent_epcsd_known

	// This DC's resolved "persistent" setting is "force": keep it
	// connected regardless of what its own EPCSD bit reports.
	bool force_persistent;
	bool force_persistent_logged; // log_info_once() marker

	sd_event_source *epcsd_poll_timer; // NULL when not EPCSD-parked

	// Desired at the last release_undesired() pass, see there.
	bool desired;

	// A DC whose DLP was fetched since nvme-discoverd started.
	bool dlp_fetched;

	// A DC not live at its job completion: fetch its DLP when it is.
	bool dlp_on_connected;

	struct dmn_work *dlp_read; // NULL when no DLP read runs
	bool dlp_again;            // read the DLP again when this read ends
};

/*
 * A controller from the file of last known desired controllers that is
 * not decided yet. See decide_saved().
 */
struct saved_ctrl {
	struct list_node entry;
	char *source;
	struct libnvmf_tid *tid;
	struct libnvmf_tid *parent; // the DC that listed it, for "dlp"
};

static LIST_HEAD(g_saved);

static LIST_HEAD(g_ctrls);
static struct discoverd_ctx ctx;

static struct active_ctrl *ctrl_find_by_unit(const char *unit_name)
{
	struct active_ctrl *e;

	list_for_each(&g_ctrls, e, entry) {
		if (streq(e->unit_name, unit_name))
			return e;
	}
	return NULL;
}

static struct active_ctrl *ctrl_find_by_devname(const char *devname)
{
	struct active_ctrl *e;

	list_for_each(&g_ctrls, e, entry) {
		if (shr_streq0(e->devname, devname))
			return e;
	}
	return NULL;
}

static void ctrl_free(struct active_ctrl *e)
{
	if (!e)
		return;
	sd_event_source_unref(e->retry_timer);
	sd_event_source_unref(e->epcsd_poll_timer);
	dmn_work_cancel(e->dlp_read);
	tid_free(e->tid);
	free(e->unit_name);
	free(e->devname);
	free(e);
}

static void schedule_release(bool check_exclusions);

static int ctrl_add(const char *unit_name, const struct libnvmf_tid *t,
		    bool is_dc, const struct libnvmf_params *params)
{
	struct active_ctrl *e;

	if (ctrl_find_by_unit(unit_name))
		return 0; // already tracked

	e = calloc(1, sizeof(*e));
	if (!e)
		return -ENOMEM;

	e->unit_name = strdup(unit_name);
	e->tid = libnvmf_tid_dup(t);
	e->is_dc = is_dc;
	e->desired = inventory_is_desired(ctx.inventory, t);
	e->force_persistent = params &&
		shr_streqcase0(libnvmf_params_get(params, "persistent"),
			       "force");
	if (!e->unit_name || !e->tid) {
		ctrl_free(e);
		return -ENOMEM;
	}

	list_add(&g_ctrls, &e->entry);
	schedule_release(false); // the saved desired set changes
	return 0;
}

static void ctrl_remove(struct active_ctrl *entry)
{
	list_del_init(&entry->entry);
	ctrl_free(entry);
	schedule_release(false); // the saved desired set changes
}

/*
 * Release @unit_name's controller, and leave its connection up. The state
 * goes first, so that the unit's ExecStop= has nothing to disconnect. Then
 * the unit is stopped and the registry owner is cleared. @devname may be
 * NULL when the controller is not connected.
 */
static void release_unit(const char *unit_name, const char *devname,
			 const struct libnvmf_tid *tid, const char *reason)
{
	state_remove_devid(unit_name);
	if (devname) {
		__cleanup_free char *owner_unit = state_read_unit(devname);

		if (shr_streq0(owner_unit, unit_name))
			state_remove_ctrl(devname);
	}

	if (unit_exists(ctx.umgr, unit_name))
		unit_stop(ctx.umgr, unit_name);

	/* Only clear an owner that is still ours. */
	if (devname &&
	    !libnvmf_registry_attr_equal(ctx.nvme_ctx, devname, "owner",
					 "discoverd")) {
		int r = libnvmf_registry_update(ctx.nvme_ctx, devname,
						"owner", NULL);

		if (r < 0)
			log_warn("%s | %s - failed to clear registry owner: %s",
				 libnvmf_tid_str(tid), devname, strerror(-r));
	}

	log_info("%s | %s - %s, released", libnvmf_tid_str(tid),
		 devname ? devname : "-", reason);
}

/* Release a tracked controller, and stop tracking it. */
static void ctrl_release(struct active_ctrl *e, const char *reason)
{
	__cleanup_free char *read_devname = NULL;
	const char *devname = e->devname;

	if (!devname)
		devname = read_devname = unit_read_devid(e->unit_name);

	release_unit(e->unit_name, devname, e->tid, reason);
	ctrl_remove(e);
}

static bool devname_matches_tid(const char *devname,
				const struct libnvmf_tid *tid);

static void saved_free(struct saved_ctrl *s)
{
	list_del_init(&s->entry);
	free(s->source);
	tid_free(s->tid);
	tid_free(s->parent);
	free(s);
}

/*
 * Decide a saved controller that nvme-discoverd did not adopt at startup.
 * Returns true when it is decided, and false while it waits for the DLP of
 * the DC that listed it.
 */
static bool decide_saved(struct saved_ctrl *s)
{
	__cleanup_free char *unit_name = tid_unit_name(s->tid);
	__cleanup_free char *devname = NULL;

	if (!unit_name || ctrl_find_by_unit(unit_name) ||
	    inventory_is_desired(ctx.inventory, s->tid))
		return true;

	if (streq(s->source, "dlp") && s->parent &&
	    inventory_is_desired(ctx.inventory, s->parent)) {
		__cleanup_free char *dc_unit = tid_unit_name(s->parent);
		struct active_ctrl *dc = dc_unit ?
			ctrl_find_by_unit(dc_unit) : NULL;

		if (!dc || !dc->dlp_fetched)
			return false;
	}

	/* The kernel reuses device names: check it is still this one. */
	devname = unit_read_devid(unit_name);
	if (devname && !devname_matches_tid(devname, s->tid)) {
		free(devname);
		devname = NULL;
	}

	/* No unit and no connection: nothing is left to release. */
	if (!devname && !unit_exists(ctx.umgr, unit_name))
		return true;

	release_unit(unit_name, devname, s->tid,
		     "no longer desired since the last run");
	return true;
}

/*
 * Rewrite the file of last known desired controllers: the tracked
 * controllers that are desired, and the saved ones not decided yet.
 */
static void save_desired(void)
{
	__cleanup_free char *content = NULL;
	struct active_ctrl *e;
	struct saved_ctrl *s;
	size_t size = 0;
	FILE *f;
	int r;

	f = open_memstream(&content, &size);
	if (!f)
		return;

	list_for_each(&g_ctrls, e, entry) {
		const struct libnvmf_tid *parent;
		const char *source;

		if (!e->desired)
			continue;
		source = inventory_source(ctx.inventory, e->tid, &parent);
		if (!source)
			continue;
		fprintf(f, "%s\t%s\t%s\n", source,
			libnvmf_tid_get_canonical(e->tid),
			parent ? libnvmf_tid_get_canonical(parent) : "-");
	}
	list_for_each(&g_saved, s, entry)
		fprintf(f, "%s\t%s\t%s\n", s->source,
			libnvmf_tid_get_canonical(s->tid),
			s->parent ? libnvmf_tid_get_canonical(s->parent) : "-");

	if (fclose(f) != 0)
		return;

	r = state_write_desired(content);
	if (r < 0)
		log_warn("cannot save the desired controllers: %s",
			 strerror(-r));
}

/*
 * Read the file of last known desired controllers. Discovered DCs become
 * desired again, as they were before the restart. The others wait in
 * g_saved for decide_saved().
 */
static void load_saved(void)
{
	__cleanup_free char *content = state_read_desired();
	char *line, *next;

	for (line = content; line && *line; line = next) {
		char *source, *canon, *parent;
		struct saved_ctrl *s;

		next = strchr(line, '\n');
		if (next)
			*next++ = '\0';
		else
			next = line + strlen(line);

		source = strtok(line, "\t");
		canon = strtok(NULL, "\t");
		parent = strtok(NULL, "\t");
		if (!source || !canon || !parent)
			continue;

		s = calloc(1, sizeof(*s));
		if (!s)
			return;
		list_node_init(&s->entry);
		s->source = strdup(source);
		if (!s->source ||
		    libnvmf_tid_parse(ctx.nvme_ctx, canon, &s->tid) < 0 ||
		    (!streq(parent, "-") &&
		     libnvmf_tid_parse(ctx.nvme_ctx, parent, &s->parent) < 0)) {
			saved_free(s);
			continue;
		}

		if (streq(s->source, "discovered")) {
			inventory_add_discovered_dc(ctx.inventory, s->tid);
			saved_free(s);
			continue;
		}
		list_add_tail(&g_saved, &s->entry);
	}
}

static bool release_pending;
static bool release_check_exclusions;

/*
 * Release the controllers that are no longer desired: desired at the last
 * pass, and not desired now. A controller that was never desired, such as
 * an mDNS DC whose DLP is not fetched yet, is never released here. With
 * @release_check_exclusions, also release the controllers that the
 * exclusion list now matches. NBFT controllers are never released.
 * While a host name of the fabrics configuration is not resolved yet, its
 * controller looks not desired, so the pass waits for on_config_lookup().
 */
static int release_undesired(sd_event_source *src,
			     void *user_data __attribute__((unused)))
{
	struct active_ctrl *e, *next;
	struct saved_ctrl *s, *snext;
	bool check_exclusions;

	release_pending = false;
	sd_event_source_disable_unref(src);

	if (inventory_config_pending(ctx.inventory))
		return 0;

	check_exclusions = release_check_exclusions;
	release_check_exclusions = false;

	list_for_each_safe(&g_ctrls, e, next, entry) {
		bool desired = inventory_is_desired(ctx.inventory, e->tid);

		if (inventory_is_pre_os(ctx.inventory, e->tid))
			continue;

		if (check_exclusions &&
		    libnvmf_exclusion_match(ctx.nvme_ctx, e->tid)) {
			ctrl_release(e, "excluded");
			continue;
		}

		if (e->desired && !desired) {
			ctrl_release(e, "no longer desired");
			continue;
		}

		e->desired = desired;
	}

	list_for_each_safe(&g_saved, s, snext, entry) {
		if (decide_saved(s))
			saved_free(s);
	}

	save_desired();

	return 0;
}

/*
 * Run release_undesired() from the event loop, after the change that
 * called this is complete. Several changes before the pass share it.
 */
static void schedule_release(bool check_exclusions)
{
	sd_event_source *src;
	int r;

	release_check_exclusions |= check_exclusions;
	if (release_pending)
		return;

	r = sd_event_add_defer(ctx.event, &src, release_undesired, NULL);
	if (r < 0) {
		log_warn("cannot schedule the release check: %s",
			 strerror(-r));
		return;
	}
	release_pending = true;
}

/*
 * Take the current desired state as the new reference, without releasing
 * anything. For inventory changes that must not release, such as giving up
 * on a DC.
 */
static void refresh_desired(void)
{
	struct active_ctrl *e;

	list_for_each(&g_ctrls, e, entry)
		e->desired = inventory_is_desired(ctx.inventory, e->tid);
}

/* One connected controller, as sysfs reports it. */
struct scanned_ctrl {
	char *devname;
	struct libnvmf_tid *tid;
	bool is_dc;
	bool live;
};

SHR_PTRARRAY_DEFINE(scanned_ctrl_list, struct scanned_ctrl);

static void scanned_ctrl_free(struct scanned_ctrl *sc)
{
	if (!sc)
		return;
	tid_free(sc->tid);
	free(sc->devname);
	free(sc);
}

/*
 * Snapshot of every connected controller plus the host's interface
 * addresses. Matching one candidate needs both, and both are expensive to
 * build: a sysfs walk reads six attributes per controller, and getifaddrs()
 * dumps the whole address table. A caller about to test many candidates --
 * every entry of a Discovery Log Page, every desired connection at startup
 * -- builds one snapshot and passes it down, instead of paying for both per
 * candidate.
 *
 * The snapshot is deliberately not cached across calls. Addresses and
 * controllers change under a daemon that runs for weeks, and a stale
 * snapshot produces wrong match results rather than merely slow ones.
 */
struct conn_scan {
	struct ifaddrs *iface_list;
	struct scanned_ctrl_list ctrls;
};

static void conn_scan_load(struct conn_scan *scan);
static void conn_scan_free(struct conn_scan *scan);
static const char *find_devname_for_tid(const struct conn_scan *scan,
					const struct libnvmf_tid *tid);

/* Frees a conn_scan on scope exit; a zeroed scan is a safe no-op. */
#define __cleanup_conn_scan __attribute__((cleanup(conn_scan_free)))

/* The owner of @tid: pre-os for a connection of the pre-OS environment. */
static enum unit_owner owner_of(const struct libnvmf_tid *tid)
{
	return inventory_is_pre_os(ctx.inventory, tid) ? UNIT_OWNER_PRE_OS
						       : UNIT_OWNER_DISCOVERD;
}

/*
 * Exclusion + registry-owner check — called before every connect decision.
 *
 * The exclusion list does not apply to the pre-OS environment's connections
 * (inventory_is_pre_os()): the OS environment does not take a pre-OS
 * path out of service.
 *
 * The registry check skips a controller another orchestrator (e.g.
 * nvme-stas) already owns. "discoverd" is discoverd's own registry owner
 * (see unit_start_dc()/unit_start_ioc() in units.c), so a controller
 * discoverd itself owns is never skipped here. "pre-os" (or its old name
 * "nbft") is the pre-OS environment's: discoverd keeps such a controller
 * connected if it is a pre-OS connection it knows of, and leaves it alone
 * otherwise.
 *
 * @owner: the owner of @tid (owner_of()).
 *
 * @scan is a snapshot the caller built before a loop, or NULL to build a
 * throwaway one for this call. It is only consulted when @known_devname
 * is NULL.
 *
 * @known_devname is the existing (or just-removed) device name for @tid,
 * when the caller already has it in hand (on_nvme_remove()); NULL
 * otherwise, in which case this function resolves it itself from @scan
 * (find_devname_for_tid()). Either way the registry is checked directly by
 * device name, never through libnvme's in-process topology tree: that tree
 * is only populated by a caller that has just run libnvme_scan_topology()
 * (true for the CLI's one-shot fabrics commands, never true for this
 * long-running daemon), so a tree-based match would silently report "no
 * owner" for every already-connected controller discoverd didn't itself
 * just scan.
 */
static bool should_connect(const struct conn_scan *scan,
			   const struct libnvmf_tid *tid,
			   const char *known_devname, enum unit_owner owner)
{
	__cleanup_conn_scan struct conn_scan local = { 0 };
	__cleanup_free char *reg_owner = NULL;
	const char *devname = known_devname;
	int r;

	if (owner != UNIT_OWNER_PRE_OS &&
	    libnvmf_exclusion_match(ctx.nvme_ctx, tid)) {
		log_info("%s - excluded, skipping", libnvmf_tid_str(tid));
		return false;
	}

	if (!devname) {
		if (!scan) {
			conn_scan_load(&local);
			scan = &local;
		}
		devname = find_devname_for_tid(scan, tid);
	}

	if (devname) {
		r = libnvmf_registry_retrieve(ctx.nvme_ctx, devname, "owner",
					      &reg_owner);
		if (r == -ENOENT)
			r = 0;
	} else {
		r = 0; // nothing currently connected matching tid
	}

	if (r < 0) {
		log_warn("%s - failed to check registry owner: %s",
			 libnvmf_tid_str(tid), strerror(-r));
		return false;
	}
	if (reg_owner && !streq(reg_owner, "discoverd") &&
	    !(owner == UNIT_OWNER_PRE_OS &&
	      libnvmf_owner_equal(reg_owner, "pre-os"))) {
		log_info("%s - owned by '%s', skipping",
			 libnvmf_tid_str(tid), reg_owner);
		return false;
	}

	return true;
}

/*
 * Resolved connect parameters for @t: those the pre-OS environment
 * recorded for @t or for the pre-OS DC it was learned through (see
 * inventory_pre_os_conn_for()), a statically configured connection's
 * own params, or — for anything discoverd found on its own (NBFT, DLP, FC
 * kickstart) — the discovered-controller defaults for the scope @via_dc
 * was learned through (NULL if @t has no configured parent DC either),
 * with the KX-HMAC-CHAP secrets of the section that has @t's NQN.
 * See libnvmf_config_get_discovered_params() in <nvme/config.h>.
 */
static const struct libnvmf_params *params_for(
		const struct libnvmf_tid *t, bool is_dc,
		const struct libnvmf_config_conn *via_dc)
{
	const struct libnvmf_config_conn *conn =
		inventory_pre_os_conn_for(ctx.inventory, t);
	const struct libnvmf_params *params;

	if (!conn)
		conn = inventory_config_conn_for(ctx.inventory, t);
	// A log page is cached after its entries are connected.
	if (!conn && via_dc && inventory_is_pre_os_conn(ctx.inventory, via_dc))
		conn = via_dc;
	if (conn)
		return libnvmf_config_conn_get_params(conn);
	if (!ctx.fabrics_cfg)
		return NULL;
	if (libnvmf_config_get_discovered_params(ctx.fabrics_cfg,
			libnvmf_config_conn_get_hostnqn(via_dc), is_dc,
			libnvmf_tid_get_subsysnqn(t), &params))
		return NULL;

	return params;
}

static void dlp_fetch(struct active_ctrl *e);
static bool devname_matches_tid(const char *devname,
				const struct libnvmf_tid *tid);

/* Fetch the DLP of an adopted DC. Runs once, from the event loop. */
static int adopted_dc_fetch(sd_event_source *src, void *user_data)
{
	char *unit_name = user_data;
	struct active_ctrl *e = ctrl_find_by_unit(unit_name);

	if (e)
		dlp_fetch(e);

	free(unit_name);
	sd_event_source_disable_unref(src);

	return 0;
}

/*
 * Track a unit this daemon started before it restarted. The connection is
 * already up and @devname names it. Takes ownership of @devname.
 */
static void adopt_ctrl(const char *unit_name, const struct libnvmf_tid *tid,
		       bool is_dc, const struct libnvmf_params *params,
		       char *devname)
{
	struct active_ctrl *e;

	ctrl_add(unit_name, tid, is_dc, params);
	e = ctrl_find_by_unit(unit_name);
	if (!e) {
		free(devname);
		return;
	}
	e->devname = devname;

	log_info("%s | %s - adopted, already connected",
		 libnvmf_tid_str(tid), devname);

	/*
	 * An adopted DC produces no device-add event, so fetch its DLP here.
	 * Otherwise its DLP-sourced IOCs never enter the desired set and are
	 * not reconnected if they drop. Defer the fetch: a referral DC is
	 * adopted while its parent's DLP is being processed, and the parent's
	 * entries reach the inventory only when that is done.
	 */
	if (is_dc) {
		sd_event_source *src;
		char *name = strdup(unit_name);
		int r = -ENOMEM;

		if (name)
			r = sd_event_add_defer(ctx.event, &src,
					       adopted_dc_fetch, name);
		if (r < 0) {
			log_warn("%s - cannot defer DLP fetch: %s",
				 libnvmf_tid_str(tid), strerror(-r));
			free(name);
			dlp_fetch(e);
		}
	}
}

/*
 * Start a transient unit for @tid (as a DC or an IOC) and track it, or adopt
 * the unit if a previous run of this daemon left it connected. Skipped when
 * a unit for this TID is already tracked, so that the same IOC behind two
 * DCs does not issue a duplicate StartTransient. The caller is responsible
 * for the should_connect() decision. @owner: the owner of @tid
 * (owner_of()). @via_dc is the parent DC's config connection, if @tid was
 * learned via that DC's Discovery Log Page; NULL otherwise.
 */
static void start_ctrl(const struct libnvmf_tid *tid, bool is_dc,
		       enum unit_owner owner,
		       const struct libnvmf_config_conn *via_dc)
{
	__cleanup_free char *unit_name = tid_unit_name(tid);
	const struct libnvmf_params *params;
	int r;

	if (!unit_name)
		return;
	if (ctrl_find_by_unit(unit_name))
		return; // already tracked — no duplicate connect

	params = params_for(tid, is_dc, via_dc);

	/*
	 * A transient unit outlives the daemon. Starting it again fails with
	 * -EEXIST, and the recovery for that stops the unit, which
	 * disconnects. So adopt it if its recorded device is still this
	 * connection. Otherwise the unit is stale, and the -EEXIST recovery
	 * below replaces it.
	 *
	 * The kernel reuses nvmeN names, so the recorded device may now be
	 * another orchestrator's connection. Delete the stale state first:
	 * ExecStop= disconnects whatever device it records.
	 */
	if (unit_exists(ctx.umgr, unit_name)) {
		char *devname = unit_read_devid(unit_name);

		if (devname && devname_matches_tid(devname, tid)) {
			adopt_ctrl(unit_name, tid, is_dc, params, devname);
			return;
		}
		state_remove_devid(unit_name);
		if (devname) {
			__cleanup_free char *owner_unit =
				state_read_unit(devname);

			if (shr_streq0(owner_unit, unit_name))
				state_remove_ctrl(devname);
		}
		free(devname);
	}

	r = is_dc ? unit_start_dc(ctx.umgr, tid, params, owner)
		  : unit_start_ioc(ctx.umgr, tid, params, owner);
	if (r >= 0) {
		ctrl_add(unit_name, tid, is_dc, params);
		log_dbg("%s: requested %s unit", libnvmf_tid_str(tid),
			is_dc ? "DC" : "IOC");
	} else {
		log_warn("%s - failed to start %s unit: %s",
			 libnvmf_tid_str(tid), is_dc ? "DC" : "IOC",
			 strerror(-r));
	}
}

struct dlp_fetch_ctx {
	const struct libnvmf_config_conn *via_dc; // conn of dc_tid, or pre-OS
	const struct conn_scan *scan; // shared by every entry's connect check
	struct tid_list iocs;      // for the inventory
	struct tid_list referrals; // for the inventory
	int hops; // the DC's referral hops from its source, -1 if none
	enum unit_owner owner; // the DC's, and so of what it lists
	bool self_seen;
	bool epcsd; // meaningful only if self_seen
};

static int schedule_retry(struct active_ctrl *e);

/*
 * Record the NCC bit of @t's entry in a DLP. A cleared NCC means the CDC
 * is connected to the subsystem again, so retry @t if it stopped for NCC.
 * A no-op if @t is not tracked.
 */
static void record_ncc(const struct libnvmf_tid *t, bool ncc)
{
	__cleanup_free char *unit_name = tid_unit_name(t);
	struct active_ctrl *e;

	if (!unit_name)
		return;
	e = ctrl_find_by_unit(unit_name);
	if (!e)
		return;

	e->ncc = ncc;
	if (ncc || !e->ncc_stopped)
		return;

	log_info("%s - NCC cleared, trying again", libnvmf_tid_str(t));
	e->ncc_stopped = false;
	e->attempts = 0;
	if (schedule_retry(e) < 0)
		log_err("%s - failed to schedule retry", libnvmf_tid_str(t));
}

static void dlp_ioc_callback(const struct libnvmf_tid *t, bool ncc,
			     void *user_data)
{
	struct dlp_fetch_ctx *fctx = user_data;
	struct libnvmf_tid *dup;

	dup = libnvmf_tid_dup(t);
	if (!dup || tid_list_append(&fctx->iocs, dup) < 0) {
		tid_free(dup);
		return;
	}

	if (should_connect(fctx->scan, t, NULL, fctx->owner))
		start_ctrl(t, false, fctx->owner, fctx->via_dc);
	record_ncc(t, ncc);
}

/*
 * Record the EPCSD bit @t's own referral entry carried in its parent's
 * Discovery Log Page, as a fallback for when @t is later connected to and
 * its own self entry turns out to be absent. A no-op if @t is not tracked
 * yet (should_connect() rejected it, or start_ctrl() failed).
 */
static void record_parent_epcsd(const struct libnvmf_tid *t, bool epcsd)
{
	char *unit_name = tid_unit_name(t);
	struct active_ctrl *e;

	if (!unit_name)
		return;

	e = ctrl_find_by_unit(unit_name);
	if (e) {
		e->parent_epcsd_known = true;
		e->parent_epcsd = epcsd;
	}
	free(unit_name);
}

static void dlp_dc_callback(const struct libnvmf_tid *t, bool epcsd,
			    void *user_data)
{
	struct dlp_fetch_ctx *fctx = user_data;
	struct libnvmf_tid *dup;

	dup = libnvmf_tid_dup(t);
	if (!dup || tid_list_append(&fctx->referrals, dup) < 0)
		tid_free(dup);

	/*
	 * Follow a referral only within the hop limit, as the libnvme
	 * discovery walk does. The referrals of a DC that is no longer
	 * desired are not followed either.
	 */
	if (fctx->hops < 0)
		return;
	if (fctx->hops >= INVENTORY_MAX_REFERRAL_HOPS) {
		log_info("%s - referral %d hops from its source, not followed",
			 libnvmf_tid_str(t), fctx->hops + 1);
		return;
	}

	if (should_connect(fctx->scan, t, NULL, fctx->owner)) {
		start_ctrl(t, true, fctx->owner, fctx->via_dc);
		record_parent_epcsd(t, epcsd);
	}
}

static void dlp_self_callback(bool epcsd, void *user_data)
{
	struct dlp_fetch_ctx *fctx = user_data;

	fctx->self_seen = true;
	fctx->epcsd = epcsd;
}

/*
 * Self entry seen: its own EPCSD. Else the parent's referral-entry view
 * of this DC, if any. Else assume EPCSD=0, matching core libnvme's
 * dc_decide().
 */
static bool dc_effective_epcsd(const struct dlp_fetch_ctx *fctx,
			       const struct active_ctrl *e)
{
	if (fctx->self_seen)
		return fctx->epcsd;
	if (e && e->parent_epcsd_known)
		return e->parent_epcsd;
	return false;
}

static void epcsd_park(struct active_ctrl *e);

// Process the DLP of the DC @e.
static void process_dlp(struct active_ctrl *e,
			const struct nvmf_discovery_log *log)
{
	__cleanup_conn_scan struct conn_scan scan = { 0 };
	const struct libnvmf_tid *dc_tid = e->tid;
	struct dlp_fetch_ctx fctx = {
		.via_dc = inventory_pre_os_conn_for(ctx.inventory, dc_tid) ?:
			  inventory_config_conn_for(ctx.inventory, dc_tid),
		.hops = inventory_referral_hops(ctx.inventory, dc_tid),
		.owner = owner_of(dc_tid),
	};
	bool epcsd;

	// One snapshot for every entry this log page turns out to hold.
	conn_scan_load(&scan);
	fctx.scan = &scan;

	dlp_process_log(log, dc_tid, dlp_ioc_callback, dlp_dc_callback,
			dlp_self_callback, &fctx);

	epcsd = dc_effective_epcsd(&fctx, e);
	log_dbg("%s: self entry %s, effective EPCSD=%d",
		libnvmf_tid_str(dc_tid), fctx.self_seen ? "seen" : "absent",
		epcsd);

	if (e->is_dc && !epcsd) {
		if (e->force_persistent)
			log_info_once(&e->force_persistent_logged,
					"%s - EPCSD=0, but persistent=force: staying connected",
					libnvmf_tid_str(dc_tid));
		else
			epcsd_park(e);
	}

	// A log page without IOC entries replaces the last list.
	if (tid_list_append(&fctx.iocs, NULL) == 0 &&
	    tid_list_append(&fctx.referrals, NULL) == 0) {
		inventory_update_dlp(ctx.inventory, dc_tid, fctx.iocs.items,
				     fctx.referrals.items);
		e->dlp_fetched = true;
		schedule_release(false);
	} else {
		tid_list_free_items(&fctx.iocs);
		tid_list_free_items(&fctx.referrals);
	}
}

static int log_level(void)
{
	return ctx.force_debug ? DMN_LOG_DEBUG : ctx.cfg->debug_level;
}

static void on_dlp_read(int ret, const struct nvmf_discovery_log *log,
			void *user_data)
{
	struct active_ctrl *e = user_data;

	e->dlp_read = NULL;

	/*
	 * A failed read tells nothing about EPCSD or the DC's entries, so
	 * keep the DC and its last list.
	 */
	if (ret < 0)
		log_warn("%s | %s - cannot read the discovery log: %s",
			 libnvmf_tid_str(e->tid), e->devname ? e->devname : "-",
			 strerror(-ret));
	else
		process_dlp(e, log);

	if (e->dlp_again) {
		e->dlp_again = false;
		dlp_fetch(e);
	}
}

/*
 * Read the DLP of the DC @e, then process it. The read waits for the DC,
 * so it runs in a worker and the event loop goes on. One read at a time
 * per DC: a request during a read reads the DLP again when it ends.
 */
static void dlp_fetch(struct active_ctrl *e)
{
	int r;

	if (!e->devname)
		return;

	if (e->dlp_read) {
		e->dlp_again = true;
		return;
	}

	r = dlp_read(ctx.dlp_pool, e->devname, log_level(), on_dlp_read, e,
		     &e->dlp_read);
	if (r < 0)
		log_warn("%s | %s - cannot read the discovery log: %s",
			 libnvmf_tid_str(e->tid), e->devname, strerror(-r));
}

/*
 * Arm the give-up deadline of a DC found only through mDNS or FC kickstart
 * the first time it is seen failing to (re)connect. Other DCs and IOCs
 * never get one and retry forever, and so does such a DC when
 * dc-giveup-timeout is configured to infinity. A referral needs none: it
 * follows the DC that lists it.
 *
 * Note the two distinct zeros: giveup_at_usec == 0 means no deadline is
 * armed, while a dc-giveup-timeout of 0 means give up on the first
 * failure. The latter still arms, because now + 0 is not 0.
 */
static void ctrl_arm_giveup(struct active_ctrl *e)
{
	uint64_t now;

	if (e->giveup_at_usec || !e->is_dc)
		return;
	if (!inventory_is_discovered_only(ctx.inventory, e->tid))
		return;
	if (ctx.cfg->dc_giveup_timeout_usec == SHR_USEC_INFINITY)
		return;

	if (sd_event_now(ctx.event, CLOCK_BOOTTIME, &now) < 0)
		return;

	// A span so large the deadline would wrap means forever, not now.
	if (ctx.cfg->dc_giveup_timeout_usec >= SHR_USEC_INFINITY - now)
		return;

	e->giveup_at_usec = now + ctx.cfg->dc_giveup_timeout_usec;
}

static uint64_t backoff_delay_usec(unsigned int attempts)
{
	uint64_t sec = RETRY_INITIAL_DELAY_SEC;
	unsigned int i;

	for (i = 0; i < attempts && sec < RETRY_MAX_DELAY_SEC; i++)
		sec *= 2;
	if (sec > RETRY_MAX_DELAY_SEC)
		sec = RETRY_MAX_DELAY_SEC;
	return sec * UINT64_C(1000000);
}

/*
 * Whether to stop retrying the IOC @e after its last failure: its DLP
 * entry has NCC set, and connect-attempts-on-ncc attempts failed. A CDC
 * sets NCC while it has no connection to the subsystem, and clears it
 * when it has one again (see record_ncc()). The NBFT, pre-os.conf and the
 * configuration ask for the IOC themselves: those never stop.
 */
static bool ncc_stop(const struct active_ctrl *e)
{
	unsigned int max = ctx.cfg->connect_attempts_on_ncc;

	if (e->is_dc || !e->ncc || !max)
		return false;
	if (inventory_is_pre_os(ctx.inventory, e->tid) ||
	    inventory_config_conn_for(ctx.inventory, e->tid))
		return false;

	return e->attempts + 1 >= max;
}

static int retry_timeout(sd_event_source *src, uint64_t usec, void *user_data);

static int schedule_retry(struct active_ctrl *e)
{
	uint64_t now, delay;
	int r;

	if (e->retry_timer)
		return 0; // already scheduled

	if (ncc_stop(e)) {
		log_info("%s - NCC set, stopping after %u attempts",
			 libnvmf_tid_str(e->tid), e->attempts + 1);
		e->ncc_stopped = true;
		return 0;
	}

	ctrl_arm_giveup(e);

	r = sd_event_now(ctx.event, CLOCK_BOOTTIME, &now);
	if (r < 0)
		return r;

	delay = backoff_delay_usec(e->attempts);
	e->attempts++;

	return sd_event_add_time(ctx.event, &e->retry_timer, CLOCK_BOOTTIME,
				 now + delay, 0, retry_timeout, e);
}

/*
 * Restart @e's unit (parameters are baked in). Falls back to a fresh
 * StartTransient — using the top-level discovered-controller scope, not
 * @e's original parent DC's scope, a deliberate simplification since
 * active_ctrl does not track that borrowed config_conn across a possible
 * SIGHUP config reload — if the unit was garbage-collected.
 */
static int restart_or_start(struct active_ctrl *e)
{
	int r = unit_restart(ctx.umgr, e->unit_name);

	if (r < 0) {
		const struct libnvmf_params *params =
			params_for(e->tid, e->is_dc, NULL);
		enum unit_owner owner = owner_of(e->tid);

		if (e->is_dc)
			r = unit_start_dc(ctx.umgr, e->tid, params, owner);
		else
			r = unit_start_ioc(ctx.umgr, e->tid, params, owner);
	}
	return r;
}

static int retry_timeout(sd_event_source *src,
			 uint64_t usec __attribute__((unused)),
			 void *user_data)
{
	struct active_ctrl *e = user_data;
	uint64_t now;
	int r;

	sd_event_source_unref(src);
	e->retry_timer = NULL;

	if (!inventory_is_desired(ctx.inventory, e->tid)) {
		log_info("%s - no longer desired, not retrying",
			 libnvmf_tid_str(e->tid));
		ctrl_remove(e);
		return 0;
	}

	if (e->giveup_at_usec &&
	    sd_event_now(ctx.event, CLOCK_BOOTTIME, &now) >= 0 &&
	    now >= e->giveup_at_usec) {
		log_warn("%s - giving up after repeated failures",
			 libnvmf_tid_str(e->tid));
		if (e->is_dc) {
			inventory_forget_dc(ctx.inventory, e->tid);
			refresh_desired(); // giving up releases nothing
		}
		ctrl_remove(e);
		return 0;
	}

	r = restart_or_start(e);
	if (r < 0) {
		log_err("%s - retry failed: %s",
			libnvmf_tid_str(e->tid), strerror(-r));
		schedule_retry(e);
	}
	return 0;
}

static int epcsd_poll_timeout(sd_event_source *src,
			      uint64_t usec __attribute__((unused)),
			      void *user_data)
{
	struct active_ctrl *e = user_data;
	int r;

	sd_event_source_unref(src);
	e->epcsd_poll_timer = NULL;

	if (!inventory_is_desired(ctx.inventory, e->tid)) {
		log_info("%s - no longer desired, dropping",
			 libnvmf_tid_str(e->tid));
		ctrl_remove(e);
		return 0;
	}

	log_dbg("%s - EPCSD poll: reconnecting to re-check",
		libnvmf_tid_str(e->tid));
	r = restart_or_start(e);
	if (r < 0) {
		log_err("%s - EPCSD poll reconnect failed: %s",
			libnvmf_tid_str(e->tid), strerror(-r));
		schedule_retry(e);
	}
	return 0;
}

/*
 * Disconnect a DC whose effective EPCSD is 0 and arm a long poll timer to
 * reconnect and re-check it later. Never retried with the failure
 * backoff/give-up path — EPCSD=0 is an expected, stable outcome, not a
 * connect failure.
 */
static void epcsd_park(struct active_ctrl *e)
{
	uint64_t now, interval;

	if (e->epcsd_poll_timer)
		return; // already parked

	unit_stop(ctx.umgr, e->unit_name);

	/* The stop disconnects it; the kernel may reuse the name at once. */
	free(e->devname);
	e->devname = NULL;

	if (sd_event_now(ctx.event, CLOCK_BOOTTIME, &now) < 0)
		return;

	interval = (uint64_t)ctx.cfg->epcsd_poll_interval_minutes *
		   60 * UINT64_C(1000000);

	if (sd_event_add_time(ctx.event, &e->epcsd_poll_timer, CLOCK_BOOTTIME,
			      now + interval, 0, epcsd_poll_timeout, e) < 0) {
		log_warn("%s - failed to arm EPCSD poll timer",
			 libnvmf_tid_str(e->tid));
		return;
	}

	log_info("%s - EPCSD=0, disconnecting; re-checking in %u min",
		 libnvmf_tid_str(e->tid), ctx.cfg->epcsd_poll_interval_minutes);
}

// Periodic FC kickstart (opt-in via fc-kickstart-interval-minutes).
static int fc_kickstart_timeout(sd_event_source *src,
				uint64_t usec __attribute__((unused)),
				void *user_data __attribute__((unused)))
{
	uint64_t now;

	fc_kickstart();

	if (sd_event_now(ctx.event, CLOCK_BOOTTIME, &now) >= 0) {
		uint64_t interval =
			(uint64_t)ctx.cfg->fc_kickstart_interval_minutes *
			60 * UINT64_C(1000000);

		sd_event_source_set_time(src, now + interval);
		sd_event_source_set_enabled(src, SD_EVENT_ONESHOT);
	}
	return 0;
}

static bool sysfs_ctrl_live(const char *devname)
{
	__cleanup_free char *state = sysfs_nvme_attr(devname, "state");

	return shr_streq0(state, "live");
}

/*
 * Link a newly connected DC to its device and fetch its DLP. Only the
 * first call does the work. An FC connect can succeed before the
 * controller is live: the kernel connects it later and sends
 * "connected", and on_ctrl_connected() fetches the DLP then.
 */
static void dc_connected(struct active_ctrl *e, const char *devname)
{
	if (e->devname)
		return;

	e->devname = strdup(devname);

	if (!sysfs_ctrl_live(devname)) {
		log_dbg("%s | %s - not live yet, waiting for \"connected\"",
			libnvmf_tid_str(e->tid), devname);
		e->dlp_on_connected = true;
		return;
	}

	/*
	 * DLP entries inherit host-side fields from the DC's TID. Use the
	 * candidate TID, not one read from sysfs: sysfs reports the source
	 * address the kernel selected, which the configuration did not ask
	 * for.
	 */
	dlp_fetch(e);
}

static void on_job_done(const char *unit_name, bool success,
			void *user_data __attribute__((unused)))
{
	struct active_ctrl *e;

	e = ctrl_find_by_unit(unit_name);
	if (!e) {
		if (!success)
			log_warn("unit %s failed (untracked)", unit_name);
		return;
	}

	if (success) {
		e->attempts = 0;
		e->giveup_at_usec = 0;
		e->ncc_stopped = false;

		/*
		 * nvme connect returns once the controller is identified,
		 * and the job completes after ExecStartPost= wrote the
		 * state file: sysfs and the device name are ready here.
		 */
		if (e->is_dc) {
			__cleanup_free char *devname =
				unit_read_devid(unit_name);

			if (devname)
				dc_connected(e, devname);
		} else if (!e->devname) {
			__cleanup_free char *devname =
				unit_read_devid(unit_name);

			if (devname)
				e->devname = strdup(devname);
		}
		return;
	}

	log_warn("%s - connection unit failed", libnvmf_tid_str(e->tid));
	if (schedule_retry(e) < 0)
		log_err("%s - failed to schedule retry",
			libnvmf_tid_str(e->tid));
}

/*
 * A DC that nobody owns, e.g. from a manual "nvme discover --persistent".
 * Without the legacy udev rules, nothing else handles its events. Run
 * connect-all for it, as those rules do. The connections it makes stay
 * unowned, like the DC.
 */
static void dc_changed_unowned(const char *devname,
			       const struct dc_addr *addr)
{
	__cleanup_free char *owner = NULL;
	int r;

	r = libnvmf_registry_retrieve(ctx.nvme_ctx, devname, "owner", &owner);
	if (r < 0 && r != -ENOENT) {
		log_warn("%s - failed to check registry owner: %s",
			 devname, strerror(-r));
		return;
	}
	if (owner) {
		log_dbg("%s - discovery log changed, owned by '%s', skipping",
			devname, owner);
		return;
	}

	log_info("%s - discovery log changed on an unowned DC, running connect-all",
		 devname);
	r = unit_start_connect_all(ctx.umgr, devname, addr);
	if (r < 0)
		log_err("%s - failed to start connect-all: %s",
			devname, strerror(-r));
}

static void on_dc_changed(const char *devname, const struct dc_addr *addr,
			  void *user_data __attribute__((unused)))
{
	struct active_ctrl *e;

	e = ctrl_find_by_devname(devname);
	if (!e) {
		dc_changed_unowned(devname, addr);
		return;
	}
	if (!e->tid) {
		log_warn("%s - dc_changed for untracked device", devname);
		return;
	}

	log_dbg("%s | %s: discovery log changed, re-fetching",
		libnvmf_tid_str(e->tid), devname);
	dlp_fetch(e);
}

static void on_ctrl_connected(const char *devname,
			      void *user_data __attribute__((unused)))
{
	struct active_ctrl *e;

	e = ctrl_find_by_devname(devname);
	if (!e || !e->dlp_on_connected)
		return;

	e->dlp_on_connected = false;
	log_dbg("%s | %s - connected, fetching the discovery log",
		libnvmf_tid_str(e->tid), devname);
	dlp_fetch(e);
}

static bool sysfs_ctrl_deleting(const char *devname)
{
	__cleanup_free char *state = sysfs_nvme_attr(devname, "state");

	return !state || shr_startswith(state, "deleting");
}

static void on_nvme_remove(const char *devname,
			   void *user_data __attribute__((unused)))
{
	struct active_ctrl *e;
	bool is_fc;

	/*
	 * The kernel reuses a device name as soon as it is free. A "remove"
	 * can arrive after a new device took the name, and the new device
	 * must be kept. The kernel sends "remove" before it deletes the
	 * sysfs directory, so a device that is being deleted is not new.
	 */
	if (state_ctrl_present(devname) && !sysfs_ctrl_deleting(devname)) {
		log_dbg("%s - remove for an earlier device of this name, ignored",
			devname);
		return;
	}

	e = ctrl_find_by_devname(devname);
	state_remove_ctrl(devname);
	if (!e)
		return; // might be a controller we didn't start — ignore

	state_remove_devid(e->unit_name); // ExecStopPost usually beat us to it

	free(e->devname);
	e->devname = NULL;
	e->dlp_on_connected = false;

	/*
	 * Both checks must pass before reconnecting: a matching exclusion
	 * entry wins even over a still-desired controller — it is the
	 * administrator's explicit override.
	 */
	if (!should_connect(NULL, e->tid, devname, owner_of(e->tid))) {
		unit_stop(ctx.umgr, e->unit_name);
		ctrl_remove(e);
		return;
	}

	/*
	 * Checked before "not desired": this removal is discoverd's own
	 * doing, and the poll timer owns what happens next. Checking
	 * "desired" first can call ctrl_remove(), which frees the timer
	 * epcsd_park() armed moments ago. The timer re-checks "desired"
	 * itself when it fires, so nothing is skipped by deferring.
	 */
	if (e->epcsd_poll_timer)
		return;

	if (!inventory_is_desired(ctx.inventory, e->tid)) {
		log_info("%s | %s - removed, not desired, dropping",
			 libnvmf_tid_str(e->tid), devname);
		ctrl_remove(e);
		return;
	}

	log_info("%s | %s - removed but still desired, reconnecting",
		 libnvmf_tid_str(e->tid), devname);

	is_fc = shr_streq0(libnvmf_tid_get_transport(e->tid), "fc");

	if (is_fc) {
		// FC: stop old unit, re-issue kickstart.
		unit_stop(ctx.umgr, e->unit_name);
		ctrl_remove(e);
		fc_kickstart();
	} else if (restart_or_start(e) < 0) {
		if (schedule_retry(e) < 0)
			log_err("%s - failed to schedule retry",
				libnvmf_tid_str(e->tid));
	}
}

/*
 * A tracked DC that is parked for EPCSD=0, or waits for a retry, is tried
 * again only when its timer fires: up to the EPCSD poll interval later.
 * An FC discovery event says its remote port is (back) there, so fire the
 * timer now. The timer's handler decides what to do, as always.
 */
static void ctrl_retry_now(struct active_ctrl *e)
{
	sd_event_source *src = e->epcsd_poll_timer ? e->epcsd_poll_timer :
						     e->retry_timer;
	int r;

	/* A connected DC has no timer: read its DLP again. */
	if (!src) {
		if (e->is_dc && e->devname) {
			log_info("%s | %s - FC discovery event, reading the DLP again",
				 libnvmf_tid_str(e->tid), e->devname);
			dlp_fetch(e);
		}
		return;
	}

	log_info("%s - FC discovery event, re-checking now",
		 libnvmf_tid_str(e->tid));
	r = sd_event_source_set_time_relative(src, 0);
	if (r < 0)
		log_warn("%s - failed to re-arm timer: %s",
			 libnvmf_tid_str(e->tid), strerror(-r));
}

static void on_fc_discovery(const struct libnvmf_tid *t,
			    void *user_data __attribute__((unused)))
{
	__cleanup_tid struct libnvmf_tid *tid = libnvmf_tid_dup(t);
	__cleanup_free char *unit_name = NULL;
	struct active_ctrl *e;

	// The uevent names no host: connect as the default host.
	if (!tid ||
	    tid_set_default_host_if_unset(tid, ctx.hostnqn, ctx.hostid) < 0)
		return;

	/*
	 * fc_monitor_handler() is the only producer of fc_discovery
	 * callbacks, and the kernel only fires that uevent for an FC
	 * remote port advertising FC_PORT_ROLE_NVME_DISCOVERY - so tid is
	 * always a DC here, never an IOC. Connect as a DC; we fetch its
	 * DLP (and discover any IOCs behind it) once the device appears.
	 */
	inventory_add_discovered_dc(ctx.inventory, tid);

	unit_name = tid_unit_name(tid);
	e = unit_name ? ctrl_find_by_unit(unit_name) : NULL;
	if (e) {
		ctrl_retry_now(e);
		return;
	}
	if (should_connect(NULL, tid, NULL, owner_of(tid)))
		start_ctrl(tid, true, owner_of(tid), NULL);
}

/*
 * Whether the kernel accepts a discovery connect to a DC's own NQN (TP8013).
 * On any error, answer no: the well-known discovery NQN always works.
 */
static bool kernel_supports_discovery_nqn(void)
{
	bool supported;
	int r;

	r = libnvmf_kernel_option_supported(ctx.nvme_ctx, "discovery",
					    &supported);
	if (r < 0) {
		log_dbg("kernel fabrics options: %s", libnvme_strerror(-r));
		return false;
	}

	return supported;
}

/*
 * mDNS found a DC. Connect with its advertised NQN if the kernel allows
 * it, else with the well-known discovery NQN. The DLP gives the real NQN
 * either way. host_iface is only valid for tcp. A link-local traddr gets
 * the interface as its scope, because rdma has no host_iface.
 */
static void on_mdns_add(const char *traddr, const char *trsvcid,
			const char *transport, const char *nqn,
			const char *ifname,
			int ifindex __attribute__((unused)),
			void *user_data __attribute__((unused)))
{
	const char *subsysnqn = NVME_DISC_SUBSYS_NAME;
	__cleanup_tid struct libnvmf_tid *tid = NULL;
	bool is_tcp = shr_streq0(transport, "tcp");
	__cleanup_free char *scoped = NULL;

	if (nqn && kernel_supports_discovery_nqn())
		subsysnqn = nqn;

	scoped = tid_scope_link_local(traddr, ifname);
	if (!scoped)
		return;

	tid = tid_new(transport, scoped, trsvcid, subsysnqn, NULL,
		      is_tcp ? ifname : NULL, NULL, NULL, true);
	if (!tid ||
	    tid_set_default_host_if_unset(tid, ctx.hostnqn, ctx.hostid) < 0)
		return;

	inventory_add_discovered_dc(ctx.inventory, tid);
	if (should_connect(NULL, tid, NULL, owner_of(tid)))
		start_ctrl(tid, true, owner_of(tid), NULL);
}

/*
 * No service_remove callback: an mDNS announcement can disappear briefly
 * (cache expiry, link flap). A connected DC is managed by the same paths
 * as any other DC, not by its announcement.
 */
static const struct mdns_callbacks mdns_callbacks = {
	.service_add = on_mdns_add,
};

/* Start or stop mDNS to match the zeroconf setting. */
static void apply_zeroconf(void)
{
	int r;

	if (ctx.cfg->zeroconf && !ctx.mdns) {
		r = mdns_start(ctx.event, &mdns_callbacks, NULL, &ctx.mdns);
		if (r == -ENOSYS)
			log_warn("mdns: zeroconf is enabled, but nvme-discoverd was built without mDNS support");
		else if (r == -EOPNOTSUPP)
			log_warn("mdns: zeroconf is enabled, but systemd-resolved has no BrowseServices (needs >= v258)");
		else if (r < 0)
			log_warn("mdns: zeroconf is enabled, but mDNS cannot start: %s",
				 strerror(-r));
	} else if (!ctx.cfg->zeroconf && ctx.mdns) {
		mdns_stop(ctx.mdns);
		ctx.mdns = NULL;
	}
}

static struct libnvmf_tid *sysfs_read_tid(const char *devname, bool *is_dc,
					   bool *live)
{
	__cleanup_free char *state = sysfs_nvme_attr(devname, "state");

	*live = shr_streq0(state, "live");
	return tid_from_sysfs(devname, is_dc);
}

/*
 * Is @devname a connection that satisfies @tid? A device name alone does not
 * identify a controller, because the kernel reuses nvmeN names.
 */
static bool devname_matches_tid(const char *devname,
				const struct libnvmf_tid *tid)
{
	__cleanup_tid struct libnvmf_tid *existing = NULL;
	struct ifaddrs *iface_list = NULL;
	bool is_dc, live, match;

	existing = sysfs_read_tid(devname, &is_dc, &live);
	if (!existing)
		return false;

	if (getifaddrs(&iface_list) < 0) {
		log_warn("getifaddrs: %s", strerror(errno));
		iface_list = NULL;
	}

	match = tid_matches_existing(tid, existing, is_dc, live, iface_list);
	freeifaddrs(iface_list);

	return match;
}

static void conn_scan_free(struct conn_scan *scan)
{
	size_t i;

	for (i = 0; i < scan->ctrls.len; i++)
		scanned_ctrl_free(scan->ctrls.items[i]);
	scanned_ctrl_list_free(&scan->ctrls);
	freeifaddrs(scan->iface_list);
	memset(scan, 0, sizeof(*scan));
}

/*
 * Read every connected controller out of sysfs and snapshot the host's
 * interface addresses. A controller whose TID cannot be built is left out:
 * it cannot be matched against anyway. On failure the scan is left short
 * rather than failed, which costs a missed match, not a crash.
 */
static void conn_scan_load(struct conn_scan *scan)
{
	__cleanup_free char *nvme_dir = sysfs_path("/sys/class/nvme");
	DIR *d;
	struct dirent *ent;

	memset(scan, 0, sizeof(*scan));

	if (getifaddrs(&scan->iface_list) < 0) {
		log_warn("getifaddrs: %s", strerror(errno));
		scan->iface_list = NULL;
	}

	d = nvme_dir ? opendir(nvme_dir) : NULL;
	if (!d) {
		if (nvme_dir && errno != ENOENT)
			log_warn("opendir %s: %s", nvme_dir, strerror(errno));
		return;
	}

	while ((ent = readdir(d))) {
		struct scanned_ctrl *sc;

		if (ent->d_name[0] == '.')
			continue;

		sc = calloc(1, sizeof(*sc));
		if (!sc) {
			log_warn("connection scan: out of memory");
			break;
		}

		sc->tid = sysfs_read_tid(ent->d_name, &sc->is_dc, &sc->live);
		sc->devname = shr_xstrdup(ent->d_name);
		if (!sc->tid || !sc->devname) {
			scanned_ctrl_free(sc);
			continue;
		}

		if (scanned_ctrl_list_append(&scan->ctrls, sc) < 0) {
			log_warn("connection scan: out of memory");
			scanned_ctrl_free(sc);
			break;
		}
	}
	closedir(d);
}

/*
 * Find the device name (e.g. "nvme3") of a connected controller that
 * satisfies @tid, using the snapshot rather than libnvme's topology tree
 * (see should_connect()'s comment for why that tree can't be relied on
 * here). Returns NULL if nothing in the snapshot matches. The returned
 * string belongs to the scan.
 */
static const char *find_devname_for_tid(const struct conn_scan *scan,
					const struct libnvmf_tid *tid)
{
	size_t i;

	for (i = 0; i < scan->ctrls.len; i++) {
		const struct scanned_ctrl *sc = scan->ctrls.items[i];

		if (tid_matches_existing(tid, sc->tid, sc->is_dc, sc->live,
					 scan->iface_list))
			return sc->devname;
	}
	return NULL;
}

static void connect_desired(void)
{
	__cleanup_conn_scan struct conn_scan scan = { 0 };
	struct libnvmf_tid **dcs, **iocs;
	int i;

	conn_scan_load(&scan);

	dcs = inventory_desired_dcs(ctx.inventory);
	if (dcs) {
		for (i = 0; dcs[i]; i++) {
			enum unit_owner owner = owner_of(dcs[i]);

			if (should_connect(&scan, dcs[i], NULL, owner))
				start_ctrl(dcs[i], true, owner, NULL);
			tid_free(dcs[i]);
		}
		free(dcs);
	}

	iocs = inventory_desired_iocs(ctx.inventory);
	if (iocs) {
		for (i = 0; iocs[i]; i++) {
			enum unit_owner owner = owner_of(iocs[i]);

			if (should_connect(&scan, iocs[i], NULL, owner))
				start_ctrl(iocs[i], false, owner, NULL);
			tid_free(iocs[i]);
		}
		free(iocs);
	}
}

/*
 * Apply the effective log level to both discoverd and its in-process libnvme
 * context. A command-line --debug (ctx.force_debug) forces DEBUG and
 * overrides the config; otherwise the configured debug-level (default INFO)
 * is used. Called at startup after config_load() and again after a SIGHUP
 * reload, since the libnvme context outlives any single config.
 */
/*
 * A name lookup of the fabrics configuration ended. Connect what it added,
 * and run the release pass that waited for it.
 */
static void on_config_lookup(bool added,
			     void *user_data __attribute__((unused)))
{
	if (added)
		connect_desired();
	schedule_release(false);
}

static void apply_log_level(void)
{
	int level = log_level();

	dmn_log_set_level(level);
	libnvme_set_logging_level(ctx.nvme_ctx, level, false, false);
}

/*
 * (Re)load the pre-OS environment's connections from pre-os.conf, or drop
 * them when pre-os = false. A file that does not parse keeps the last-good
 * set.
 */
static void load_pre_os(void)
{
	const char *path = ctx.pre_os_conf_path ? ctx.pre_os_conf_path :
			   RUNDIR "/nvme/pre-os.conf";
	struct libnvmf_config *cfg = NULL;

	if (ctx.cfg->pre_os &&
	    libnvmf_config_read(ctx.nvme_ctx, path, &cfg) < 0) {
		log_err("failed to read %s, keeping last-good", path);
		return;
	}

	inventory_load_pre_os(ctx.inventory, &ctx, cfg);
	libnvmf_config_free(ctx.pre_os_cfg);
	ctx.pre_os_cfg = cfg;
}

static void reload_config(void *user_data __attribute__((unused)))
{
	struct discoverd_config *new_cfg;
	struct libnvmf_config *new_fabrics_cfg;

	new_cfg = config_load(ctx.conf_path);
	if (!new_cfg) {
		log_err("failed to reload config");
		return;
	}
	config_free(ctx.cfg);
	ctx.cfg = new_cfg;
	apply_log_level();

	if (libnvmf_config_read(ctx.nvme_ctx, ctx.fabrics_conf_path,
				&new_fabrics_cfg) == 0) {
		libnvmf_config_free(ctx.fabrics_cfg);
		ctx.fabrics_cfg = new_fabrics_cfg;
	} else {
		log_err("failed to reload fabrics config, keeping last-good");
	}
	inventory_load_config(ctx.inventory, &ctx);
	load_pre_os();

	/*
	 * Connect any newly added desired controllers. Release those the
	 * configuration or the exclusion list removed, without disconnecting
	 * them.
	 */
	connect_desired();
	schedule_release(true);
	apply_zeroconf();
}

/*
 * Resolve the identity a connect without --hostnqn uses. Must run before
 * anything scans a controller into the libnvme tree:
 * libnvmf_host_get_ids() prefers a host already in the tree.
 */
static int resolve_default_host(void)
{
	int r;

	r = libnvmf_host_get_ids(ctx.nvme_ctx, NULL, NULL,
				 &ctx.hostnqn, &ctx.hostid);
	if (r < 0)
		return r;

	log_dbg("default host identity: %s, %s", ctx.hostnqn, ctx.hostid);

	return 0;
}

/*
 * The control socket of a test (--set-options test-base-dir=DIR) replaces
 * udev: hand its uevents to the events layer.
 */
static void on_control_uevent(const struct uevent *ev,
			      void *user_data __attribute__((unused)))
{
	events_dispatch(ctx.evts, ev);
}

static bool on_control_busy(void *user_data __attribute__((unused)))
{
	return dmn_work_pool_busy(ctx.dlp_pool) ||
		dmn_resolver_busy(ctx.resolver);
}

/* Write ,"@key":true or false. */
static void json_bool(FILE *f, const char *key, bool val)
{
	fprintf(f, ",\"%s\":%s", key, val ? "true" : "false");
}

/* The tracked controllers, for the control socket's "dump". */
static void on_control_dump(FILE *f, void *user_data __attribute__((unused)))
{
	struct active_ctrl *e;
	bool first = true;

	fputs("{\"controllers\":[", f);
	list_for_each(&g_ctrls, e, entry) {
		fputs(first ? "{" : ",{", f);
		first = false;
		fputs("\"unit\":", f);
		json_string(f, e->unit_name);
		fputs(",\"devname\":", f);
		json_string(f, e->devname);
		fputs(",\"tid\":", f);
		json_string(f, libnvmf_tid_get_canonical(e->tid));
		json_bool(f, "dc", e->is_dc);
		json_bool(f, "pre_os",
			  inventory_is_pre_os(ctx.inventory, e->tid));
		json_bool(f, "desired", e->desired);
		json_bool(f, "dlp_fetched", e->dlp_fetched);
		fprintf(f, ",\"attempts\":%u", e->attempts);
		json_bool(f, "retry_pending", e->retry_timer);
		json_bool(f, "ncc", e->ncc);
		json_bool(f, "ncc_stopped", e->ncc_stopped);
		json_bool(f, "epcsd_parked", e->epcsd_poll_timer);
		fputc('}', f);
	}
	fputs("]}", f);
}

/*
 * --set-options "key=value[,key=value...]", as in nvme-cli: the test
 * directories. The option may be repeated; a later value of a key
 * replaces the earlier one.
 */
struct set_options {
	char *test_base_dir;
	char *test_sysfs_dir;
};

static void set_options_clear(struct set_options *so)
{
	free(so->test_base_dir);
	free(so->test_sysfs_dir);
}

#define __cleanup_set_options __attribute__((cleanup(set_options_clear)))

static int parse_set_options(const char *arg, struct set_options *so)
{
	__cleanup_free char *buf = strdup(arg);
	char *p = buf, *kv, *val, **dst;

	if (!buf)
		return -ENOMEM;

	while ((kv = shr_strsep(&p, ",")) != NULL) {
		if (!*kv)
			continue;

		val = strchr(kv, '=');
		if (!val || !val[1]) {
			fprintf(stderr, "--set-options: '%s' needs a value\n",
				kv);
			return -EINVAL;
		}
		*val++ = '\0';

		if (streq(kv, "test-base-dir")) {
			dst = &so->test_base_dir;
		} else if (streq(kv, "test-sysfs-dir")) {
			dst = &so->test_sysfs_dir;
		} else {
			fprintf(stderr, "--set-options: unknown key '%s'\n",
				kv);
			return -EINVAL;
		}

		free(*dst);
		*dst = strdup(val);
		if (!*dst)
			return -ENOMEM;
	}

	return 0;
}

/*
 * The --set-options for the nvme of the connection units, so that it sees
 * the same sysfs and registry as the daemon. NULL if there are none.
 */
static char *format_set_options(const struct set_options *so)
{
	char *s;

	if (!so->test_base_dir && !so->test_sysfs_dir)
		return NULL;

	if (asprintf(&s, "%s%s%s%s%s",
		     so->test_sysfs_dir ? "test-sysfs-dir=" : "",
		     so->test_sysfs_dir ?: "",
		     so->test_sysfs_dir && so->test_base_dir ? "," : "",
		     so->test_base_dir ? "test-base-dir=" : "",
		     so->test_base_dir ?: "") < 0)
		return NULL;

	return s;
}

/*
 * Apply test-base-dir: the registry (libnvme), the state, the fabrics
 * configuration, the units and the control socket all go into @dir. Only
 * the registry needs libnvme, and libnvme confines @dir to /tmp.
 */
static int apply_test_base_dir(const char *dir)
{
	__cleanup_free char *state = NULL;
	int r;

	r = libnvme_set_test_base_dir(ctx.nvme_ctx, dir);
	if (r < 0) {
		fprintf(stderr, "--set-options: test-base-dir=%s: %s\n", dir,
			strerror(-r));
		return r;
	}

	if (asprintf(&state, "%s/discoverd", dir) < 0 ||
	    asprintf(&ctx.fabrics_conf_path, "%s/nvme-fabrics.conf",
		     dir) < 0 ||
	    asprintf(&ctx.pre_os_conf_path, "%s/pre-os.conf", dir) < 0)
		return -ENOMEM;

	return state_set_dir(state);
}

int main(int argc, char **argv)
{
	static const struct events_callbacks callbacks = {
		.dc_changed   = on_dc_changed,
		.ctrl_connected = on_ctrl_connected,
		.nvme_remove  = on_nvme_remove,
		.fc_discovery = on_fc_discovery,
	};
	static const struct option long_opts[] = {
		{ "config",    required_argument, NULL, 'c' },
		{ "nvme-path", required_argument, NULL, 'N' },
		{ "set-options", required_argument, NULL, 'S' },
		{ "debug",     no_argument,       NULL, 'd' },
		{ "help",      no_argument,       NULL, 'h' },
		{ NULL, 0, NULL, 0 },
	};
	const char *nvme_path = NULL, *config_path = NULL;
	char *nvme_path_abs = NULL, *config_path_abs = NULL;
	__cleanup_set_options struct set_options so = { };
	bool debug = false;
	int r, c;

	/*
	 * Best effort: print a stack trace to stderr if the process
	 * dies from a fatal signal. Failing to install the handler is
	 * not fatal; the process then crashes the usual way.
	 */
	shr_install_crash_handler();

	while ((c = getopt_long(argc, argv, "c:dh", long_opts, NULL)) != -1) {
		switch (c) {
		case 'c':
			config_path = optarg;
			break;
		case 'N':
			nvme_path = optarg;
			break;
		case 'S':
			if (parse_set_options(optarg, &so) < 0)
				return 1;
			break;
		case 'd':
			debug = true;
			break;
		case 'h':
			printf("Usage: %s [OPTIONS]\n"
			       "\n"
			       "All options are optional; specify one only to override its default.\n"
			       "  --config FILE, -c FILE  discoverd configuration file\n"
			       "                          (default: " DISCOVERD_CONF_PATH ")\n"
			       "  --nvme-path PATH        nvme binary the connection units exec\n"
			       "                          (default: <sbindir>/nvme)\n"
			       "  --debug, -d             enable debug logging (journal + libnvme)\n"
			       "  --set-options KEY=VALUE[,KEY=VALUE...]\n"
			       "                          for tests: test-base-dir=DIR runs in a\n"
			       "                          sandbox in DIR, test-sysfs-dir=DIR reads\n"
			       "                          sysfs in DIR\n"
			       "  --help, -h              show this help and exit\n",
			       argv[0]);
			return 0;
		default:
			fprintf(stderr, "Try '%s --help'.\n", argv[0]);
			return 1;
		}
	}

	if (debug)
		dmn_log_set_level(DMN_LOG_DEBUG);
	ctx.force_debug = debug;

	/*
	 * The nvme path is baked into each transient unit's ExecStart=, which
	 * systemd requires to be absolute. Canonicalize it (resolving a
	 * relative path against the current directory) so the daemon can be
	 * launched as, e.g., --nvme-path ./.build/nvme. realpath() also
	 * confirms the binary exists, failing fast on a typo.
	 */
	if (nvme_path) {
		nvme_path_abs = realpath(nvme_path, NULL);
		if (!nvme_path_abs) {
			fprintf(stderr, "--nvme-path: cannot resolve '%s': %s\n",
				nvme_path, strerror(errno));
			return 1;
		}
	}

	if (config_path) {
		config_path_abs = realpath(config_path, NULL);
		if (!config_path_abs) {
			fprintf(stderr, "--config: cannot resolve '%s': %s\n",
				config_path, strerror(errno));
			return 1;
		}
	}
	ctx.conf_path = config_path_abs ? config_path_abs : DISCOVERD_CONF_PATH;

	r = sd_event_default(&ctx.event);
	if (r < 0) {
		log_err("sd_event_default: %s", strerror(-r));
		return 1;
	}

	// A sandbox has no systemd: its units run locally.
	if (!so.test_base_dir) {
		r = sd_bus_open_system(&ctx.bus);
		if (r < 0) {
			log_err("sd_bus_open_system: %s", strerror(-r));
			return 1;
		}

		r = sd_bus_attach_event(ctx.bus, ctx.event,
					SD_EVENT_PRIORITY_NORMAL);
		if (r < 0) {
			log_err("sd_bus_attach_event: %s", strerror(-r));
			return 1;
		}
	}

	ctx.nvme_ctx = libnvme_create_global_ctx();
	if (!ctx.nvme_ctx) {
		log_err("libnvme_create_global_ctx: failed");
		return 1;
	}
	libnvme_set_logging_level(ctx.nvme_ctx,
				  debug ? LIBNVME_LOG_DEBUG : LIBNVME_LOG_ERR,
				  false, false);

	if (so.test_sysfs_dir &&
	    (sysfs_set_root(so.test_sysfs_dir) < 0 ||
	     libnvme_set_test_sysfs_dir(ctx.nvme_ctx, so.test_sysfs_dir) < 0)) {
		log_err("cannot set test-sysfs-dir");
		return 1;
	}
	if (so.test_base_dir)
		dmn_log_set_stderr(true);
	if (so.test_base_dir && apply_test_base_dir(so.test_base_dir) < 0)
		return 1;

	r = state_init();
	if (r < 0) {
		log_err("state_init: %s", strerror(-r));
		return 1;
	}
	state_gc();

	ctx.cfg = config_load(ctx.conf_path);
	if (!ctx.cfg) {
		log_err("config_load: failed");
		return 1;
	}
	apply_log_level();

	r = libnvmf_config_read(ctx.nvme_ctx, ctx.fabrics_conf_path,
				&ctx.fabrics_cfg);
	if (r < 0) {
		log_err("libnvmf_config_read: %s", strerror(-r));
		return 1;
	}

	r = resolve_default_host();
	if (r < 0) {
		log_err("failed to resolve the host identity: %s",
			strerror(-r));
		return 1;
	}

	r = dmn_resolver_new(ctx.event, RESOLVE_WORKERS, &ctx.resolver);
	if (r < 0) {
		log_err("failed to create the resolver: %s", strerror(-r));
		return 1;
	}

	r = dmn_work_pool_new(ctx.event, DLP_WORKERS, &ctx.dlp_pool);
	if (r < 0) {
		log_err("failed to create the DLP workers: %s", strerror(-r));
		return 1;
	}

	ctx.inventory = inventory_new();
	if (!ctx.inventory)
		return 1;
	inventory_set_lookup_callback(ctx.inventory, on_config_lookup, NULL);

	if (ctx.cfg->pre_os) {
		__cleanup_free char *nbft_dir = sysfs_path(NBFT_SYSFS_PATH);

		if (nbft_dir)
			inventory_load_nbft(ctx.inventory, &ctx, nbft_dir);
	}
	load_pre_os();
	inventory_load_config(ctx.inventory, &ctx);
	load_saved();

	if (so.test_base_dir) {
		__cleanup_free char *units = NULL;

		if (asprintf(&units, "%s/units", so.test_base_dir) < 0)
			return 1;
		ctx.umgr = unit_mgr_new_local(ctx.event, units, on_job_done,
					      NULL, nvme_path_abs);
	} else {
		ctx.umgr = unit_mgr_new(ctx.bus, ctx.event, on_job_done, NULL,
					nvme_path_abs);
	}
	if (!ctx.umgr)
		return 1;

	if (so.test_base_dir || so.test_sysfs_dir) {
		__cleanup_free char *opts = format_set_options(&so);

		if (!opts || unit_mgr_set_nvme_options(ctx.umgr, opts) < 0)
			return 1;
	}

	ctx.evts = events_start(ctx.event, &callbacks, NULL,
				!so.test_base_dir);
	if (!ctx.evts)
		return 1;

	if (so.test_base_dir) {
		static const struct control_callbacks control_callbacks = {
			.uevent = on_control_uevent,
			.busy   = on_control_busy,
			.dump   = on_control_dump,
		};
		__cleanup_free char *sock = NULL;

		if (asprintf(&sock, "%s/discoverd.sock",
			     so.test_base_dir) < 0)
			return 1;
		r = control_start(ctx.event, sock, &control_callbacks, NULL,
				  &ctx.control);
		if (r < 0) {
			log_err("cannot listen on %s: %s", sock, strerror(-r));
			return 1;
		}
	}

	if (dmn_add_signal_handlers(ctx.event, reload_config, NULL) < 0)
		return 1;

	/*
	 * Connect the desired set. start_ctrl() adopts anything a previous
	 * run of this daemon left connected. The release pass then decides
	 * what the last run wanted and this one does not.
	 */
	connect_desired();
	schedule_release(false);

	/*
	 * One-shot startup FC kickstart: mimics nvmefc-boot-connections.service
	 * (which discoverd replaces). Always issued — fc_kickstart() is a
	 * no-op (returns 0 on ENOENT) when no FC HBA is present, so it is
	 * harmless on non-FC hosts. Independent of the periodic-kickstart
	 * knob below.
	 */
	fc_kickstart();

	apply_zeroconf();

	// Periodic FC kickstart: opt-in (default 0 = disabled).
	if (ctx.cfg->fc_kickstart_interval_minutes > 0) {
		uint64_t now, interval;

		interval = (uint64_t)ctx.cfg->fc_kickstart_interval_minutes *
			   60 * UINT64_C(1000000);
		r = sd_event_now(ctx.event, CLOCK_BOOTTIME, &now);
		if (r >= 0)
			r = sd_event_add_time(ctx.event, NULL, CLOCK_BOOTTIME,
					      now + interval, 0,
					      fc_kickstart_timeout, NULL);
		if (r < 0)
			log_err("failed to arm FC kickstart timer: %s",
				strerror(-r));
	}

	sd_notify(0, "READY=1");

	r = sd_event_loop(ctx.event);
	if (r < 0)
		log_err("sd_event_loop: %s", strerror(-r));

	mdns_stop(ctx.mdns);
	control_stop(ctx.control);
	events_stop(ctx.evts);
	unit_mgr_free(ctx.umgr);
	free(nvme_path_abs);
	free(config_path_abs);
	inventory_free(ctx.inventory);
	dmn_resolver_free(ctx.resolver);
	dmn_work_pool_free(ctx.dlp_pool);
	free(ctx.hostnqn);
	free(ctx.hostid);
	config_free(ctx.cfg);
	libnvmf_config_free(ctx.fabrics_cfg);
	free(ctx.fabrics_conf_path);
	libnvmf_config_free(ctx.pre_os_cfg);
	free(ctx.pre_os_conf_path);
	libnvme_free_global_ctx(ctx.nvme_ctx);
	sd_bus_unref(ctx.bus);
	sd_event_unref(ctx.event);

	return r < 0 ? 1 : 0;
}
