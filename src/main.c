/**
 * Copyright (c) 2021, Nutanix, Inc.
 *
 * Author(s): priyankar.jain@nutanix.com
 *
 * Conntrack-Migrator v.1.0 is dual licensed under the BSD 3 Clause License or
 * the GNU General Public License version 2.
 */

/**
 * Entry point for the conntrack_migrator process.
 *
 * Responsibilites:
 *   1. On the source hypervisor, this process maintains a local copy of the
 *      CT entries for the VM's IP addresses (provided as arguments) and upon
 *      the invocation of Save() IPC, returns these entries to the caller.
 *      This is the save mode of operation.
 *   2. On the destination hyperviosr, this process upon the invocation of
 *      Load() IPC, receives the array of CT entries and programs it in the
 *      kernel conntrack table. This is the load mode of operation.
 *
 * To interface with the netlink, the process requires the CAP_NET_ADMIN
 * capability.
 *
 * Usage:
 *  - LOAD_IP   (1): DBUS_SYSTEM_BUS_ADDRESS=<addr> conntrack_migrator 1 <helper_id>
 *  - SAVE_IP   (2): DBUS_SYSTEM_BUS_ADDRESS=<addr> conntrack_migrator 2 <helper_id> <num_ips> <ip1> <ip2> ...
 *  - LOAD_ZONE (3): DBUS_SYSTEM_BUS_ADDRESS=<addr> conntrack_migrator 3 <helper_id> <N> <port_uuid_1> <old_ct_zone_1> <new_ct_zone_1> ... <port_uuid_N> <old_ct_zone_N> <new_ct_zone_N>
 *  - SAVE_ZONE (4): DBUS_SYSTEM_BUS_ADDRESS=<addr> conntrack_migrator 4 <helper_id> <N> <port_uuid_1> <old_ct_zone_1> ... <port_uuid_N> <old_ct_zone_N>
 */

#define _GNU_SOURCE

#include <err.h>
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#include <glib.h>
#include <libmnl/libmnl.h>
#include <pthread.h>

#include "common.h"
#include "conntrack.h"
#include "conntrack_store.h"
#include "ct_delete_args.h"
#include "dbus_server.h"
#include "lmct_config.h"
#include "log.h"

#define MODE_ARG_INDEX                  1
#define HELPER_ID_ARG_INDEX             2

/* IP-mode names. */
#define NUM_IP_ADDR_ARG_INDEX           3
#define IP_ADDR_LIST_ARG_INDEX          4

/* Index for the number of entries and the start of the entries list. */
#define NUM_ENTRIES_ARG_INDEX           3
#define ENTRIES_LIST_START_ARG_INDEX    4

/* Stride for entries list for IP and port-zone modes. */
#define IP_STRIDE                       1   /* <ip> */
#define SAVE_PORT_ZONE_STRIDE           2   /* <port_uuid> <old_ct_zone> */
#define LOAD_PORT_ZONE_STRIDE           3   /* <port_uuid> <old_ct_zone> <new_ct_zone> */

#define MAX_IP_ADDRESSES_SUPPORTED      127

/**
 * Parsed command-line arguments.
 *
 * Filled by check_args() before the double fork and read by dmain()
 * in the grandchild.
 *
 * @mode is one of LOAD_IP / SAVE_IP / SAVE_ZONE / LOAD_ZONE.
 * save_op_type / load_op_type are filled once from @mode for lower layers.
 * @num_entries is the IP or target count. 0 means no IPv4 NICs (SAVE_IP).
 */
struct cli_mode_config {
    enum op_mode mode;
    union {
        enum save_mode_op_type save_op_type;
        enum load_mode_op_type load_op_type;
    };
    int num_entries;
    /* LOAD_ZONE only: old_zone -> new_zone. NULL otherwise. */
    GHashTable *src_dst_zone_map;
};

const char *lmct_config_path = "/etc/lmct_config";

const char *mode_to_string[] = {
    [LOAD_IP_MODE] = "LOAD_IP",
    [SAVE_IP_MODE] = "SAVE_IP",
    [LOAD_ZONE_MODE] = "LOAD_ZONE",
    [SAVE_ZONE_MODE] = "SAVE_ZONE"
};

struct ct_delete_args ct_del_args = {
    .op_type = SAVE_IPS_OP,       /* overwritten in start_in_save_*_mode */
    /* Only the active union arm is named;
     * The other arm are zero-initialised by the {0} default. */
    .ips_migrated = NULL,
    .ips_on_host = NULL,
    .clear_called = false,
    .clear_failed = false,
    .mutex = PTHREAD_MUTEX_INITIALIZER,
    .clear_called_cond = PTHREAD_COND_INITIALIZER
};

/**
 * Set the pthread name.
 * - A failure is logged and ignored.
 *
 * Args:
 *   @tid  thread.
 *   @name name to set.
 */
static void
set_thread_name(pthread_t tid, const char *name)
{
    int ret = pthread_setname_np(tid, name);
    if (ret != 0) {
        LOG(WARNING, "%s: failed to set thread name '%s': %s",
            __func__, name, strerror(ret));
    }
}

/**
 * Publish the socket-bind result.
 * - Wakes the SAVE start path waiting on bind.
 * - Called on open failure and after bind returns.
 *
 * Args:
 *   @targs    events-thread args.
 *   @bound_ok true when the socket is bound.
 */
static void
signal_events_socket_ready(struct ct_events_targs *targs, bool bound_ok)
{
    pthread_mutex_lock(&targs->ready_mu);
    targs->bound_ok = bound_ok;
    targs->ready = true;
    pthread_cond_signal(&targs->ready_cv);
    pthread_mutex_unlock(&targs->ready_mu);
}

/**
 * Wait until the events thread has finished bind.
 *
 * Args:
 *   @targs events-thread args.
 *
 * Returns:
 *   true if bind succeeded.
 */
static bool
wait_until_events_socket_ready(struct ct_events_targs *targs)
{
    bool ok;

    pthread_mutex_lock(&targs->ready_mu);
    while (!targs->ready) {
        pthread_cond_wait(&targs->ready_cv, &targs->ready_mu);
    }
    ok = targs->bound_ok;
    pthread_mutex_unlock(&targs->ready_mu);
    return ok;
}

/**
 * Destroy the bind barrier and free the events args.
 * - NULL is ignored.
 *
 * Args:
 *   @targs events-thread args.
 */
static void
free_events_targs(struct ct_events_targs *targs)
{
    if (targs == NULL) {
        return;
    }
    pthread_cond_destroy(&targs->ready_cv);
    pthread_mutex_destroy(&targs->ready_mu);
    g_free(targs);
}

/**
 * Wrapper for listening for CT events based on the filter on src/dst field in
 * the CT entries.
 *
 * Args:
 *   @data user data provided to the function. Here it's of type ct_events_targs
 * Returns:
 *   NULL
 */
static void *
pthread_wrapper_ct_events(void *data)
{
    struct ct_events_targs *targs;
    struct mnl_socket *nl;
    int bind_ret;

    targs = (struct ct_events_targs *) data;
    LOG(INFO, "%s: Starting conntrack events thread. op_type=%s is_src=%d",
        __func__, convert_save_mode_op_type_to_string(targs->save_config->op_type),
        targs->is_src);

    nl = mnl_socket_open(NETLINK_NETFILTER);
    if (nl == NULL) {
        LOG(ERROR, "%s: mnl_socket_open failed. %s", __func__,
            strerror(errno));
        signal_events_socket_ready(targs, false);
        return NULL;
    }

    bind_ret = mnl_socket_bind(nl, NF_NETLINK_CONNTRACK_NEW |
                               NF_NETLINK_CONNTRACK_UPDATE |
                               NF_NETLINK_CONNTRACK_DESTROY,
                               MNL_SOCKET_AUTOPID);
    signal_events_socket_ready(targs, bind_ret == 0);
    if (bind_ret < 0) {
        LOG(ERROR, "%s: mnl_socket_bind failed. %s", __func__,
            strerror(errno));
        mnl_socket_close(nl);
        return NULL;
    }

    listen_for_conntrack_events(nl, targs->save_config,
                                targs->is_src, targs->stop_flag);
    mnl_socket_close(nl);

    LOG(INFO, "%s: Finished conntrack events thread. op_type=%s is_src=%d",
        __func__, convert_save_mode_op_type_to_string(targs->save_config->op_type),
        targs->is_src);

    return NULL;
}

/**
 * Gets all the entries present in the kernel CT table for the given
 * SAVE-mode config.
 *
 * Args:
 *   @save_config SAVE-mode config (mode-aware) used to filter the required
 *                CT entries.
 */
static void
dump_conntrack(struct save_mode_config *save_config)
{
    struct nfct_handle *handle;

    // Set the subscriptions for this handle to 0 since we are going to
    // explicitly request dump on this socket.
    handle = nfct_open(CONNTRACK, 0);
    if (handle == NULL) {
        LOG(ERROR, "%s: nfct_open failed. %s", __func__, strerror(errno));
        return;
    }
    get_conntrack_dump(handle, save_config);
    nfct_close(handle);
}

/**
 * Start one conntrack-events thread.
 * - On success the caller owns @out_targs. Join it, then free_events_targs().
 * - On failure @out_targs is left unchanged and the allocation is freed here.
 *
 * Args:
 *   @save_config read-only SAVE config for the callback.
 *   @stop_flag   shared stop flag.
 *   @is_src      true for the IP src thread. False for the IP dst or zone thread.
 *   @thread_name pthread name.
 *   @out_targs   receives the thread args.
 *
 * Returns:
 *   0 on success, -1 if the barrier or the thread cannot be created.
 */
static int
create_events_thread(struct save_mode_config *save_config, bool *stop_flag,
                     bool is_src, const char *thread_name,
                     struct ct_events_targs **out_targs)
{
    struct ct_events_targs *targs;
    int ret;

    targs = g_malloc0(sizeof(*targs));
    targs->save_config = save_config;
    targs->stop_flag   = stop_flag;
    targs->is_src      = is_src;
    if (pthread_mutex_init(&targs->ready_mu, NULL) != 0) {
        LOG(ERROR, "%s: failed to init ready mutex for '%s'",
            __func__, thread_name);
        g_free(targs);
        return -1;
    }
    if (pthread_cond_init(&targs->ready_cv, NULL) != 0) {
        LOG(ERROR, "%s: failed to init ready cond for '%s'",
            __func__, thread_name);
        pthread_mutex_destroy(&targs->ready_mu);
        g_free(targs);
        return -1;
    }

    ret = pthread_create(&targs->tid, NULL, &pthread_wrapper_ct_events, targs);
    if (ret != 0) {
        LOG(ERROR, "%s: events thread '%s' creation failed: %s",
            __func__, thread_name, strerror(ret));
        free_events_targs(targs);
        return -1;
    }
    set_thread_name(targs->tid, thread_name);

    *out_targs = targs;
    return 0;
}

/**
 * Start the delete thread on the already filled ct_del_args.
 * - The thread blocks until clear_called.
 *
 * Returns:
 *   0 on success, -1 if pthread_create fails. tid is left unset.
 */
static int
create_delete_thread(void)
{
    int ret;

    ret = pthread_create(&ct_del_args.tid, NULL,
                         &delete_ct_entries, (void *)&ct_del_args);
    if (ret != 0) {
        LOG(ERROR, "%s: CT delete thread creation failed: %s",
            __func__, strerror(ret));
        return -1;
    }
    set_thread_name(ct_del_args.tid, "ct_delete");
    return 0;
}

/**
 * Wake the delete thread and join it. Used on SAVE start failure.
 */
static void
wake_and_join_delete_thread(void)
{
    pthread_mutex_lock(&ct_del_args.mutex);
    ct_del_args.clear_called = true;
    pthread_cond_signal(&ct_del_args.clear_called_cond);
    pthread_mutex_unlock(&ct_del_args.mutex);
    pthread_join(ct_del_args.tid, NULL);
}

/**
 * SAVE_IP path: src+dst event threads, then dump.
 * - No IPs, or more than 127 IPs: return 0 and start nothing.
 */
static int
start_in_save_ip_mode(struct save_mode_config *save_config, bool *stop_flag)
{
    struct ct_events_targs *src_targs = NULL;
    struct ct_events_targs *dst_targs = NULL;
    uint32_t num_entries;

    num_entries = g_hash_table_size(save_config->ips_to_migrate);
    if (num_entries == 0) {
        LOG(INFO, "%s: No IPs to migrate; skipping save threads", __func__);
        return 0;
    }
    if (num_entries > MAX_IP_ADDRESSES_SUPPORTED) {
        LOG(WARNING, "Number of IP addresses exceeds the max limit: %d. "
            "No Conntrack Migration will be performed.",
            MAX_IP_ADDRESSES_SUPPORTED);
        return 0;
    }

    ct_del_args.op_type = SAVE_IPS_OP;
    ct_del_args.ips_migrated = save_config->ips_to_migrate;
    if (create_delete_thread() != 0) {
        return -1;
    }

    if (create_events_thread(save_config, stop_flag, true,
                             "ct_events_src", &src_targs) != 0) {
        goto cleanup_delete_thread;
    }
    if (create_events_thread(save_config, stop_flag, false,
                             "ct_events_dst", &dst_targs) != 0) {
        goto cleanup_delete_thread;
    }

    if (!wait_until_events_socket_ready(src_targs) ||
        !wait_until_events_socket_ready(dst_targs)) {
        goto cleanup_delete_thread;
    }

    dump_conntrack(save_config);

    pthread_join(src_targs->tid, NULL);
    pthread_join(dst_targs->tid, NULL);
    free_events_targs(src_targs);
    free_events_targs(dst_targs);
    pthread_join(ct_del_args.tid, NULL);
    return 0;

cleanup_delete_thread:
    *stop_flag = true;
    if (src_targs != NULL) {
        pthread_join(src_targs->tid, NULL);
    }
    if (dst_targs != NULL) {
        pthread_join(dst_targs->tid, NULL);
    }
    wake_and_join_delete_thread();
    free_events_targs(src_targs);
    free_events_targs(dst_targs);
    return -1;
}

/**
 * SAVE_ZONE path: one zone event thread, then dump.
 * - No zones: return 0 and start nothing.
 */
static int
start_in_save_zone_mode(struct save_mode_config *save_config, bool *stop_flag)
{
    struct ct_events_targs *zone_targs = NULL;
    uint32_t num_entries;

    num_entries = g_hash_table_size(save_config->zones_to_migrate);
    if (num_entries == 0) {
        LOG(INFO, "%s: No zones to migrate; skipping save threads", __func__);
        return 0;
    }

    ct_del_args.op_type = SAVE_PORT_ZONE_OP;
    ct_del_args.zones_migrated = save_config->zones_to_migrate;
    if (create_delete_thread() != 0) {
        return -1;
    }

    if (create_events_thread(save_config, stop_flag, false,
                             "ct_events_zone", &zone_targs) != 0) {
        goto cleanup_delete_thread;
    }

    if (!wait_until_events_socket_ready(zone_targs)) {
        goto cleanup_delete_thread;
    }

    dump_conntrack(save_config);

    pthread_join(zone_targs->tid, NULL);
    free_events_targs(zone_targs);
    pthread_join(ct_del_args.tid, NULL);
    return 0;

cleanup_delete_thread:
    *stop_flag = true;
    if (zone_targs != NULL) {
        pthread_join(zone_targs->tid, NULL);
    }
    wake_and_join_delete_thread();
    free_events_targs(zone_targs);
    return -1;
}

/**
 * Creates the ips_to_migrate hashtable from the IP based SAVE-mode CLI args.
 *
 * Args:
 *   @argv    array of CLI args.
 *   @num_ips Verified IP count from cli_mode_config.num_entries.
 *
 * Returns:
 *   Resulting hashtable containing IP address(uint32_t) as key.
 */
static GHashTable *
create_ips_ht_from_args(const char *const argv[], int num_ips)
{
    GHashTable *ht;
    const char *const *ips = argv + IP_ADDR_LIST_ARG_INDEX;

    ht = create_hashtable_from_ip_list(ips, num_ips);
    if (ht == NULL) {
        LOG(ERROR, "%s: Hashtable creation failed.", __func__);
        return NULL;
    }

    return ht;
}

/**
 * Build the zones_to_migrate table from the SAVE port-zone CLI args.
 * - Reads the old_ct_zone column. port_uuid is not stored.
 *
 * Args:
 *   @argv      CLI arguments.
 *   @n_entries declared entry count. Must be > 0.
 *
 * Returns:
 *   Zone hashtable, or NULL.
 */
static GHashTable *
create_zones_ht_from_args(const char *const argv[], int n_entries)
{
    int i;
    const char **zones;
    GHashTable *ht;
    const int old_zone_offset = 1;

    if (n_entries <= 0) {
        LOG(ERROR, "%s: non-positive n_entries (%d)", __func__, n_entries);
        return NULL;
    }

    if (argv == NULL) {
        LOG(ERROR, "%s: argv is NULL", __func__);
        return NULL;
    }


    zones = g_malloc0(sizeof(*zones) * n_entries);
    for (i = 0; i < n_entries; i++) {
        int port_uuid_index =
            ENTRIES_LIST_START_ARG_INDEX + (i * SAVE_PORT_ZONE_STRIDE);
        int zone_index = port_uuid_index + old_zone_offset;
        zones[i] = argv[zone_index];
    }

    ht = create_hashtable_from_zone_list(zones, n_entries);
    g_free(zones);

    if (ht == NULL) {
        LOG(ERROR, "%s: Hashtable creation failed.", __func__);
        return NULL;
    }
    return ht;
}

/**
 * Checks mode is one of 1..4.
 */
static void
check_mode(int mode)
{
    if (mode != LOAD_IP_MODE && mode != SAVE_IP_MODE &&
        mode != LOAD_ZONE_MODE && mode != SAVE_ZONE_MODE) {
        errx(EXIT_FAILURE,
             "Incorrect mode passed. Should be 1 (LOAD_IP), 2 (SAVE_IP), "
             "3 (LOAD_ZONE), or 4 (SAVE_ZONE)\n");
    }
}

/**
 * Build the SAVE config from the parsed CLI.
 * - IP mode stores the IP hashtable.
 * - Zone mode stores the zone hashtable.
 *
 * Args:
 *   @argv CLI arguments.
 *   @cli  parsed CLI. Caller is in SAVE mode.
 *
 * Returns:
 *   New config, or NULL if the hashtable cannot be built.
 */
static struct save_mode_config *
build_save_ip_config(const char *const argv[],
                     const struct cli_mode_config *cli)
{
    GHashTable *ips_to_migrate =
        create_ips_ht_from_args(argv, cli->num_entries);
    if (ips_to_migrate == NULL) {
        return NULL;
    }
    return create_save_mode_config_for_ip_mode(ips_to_migrate);
}

static struct save_mode_config *
build_save_zone_config(const char *const argv[],
                       const struct cli_mode_config *cli)
{
    GHashTable *zones_ht = create_zones_ht_from_args(argv, cli->num_entries);
    if (zones_ht == NULL) {
        return NULL;
    }
    return create_save_mode_config_for_port_zone_mode(zones_ht);
}

static struct load_mode_config *
build_load_ip_config(void)
{
    LOG(INFO, "%s: LOAD_IP mode (no zone rewrite)", __func__);
    return create_load_mode_config_for_ip_mode();
}

static struct load_mode_config *
build_load_zone_config(const struct cli_mode_config *cli)
{
    struct load_mode_config *load_config;

    load_config = create_load_mode_config_for_port_zone_mode(cli->src_dst_zone_map);
    if (load_config == NULL) {
        LOG(ERROR, "%s: failed to create load_config", __func__);
        return NULL;
    }
    LOG(INFO, "%s: LOAD_ZONE mode, %d src-to-dst zone map entries",
        __func__, cli->num_entries);
    return load_config;
}

/**
 * Fill the dbus args and start the dbus thread.
 * - LOAD_IP / LOAD_ZONE build load_config. SAVE leaves it NULL.
 */
static int
start_dbus_server(struct dbus_targs *args, const struct cli_mode_config *cli,
                  const char *helper_id, bool *stop_flag, bool *loop_mu_inited)
{
    int ret;

    args->helper_id = helper_id;
    args->stop_flag = stop_flag;
    args->mode = cli->mode;
    args->save_op_type = is_save_mode(cli->mode) ? cli->save_op_type
                                                 : SAVE_IPS_OP;
    args->load_config = NULL;
    args->loop = NULL;
    args->should_quit = false;

    ret = pthread_mutex_init(&args->loop_mu, NULL);
    if (ret != 0) {
        LOG(ERROR, "%s: failed to init loop_mu: %s", __func__, strerror(ret));
        return EAGAIN;
    }
    *loop_mu_inited = true;

    if (cli->mode == LOAD_IP_MODE) {
        args->load_config = build_load_ip_config();
        if (args->load_config == NULL) {
            return EINVAL;
        }
    } else if (cli->mode == LOAD_ZONE_MODE) {
        args->load_config = build_load_zone_config(cli);
        if (args->load_config == NULL) {
            return EINVAL;
        }
    }

    ret = pthread_create(&args->tid, NULL, dbus_server_init, args);
    if (ret != 0) {
        LOG(ERROR, "%s: dbus_server thread creation failed. %s", __func__,
            strerror(ret));
        return EAGAIN;
    }
    set_thread_name(args->tid, "dbus_server");
    return 0;
}

/**
 * Entry point for the daemon.
 *
 * Args:
 *   @argc num of arguments to the application.
 *   @argv string argument list.
 *   @cli  parsed CLI bundle populated by check_args() before the
 *         daemon was forked. Mode, sub-op_type, and num_entries are read
 *         directly from here instead of re-walking argv. fork() copies
 *         the entire address space (including the parent's stack frame),
 *         so the pointer is valid in the grandchild.
 *
 * Returns:
 *   0 if the daemon exits without any error. otherwise the specific error
 *   code is returned.
 */
static int
dmain(int argc, const char *const argv[], const struct cli_mode_config *cli)
{
    const char *helper_id;
    const char *dbus_address;
    int ret;
    int rc = 0;
    bool stop_flag = false;
    bool log_open = false;
    bool dbus_started = false;
    bool loop_mu_inited = false;
    struct dbus_targs dbus_server_args = {0};
    struct save_mode_config *save_config = NULL;

    (void) argc;

    if (argv == NULL || cli == NULL) {
        return EINVAL;
    }

    helper_id = argv[HELPER_ID_ARG_INDEX];

    ret = init_log(INFO, helper_id);
    if (ret != 0) {
        return EAGAIN;
    }
    log_open = true;

    init_lmct_config(lmct_config_path);
    set_log_level(lmct_conf.log_lvl);

    dbus_address = getenv("DBUS_SYSTEM_BUS_ADDRESS");
    LOG(INFO, "%s: Starting in mode %s", __func__, mode_to_string[cli->mode]);
    LOG(INFO, "%s: dbus address %s", __func__,
        dbus_address != NULL ? dbus_address : "(unset)");
    LOG(INFO, "%s: helper id: %s", __func__, helper_id);
    LOG(INFO, "%s: Maximum CT entries migratable: %d", __func__,
        lmct_conf.max_entries_to_migrate);

    conn_store = conntrack_store_new();
    if (conn_store == NULL) {
        LOG(ERROR, "%s: connection_store is NULL", __func__);
        rc = EAGAIN;
        goto cleanup;
    }

    ret = start_dbus_server(&dbus_server_args, cli, helper_id, &stop_flag,
                            &loop_mu_inited);
    if (ret != 0) {
        rc = ret;
        goto cleanup;
    }
    dbus_started = true;

    if (cli->mode == SAVE_IP_MODE) {
        save_config = build_save_ip_config(argv, cli);
        if (save_config == NULL) {
            rc = EINVAL;
            goto cleanup;
        }
        if (start_in_save_ip_mode(save_config, &stop_flag) != 0) {
            rc = EAGAIN;
        }
    } else if (cli->mode == SAVE_ZONE_MODE) {
        save_config = build_save_zone_config(argv, cli);
        if (save_config == NULL) {
            rc = EINVAL;
            goto cleanup;
        }
        if (start_in_save_zone_mode(save_config, &stop_flag) != 0) {
            rc = EAGAIN;
        }
    }

cleanup:
    stop_flag = true;

    if (dbus_started) {
        if (rc != 0) {
            dbus_server_request_quit(&dbus_server_args);
        }
        pthread_join(dbus_server_args.tid, NULL);
    }
    if (save_config != NULL) {
        destroy_save_mode_config(save_config);
    }
    if (dbus_server_args.load_config != NULL) {
        destroy_load_mode_config(dbus_server_args.load_config);
    }
    if (loop_mu_inited) {
        pthread_mutex_destroy(&dbus_server_args.loop_mu);
    }
    if (conn_store != NULL) {
        conntrack_store_destroy(conn_store);
        conn_store = NULL;
    }
    if (log_open) {
        close_log();
    }

    return rc;
}

static void
err_usage(void)
{
    errx(EXIT_FAILURE,
        "Usage:\n"
        "  LOAD_IP   (1): DBUS_SYSTEM_BUS_ADDRESS=<addr> conntrack_migrator 1 "
            "<helper_id>\n"
        "  SAVE_IP   (2): DBUS_SYSTEM_BUS_ADDRESS=<addr> conntrack_migrator 2 "
            "<helper_id> <num_ips> <ip1> <ip2> ...\n"
        "  LOAD_ZONE (3): DBUS_SYSTEM_BUS_ADDRESS=<addr> conntrack_migrator 3 "
            "<helper_id> <N> <port_uuid_1> <old_ct_zone_1> <new_ct_zone_1> "
            "... <port_uuid_N> <old_ct_zone_N> <new_ct_zone_N>\n"
        "  SAVE_ZONE (4): DBUS_SYSTEM_BUS_ADDRESS=<addr> conntrack_migrator 4 "
            "<helper_id> <N> <port_uuid_1> <old_ct_zone_1> ... "
            "<port_uuid_N> <old_ct_zone_N>\n"
        "NOTE: DBUS_SYSTEM_BUS_ADDRESS env variable must be set.\n");
}

/**
 * Checks if the DBUS_SYSTEM_BUS_ADDRESS env variable is set.
 */
static void
check_dbus_address_env(void)
{
    const char *dbus_address = getenv("DBUS_SYSTEM_BUS_ADDRESS");
    if (dbus_address == NULL || strcmp(dbus_address, "") == 0) {
        errx(EXIT_FAILURE, "DBUS_SYSTEM_BUS_ADDRESS environment variable not "
                "set\n");
    }
}

/**
 * Per-entry checks for SAVE_IP after CLI shape is already validated.
 * Individual IP strings are validated when the hashtable is built.
 *
 * Args:
 *   @n_entries declared IP count.
 *   @argv      CLI arguments.
 */
static void
validate_save_ip_entries(int n_entries, const char *const argv[])
{
    (void) argv;

    if (n_entries < MIN_ACCEPTABLE_VALUE_FOR_NUM_IPS) {
        errx(EXIT_FAILURE,
             "SAVE_IP: num_ips (%d) must be >= %d",
             n_entries, MIN_ACCEPTABLE_VALUE_FOR_NUM_IPS);
    }
}

/**
 * Per-entry checks for SAVE_ZONE after CLI shape is already validated.
 * - port_uuid must be a valid port UUID and must not repeat.
 * - old_ct_zone must be a uint16.
 * - The first bad entry calls errx().
 *
 * Args:
 *   @n_entries declared entry count.
 *   @argv      CLI arguments.
 */
static void
validate_save_zone_entries(int n_entries, const char *const argv[])
{
    int i;
    const int old_zone_offset = 1;
    GHashTable *seen_uuids = g_hash_table_new(g_str_hash, g_str_equal);

    for (i = 0; i < n_entries; i++) {
        int base = ENTRIES_LIST_START_ARG_INDEX + (i * SAVE_PORT_ZONE_STRIDE);
        const char *port_uuid = argv[base];
        const char *zone_str  = argv[base + old_zone_offset];
        uint16_t zone_val;

        if (!is_valid_uuid_string(port_uuid)) {
            g_hash_table_destroy(seen_uuids);
            errx(EXIT_FAILURE,
                 "Invalid UUID at port-zone entry %d: '%s'",
                 i, port_uuid);
        }
        if (g_hash_table_contains(seen_uuids, port_uuid)) {
            g_hash_table_destroy(seen_uuids);
            errx(EXIT_FAILURE,
                 "Duplicate port_uuid at port-zone entry %d: '%s'",
                 i, port_uuid);
        }
        g_hash_table_insert(seen_uuids, (gpointer) port_uuid,
                            GINT_TO_POINTER(1));
        if (!parse_ct_zone(zone_str, &zone_val)) {
            g_hash_table_destroy(seen_uuids);
            errx(EXIT_FAILURE,
                 "Invalid old_ct_zone at port-zone entry %d: '%s' "
                 "(must be uint16)", i, zone_str);
        }
    }
    g_hash_table_destroy(seen_uuids);
}

/**
 * Per-entry checks for LOAD_ZONE after CLI shape is already validated.
 * Also builds the old_zone -> new_zone map used at load time.
 * - port_uuid is checked and not stored.
 * - A repeated old_zone keeps the last new_zone and logs a warning.
 * - A bad UUID or zone calls errx().
 *
 * Args:
 *   @n_entries declared entry count.
 *   @argv      CLI arguments.
 *
 * Returns:
 *   New map. The caller owns it.
 */
static GHashTable *
validate_load_zone_entries(int n_entries, const char *const argv[])
{
    GHashTable *src_dst_zone_map;
    int i;
    const int old_zone_offset = 1;
    const int new_zone_offset = 2;

    src_dst_zone_map = g_hash_table_new(g_direct_hash, g_direct_equal);

    for (i = 0; i < n_entries; i++) {
        int base = ENTRIES_LIST_START_ARG_INDEX + (i * LOAD_PORT_ZONE_STRIDE);
        const char *port_uuid    = argv[base];
        const char *old_zone_str = argv[base + old_zone_offset];
        const char *new_zone_str = argv[base + new_zone_offset];
        uint16_t old_zone, new_zone;
        gpointer existing_val;

        if (!is_valid_uuid_string(port_uuid)) {
            g_hash_table_destroy(src_dst_zone_map);
            errx(EXIT_FAILURE,
                 "Invalid UUID at port-zone entry %d: '%s'",
                 i, port_uuid);
        }
        if (!parse_ct_zone(old_zone_str, &old_zone)) {
            g_hash_table_destroy(src_dst_zone_map);
            errx(EXIT_FAILURE,
                 "Invalid old_ct_zone at port-zone entry %d: '%s'",
                 i, old_zone_str);
        }
        if (!parse_ct_zone(new_zone_str, &new_zone)) {
            g_hash_table_destroy(src_dst_zone_map);
            errx(EXIT_FAILURE,
                 "Invalid new_ct_zone at port-zone entry %d: '%s'",
                 i, new_zone_str);
        }

        if (g_hash_table_lookup_extended(src_dst_zone_map,
                                         GUINT_TO_POINTER((guint) old_zone),
                                         NULL, &existing_val)) {
            uint16_t existing = (uint16_t) GPOINTER_TO_UINT(existing_val);
            if (existing != new_zone) {
                LOG(WARNING, "%s: old_zone %u remapped twice "
                    "(was -> %u, now -> %u). Last write wins.",
                    __func__, (unsigned) old_zone,
                    (unsigned) existing, (unsigned) new_zone);
            }
        }

        g_hash_table_insert(src_dst_zone_map,
                            GUINT_TO_POINTER((guint) old_zone),
                            GUINT_TO_POINTER((guint) new_zone));
    }

    return src_dst_zone_map;
}

/**
 * SAVE_IP CLI shape check. Writes num_entries.
 * - argc == 3 means zero IPs.
 * - Otherwise parse N, check shape, then validate entries.
 */
static void
check_save_ip_cli_args(int argc, const char *const argv[], int *out_n_entries)
{
    int n_entries;

    if (argc == HELPER_ID_ARG_INDEX + 1) {
        *out_n_entries = 0;
        return;
    }

    if (argc <= ENTRIES_LIST_START_ARG_INDEX) {
        errx(EXIT_FAILURE,
             "SAVE_IP: missing IP list. Expected "
             "`conntrack_migrator 2 <helper_id> <num_ips> <ip1> <ip2> ...`.");
    }

    ensure_cli_arg_is_int_at_least(argv[NUM_IP_ADDR_ARG_INDEX], &n_entries,
                                   "num_ips", MIN_ACCEPTABLE_VALUE_FOR_NUM_IPS);
    if (argc - ENTRIES_LIST_START_ARG_INDEX != n_entries * IP_STRIDE) {
        errx(EXIT_FAILURE,
             "SAVE_IP: argv shape mismatch. N=%d, expected %d IP args, got %d.",
             n_entries, n_entries * IP_STRIDE,
             argc - ENTRIES_LIST_START_ARG_INDEX);
    }
    validate_save_ip_entries(n_entries, argv);
    *out_n_entries = n_entries;
}

/**
 * SAVE_ZONE CLI shape check. Writes num_entries.
 */
static void
check_save_zone_cli_args(int argc, const char *const argv[], int *out_n_entries)
{
    int n_entries;

    if (argc <= ENTRIES_LIST_START_ARG_INDEX) {
        errx(EXIT_FAILURE,
             "SAVE_ZONE: missing port-zone list. Expected "
             "`conntrack_migrator 4 <helper_id> <N> "
             "<port_uuid> <old_zone> ...`.");
    }

    ensure_cli_arg_is_int_at_least(argv[NUM_ENTRIES_ARG_INDEX], &n_entries,
                                   "num_entries",
                                   MIN_ACCEPTABLE_VALUE_FOR_NUM_ENTRIES);
    if (argc - ENTRIES_LIST_START_ARG_INDEX !=
        n_entries * SAVE_PORT_ZONE_STRIDE) {
        errx(EXIT_FAILURE,
             "SAVE_ZONE: argv shape mismatch. N=%d, expected %d args, got %d.",
             n_entries, n_entries * SAVE_PORT_ZONE_STRIDE,
             argc - ENTRIES_LIST_START_ARG_INDEX);
    }
    validate_save_zone_entries(n_entries, argv);
    *out_n_entries = n_entries;
}

/**
 * LOAD_IP CLI shape check. No trailing list.
 */
static void
check_load_ip_cli_args(int argc, int *out_n_entries)
{
    if (argc != HELPER_ID_ARG_INDEX + 1) {
        errx(EXIT_FAILURE,
             "LOAD_IP: expected `conntrack_migrator 1 <helper_id>` "
             "(no trailing args).");
    }
    *out_n_entries = 0;
}

/**
 * LOAD_ZONE CLI shape check. Builds zone map and writes num_entries.
 */
static void
check_load_zone_cli_args(int argc, const char *const argv[],
                         int *out_n_entries,
                         GHashTable **out_src_dst_zone_map)
{
    int n_entries;

    if (argc <= ENTRIES_LIST_START_ARG_INDEX) {
        errx(EXIT_FAILURE,
             "LOAD_ZONE: missing port-zone list. Expected "
             "`conntrack_migrator 3 <helper_id> <N> "
             "<port_uuid> <old_zone> <new_zone> ...`.");
    }

    ensure_cli_arg_is_int_at_least(argv[NUM_ENTRIES_ARG_INDEX], &n_entries,
                                   "LOAD_ZONE num_entries",
                                   MIN_ACCEPTABLE_VALUE_FOR_NUM_ENTRIES);
    if (argc - ENTRIES_LIST_START_ARG_INDEX !=
        n_entries * LOAD_PORT_ZONE_STRIDE) {
        errx(EXIT_FAILURE,
             "LOAD_ZONE: argv shape mismatch. N=%d, expected %d args, got %d.",
             n_entries, n_entries * LOAD_PORT_ZONE_STRIDE,
             argc - ENTRIES_LIST_START_ARG_INDEX);
    }

    *out_src_dst_zone_map = validate_load_zone_entries(n_entries, argv);
    *out_n_entries = n_entries;
}

/**
 * Top-level CLI validation entry point.
 *
 * Checks performed:
 * 1. Minimum argc.
 * 2. DBUS_SYSTEM_BUS_ADDRESS env is set.
 * 3. Mode is valid (LOAD_IP / SAVE_IP / LOAD_ZONE / SAVE_ZONE).
 * 4. Per-mode argument shape and per-entry content.
 *
 * On success populates @out with the validated (mode, sub-op_type) pair.
 * On any failure errx() exits the process.
 *
 * Args:
 *   @argc num of arguments.
 *   @argv array of CLI arguments.
 *   @out  output struct populated with the parse result. Must be non-NULL.
 */
static void
check_args(int argc, const char *const argv[], struct cli_mode_config *out)
{
    int mode;

    if (argv == NULL || out == NULL) {
        errx(EXIT_FAILURE,
             "%s: argv=%p out=%p (both must be non-NULL)",
             __func__, (void *)argv, (void *)out);
    }

    if (argc < 3) {
        err_usage();
    }

    check_dbus_address_env();

    ensure_cli_arg_is_int_at_least(argv[MODE_ARG_INDEX], &mode, "mode",
                                   MIN_ACCEPTABLE_VALUE_FOR_MODE);
    check_mode(mode);
    out->mode = (enum op_mode) mode;
    out->num_entries = 0;
    out->src_dst_zone_map = NULL;

    switch (out->mode) {
    case LOAD_IP_MODE:
        out->load_op_type = LOAD_IPS_OP;
        check_load_ip_cli_args(argc, &out->num_entries);
        break;
    case SAVE_IP_MODE:
        out->save_op_type = SAVE_IPS_OP;
        check_save_ip_cli_args(argc, argv, &out->num_entries);
        break;
    case LOAD_ZONE_MODE:
        out->load_op_type = LOAD_PORT_ZONE_OP;
        check_load_zone_cli_args(argc, argv, &out->num_entries,
                             &out->src_dst_zone_map);
        break;
    case SAVE_ZONE_MODE:
        out->save_op_type = SAVE_PORT_ZONE_OP;
        check_save_zone_cli_args(argc, argv, &out->num_entries);
        break;
    }
}

/**
 * Entry point for the conntrack_migrator application.
 *
 * This function is the entry point for the conntrack_migrator
 * application. As a first step it validates some of the arguments
 * provided and then proceeds to daemonise itself. main uses double forking
 * to turn itself into a daemon.
 * The process forks a child and waits for the child to terminate.
 * The first fork enables the child process to take control of the tty
 * session and become the process leader. At this point, the child forks
 * another process and does not wait for it to exit. Thus, the new grand-child
 * process is now orphaned and handled by the init process.
 * Thus the second fork guarantees that the child is no longer a session
 * leader, preventing the daemon from ever acquiring a controlling terminal.
 *
 * Args:
 *   @argc num of argmuments to the application
 *   @argv string argument list
 *
 * Returns:
 *   0 if the application exits without any error. otherwise the specific
 *   error code is returned.
 */
int
main(int argc, char *argv[])
{
    int child_pid;
    struct cli_mode_config cli = {0};

    // Perform prechecks on the arguments
    check_args(argc, (const char *const *)argv, &cli);

    // Fork child
    child_pid = fork();
    if (child_pid < 0) {
        err(EXIT_FAILURE, "Child fork failed.\n");
    }
    if (child_pid == 0) {
        // Become a process group and session group leader
        setsid();

        // Fork granchild so that session leader can exit
        int grandchild_pid = fork();
        if (grandchild_pid < 0) {
            err(EXIT_FAILURE, "grand-child fork failed.\n");
        }
        if (grandchild_pid == 0) {
            int ret = 0;
            // Grand-child process
            chdir("/");

            // Close all open file descriptors inherited from parent.
            int x;
            for (x = sysconf(_SC_OPEN_MAX); x >= 0; x--) {
                close(x);
            }

            // start the daemon
            ret = dmain(argc, (const char *const *)argv, &cli);
            exit((ret == 0 ? EXIT_SUCCESS : EXIT_FAILURE));
        } else {
            // Child process
            printf("pid=%d\n", grandchild_pid);
            exit(EXIT_SUCCESS);
        }
        exit(EXIT_SUCCESS);
    } else {
        // Parent process
        wait(NULL);
    }
    return EXIT_SUCCESS;
}
