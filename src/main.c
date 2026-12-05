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

#include "cli.h"
#include "conntrack.h"
#include "conntrack_store.h"
#include "ct_delete_args.h"
#include "dbus_server.h"
#include "lmct_config.h"
#include "log.h"

#define MAX_IP_ADDRESSES_SUPPORTED      127

const char *lmct_config_path = "/etc/lmct_config";

enum op_mode current_op_mode = SAVE_IP_MODE;

struct ct_delete_args ct_del_args = {
    .mode = SAVE_IP_MODE,
    /* Only the active union arm is named;
     * The other arm are zero-initialised by the {0} default. */
    .ips_migrated = NULL,
    .ips_on_host = NULL,
    .clear_called = false,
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
    LOG(INFO, "%s: Starting conntrack events thread. mode=%s is_src=%d",
        __func__, convert_op_mode_to_string(targs->save_config->mode),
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

    LOG(INFO, "%s: Finished conntrack events thread. mode=%s is_src=%d",
        __func__, convert_op_mode_to_string(targs->save_config->mode),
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
 *
 * Args:
 *   @save_config SAVE-mode config (mode-aware) used to filter CT entries.
 *   @stop_flag   shared stop flag.
 *
 * Returns:
 *   0 on success, -1 if the thread creation fails.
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

    ct_del_args.mode = SAVE_IP_MODE;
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
 *
 * Args:
 *   @save_config SAVE-mode config (mode-aware) used to filter CT entries.
 *   @stop_flag   shared stop flag.
 *
 * Returns:
 *   0 on success, -1 if the thread creation fails.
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

    ct_del_args.mode = SAVE_ZONE_MODE;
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
 * Fill the dbus args and start the dbus thread.
 * - LOAD_IP / LOAD_ZONE consume the pre-built load_config.
 * - SAVE modes leave load_config NULL.
 *
 * Args:
 *   @args        D-Bus server arguments.
 *   @config      validated CLI and runtime configuration.
 *   @stop_flag   Stop flag.
 *
 * Returns:
 *   0 on success, -1 on failure.
 */
static int
start_dbus_server(struct dbus_targs *args, struct dmain_config *config,
                  bool *stop_flag)
{
    int ret;

    args->helper_id = config->helper_id;
    args->stop_flag = stop_flag;
    args->mode = config->cli.mode;
    args->load_config = NULL;

    switch (config->cli.mode) {
    case LOAD_IP_MODE:
    case LOAD_ZONE_MODE:
        if (config->load_config == NULL) {
            return EINVAL;
        }
        args->load_config = config->load_config;
        break;
    default:
        break;
    }

    ret = pthread_create(&args->tid, NULL, dbus_server_init, args);
    if (ret != 0) {
        LOG(ERROR, "%s: dbus_server thread creation failed. %s", __func__,
            strerror(ret));
        args->load_config = NULL;
        return EAGAIN;
    }
    config->load_config = NULL;
    set_thread_name(args->tid, "dbus_server");
    return 0;
}

/**
 * Entry point for the daemon.
 *
 * Args:
 *   @config parsed CLI and runtime configuration.
 *
 * Returns:
 *   0 if the daemon exits without any error. otherwise the specific error
 *   code is returned.
 */
static int
dmain(struct dmain_config *config)
{
    const char *helper_id;
    const char *dbus_address;
    int ret;
    int rc = 0;
    bool stop_flag = false;
    bool log_open = false;
    bool dbus_started = false;
    struct dbus_targs dbus_server_args = {0};
    struct save_mode_config *save_config = NULL;

    if (config == NULL || config->helper_id == NULL) {
        return EINVAL;
    }

    helper_id = config->helper_id;

    ret = init_log(INFO, helper_id);
    if (ret != 0) {
        return EAGAIN;
    }
    log_open = true;

    init_lmct_config(lmct_config_path);
    set_log_level(lmct_conf.log_lvl);

    if (config->cli.mode == LOAD_IP_MODE) {
        LOG(INFO, "%s: LOAD_IP mode (no zone rewrite)", __func__);
    } else if (config->cli.mode == LOAD_ZONE_MODE) {
        LOG(INFO, "%s: LOAD_ZONE mode, %d src-to-dst zone map entries",
            __func__, config->cli.num_entries);
    }

    dbus_address = getenv("DBUS_SYSTEM_BUS_ADDRESS");
    LOG(INFO, "%s: Starting in mode %s", __func__,
        convert_op_mode_to_string(config->cli.mode));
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

    ret = start_dbus_server(&dbus_server_args, config, &stop_flag);
    if (ret != 0) {
        rc = ret;
        goto cleanup;
    }
    dbus_started = true;
    switch (config->cli.mode) {
    case SAVE_IP_MODE:
        save_config = config->save_config;
        config->save_config = NULL;
        if (start_in_save_ip_mode(save_config, &stop_flag) != 0) {
            rc = EAGAIN;
        }
        break;
    case SAVE_ZONE_MODE:
        save_config = config->save_config;
        config->save_config = NULL;
        if (start_in_save_zone_mode(save_config, &stop_flag) != 0) {
            rc = EAGAIN;
        }
        break;
    default:
        break;
    }


cleanup:
    if (rc != 0) {
        return rc;
    }

    stop_flag = true;

    if (dbus_started) {
        pthread_join(dbus_server_args.tid, NULL);
    }
    if (save_config != NULL) {
        destroy_save_mode_config(save_config);
    }
    if (dbus_server_args.load_config != NULL) {
        destroy_load_mode_config(dbus_server_args.load_config);
    }
    if (conn_store != NULL) {
        conntrack_store_destroy(conn_store);
        conn_store = NULL;
    }
    if (log_open) {
        close_log();
    }
    dmain_config_destroy(config);

    return rc;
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
    struct dmain_config dmain_config = {0};

    // Perform prechecks on the arguments
    check_args(argc, (const char *const *)argv, &dmain_config.cli);
    if (dmain_config_build(argc, (const char *const *)argv,
                           &dmain_config) != 0) {
        dmain_config_destroy(&dmain_config);
        errx(EXIT_FAILURE, "Failed to build daemon configuration");
    }
    current_op_mode = dmain_config.cli.mode;

    // Fork child
    child_pid = fork();
    if (child_pid < 0) {
        dmain_config_destroy(&dmain_config);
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
            ret = dmain(&dmain_config);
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
        dmain_config_destroy(&dmain_config);
    }
    return EXIT_SUCCESS;
}
