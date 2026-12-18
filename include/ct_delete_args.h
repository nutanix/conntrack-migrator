/**
 * Copyright (c) 2021, Nutanix, Inc.
 *
 * Author(s): priyankar.jain@nutanix.com
 *
 * Conntrack-Migrator v.1.0 is dual licensed under the BSD 3 Clause License or
 * the GNU General Public License version 2.
 */

/**
 * Provides the declarations of functions and structs
 * implemented in ct_delete_args.c
 */

#ifndef CT_DELETE_H
#define CT_DELETE_H

#include <pthread.h>

#include "common.h"

/**
 * Represents the arguments passed to the thread responsible for cleaning up
 * IP-selected conntrack entries on the source hypervisor after migration.
 * Zone-selected entries are cleaned up by OVN when the zone is released.
 */
struct ct_delete_args {
    pthread_t tid;                   // Represents the thread ID

    /* IP addresses migrated from this host. */
    GHashTable *ips_migrated;
    /* IP addresses currently on this host. */
    GHashTable *ips_on_host;

    bool clear_called;         // Flag to indicate if clear DBUS IPC is invoked
    pthread_mutex_t mutex;            // mutex for the condition var
    pthread_cond_t clear_called_cond; // Condition to wait until the clear IPC is called
};

/**
 * ct_del_args is made global since it is accessed from multiple threads.
 **/
extern struct ct_delete_args ct_del_args;

#endif /* CT_DELETE_ARGS_H */
