/**
 * Copyright (c) 2021, Nutanix, Inc.
 *
 * Author(s): abhishek.gangwar@nutanix.com
 *
 * Conntrack-Migrator v.1.0 is dual licensed under the BSD 3 Clause License or
 * the GNU General Public License version 2.
 */

/**
 * Declarations for command-line validation and daemon configuration setup.
 */

#ifndef CLI_H
#define CLI_H

#include <glib.h>

#include "common.h"

/**
 * Parsed command-line arguments besides the global mode.
 *
 * The structure is populated by check_args() before daemonization.
 * Mode is written to the global `mode` by check_args().
 */
struct cli_mode_config {
    int num_entries;
    /* LOAD_ZONE only: old_zone -> new_zone. NULL otherwise. */
    GHashTable *src_dst_zone_map;
};

/**
 * Runtime configuration handed from main() to dmain().
 *
 * cli_mode_config holds validated list/map values. The save and load
 * pointers own the mode-specific runtime objects after construction.
 */
struct dmain_config {
    struct cli_mode_config cli;
    const char *helper_id;
    struct save_mode_config *save_config;
    struct load_mode_config *load_config;
};

void
check_args(int, const char *const [], struct cli_mode_config *);

int
dmain_config_build(int, const char *const [], struct dmain_config *);

void
dmain_config_destroy(struct dmain_config *);

#endif /* CLI_H */
