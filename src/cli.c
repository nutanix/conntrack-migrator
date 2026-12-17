/**
 * Copyright (c) 2021, Nutanix, Inc.
 *
 * Author(s): abhishek.gangwar@nutanix.com
 *
 * Conntrack-Migrator v.1.0 is dual licensed under the BSD 3 Clause License or
 * the GNU General Public License version 2.
 */

#define _GNU_SOURCE

#include <err.h>
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <glib.h>

#include "cli.h"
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
    const char *const *ips = num_ips == 0
        ? NULL
        : argv + IP_ADDR_LIST_ARG_INDEX;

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
 *   @n_entries declared entry count. May be 0.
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

    if (n_entries < 0) {
        LOG(ERROR, "%s: negative n_entries (%d)", __func__, n_entries);
        return NULL;
    }

    if (n_entries == 0) {
        return create_hashtable_from_zone_list(NULL, 0);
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
 * Checks mode is one of 1,2,3,4.
 */
static void
check_mode(int parsed_mode)
{
    if (parsed_mode != LOAD_IP_MODE && parsed_mode != SAVE_IP_MODE &&
        parsed_mode != LOAD_ZONE_MODE && parsed_mode != SAVE_ZONE_MODE) {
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
    return load_config;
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

    if (argc < ENTRIES_LIST_START_ARG_INDEX) {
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

    if (argc == HELPER_ID_ARG_INDEX + 1) {
        *out_n_entries = 0;
        return;
    }

    if (argc < ENTRIES_LIST_START_ARG_INDEX) {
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

    if (argc == HELPER_ID_ARG_INDEX + 1) {
        *out_src_dst_zone_map = validate_load_zone_entries(0, argv);
        *out_n_entries = 0;
        return;
    }

    if (argc < ENTRIES_LIST_START_ARG_INDEX) {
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
 * On success populates @out with the validated mode and mode-specific fields.
 * On any failure errx() exits the process.
 *
 * Args:
 *   @argc num of arguments.
 *   @argv array of CLI arguments.
 *   @out  output struct populated with the parse result. Must be non-NULL.
 */
void
check_args(int argc, const char *const argv[], struct cli_mode_config *out)
{
    int parsed_mode;

    if (argv == NULL || out == NULL) {
        errx(EXIT_FAILURE,
             "%s: argv=%p out=%p (both must be non-NULL)",
             __func__, (void *)argv, (void *)out);
    }

    if (argc < 3) {
        err_usage();
    }

    check_dbus_address_env();

    ensure_cli_arg_is_int_at_least(argv[MODE_ARG_INDEX], &parsed_mode, "mode",
                                   MIN_ACCEPTABLE_VALUE_FOR_MODE);
    check_mode(parsed_mode);
    out->mode = (enum op_mode) parsed_mode;
    out->num_entries = 0;
    out->src_dst_zone_map = NULL;

    switch (out->mode) {
    case LOAD_IP_MODE:
        check_load_ip_cli_args(argc, &out->num_entries);
        break;
    case SAVE_IP_MODE:
        check_save_ip_cli_args(argc, argv, &out->num_entries);
        break;
    case LOAD_ZONE_MODE:
        check_load_zone_cli_args(argc, argv, &out->num_entries,
                             &out->src_dst_zone_map);
        break;
    case SAVE_ZONE_MODE:
        check_save_zone_cli_args(argc, argv, &out->num_entries);
        break;
    }
}


int
dmain_config_build(int argc, const char *const argv[],
                   struct dmain_config *config)
{
    if (argv == NULL || config == NULL || argc <= HELPER_ID_ARG_INDEX) {
        return EINVAL;
    }

    config->helper_id = argv[HELPER_ID_ARG_INDEX];

    switch (config->cli.mode) {
    case LOAD_IP_MODE:
        config->load_config = build_load_ip_config();
        break;
    case LOAD_ZONE_MODE:
        config->load_config = build_load_zone_config(&config->cli);
        if (config->load_config != NULL) {
            config->cli.src_dst_zone_map = NULL;
        }
        break;
    case SAVE_IP_MODE:
        config->save_config = build_save_ip_config(argv, &config->cli);
        break;
    case SAVE_ZONE_MODE:
        config->save_config = build_save_zone_config(argv, &config->cli);
        break;
    default:
        return EINVAL;
    }

    if ((config->cli.mode == LOAD_IP_MODE ||
         config->cli.mode == LOAD_ZONE_MODE) &&
        config->load_config == NULL) {
        dmain_config_destroy(config);
        return EINVAL;
    }
    if ((config->cli.mode == SAVE_IP_MODE ||
         config->cli.mode == SAVE_ZONE_MODE) &&
        config->save_config == NULL) {
        dmain_config_destroy(config);
        return EINVAL;
    }

    return 0;
}

void
dmain_config_destroy(struct dmain_config *config)
{
    if (config == NULL) {
        return;
    }

    if (config->save_config != NULL) {
        destroy_save_mode_config(config->save_config);
        config->save_config = NULL;
    }
    if (config->load_config != NULL) {
        destroy_load_mode_config(config->load_config);
        config->load_config = NULL;
    }
    if (config->cli.src_dst_zone_map != NULL) {
        g_hash_table_destroy(config->cli.src_dst_zone_map);
        config->cli.src_dst_zone_map = NULL;
    }
    config->helper_id = NULL;
}
