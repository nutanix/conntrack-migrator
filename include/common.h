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
 * implemented in common.c
 */

#ifndef COMMON_H
#define COMMON_H

#include <stdbool.h>
#include <stdint.h>

#include <glib.h>

/**
 * Per-argument minimum values for ensure_cli_arg_is_int_at_least.
 *
 * Each constant names the CLI argument whose lower bound it enforces,
 * so the call site reads as a domain-level statement instead of a
 * magic number:
 *
 *   ensure_cli_arg_is_int_at_least(argv[MODE_ARG_INDEX], &mode, "mode",
 *                                  MIN_ACCEPTABLE_VALUE_FOR_MODE);
 *
 * Rationale for the values:
 *   - mode:        valid op-mode IDs start at 1 (1..4 enforced by
 *                  check_mode()).
 *   - num_entries: a zones/targets list of zero entries is not
 *                  meaningful, so callers require at least one.
 *   - num_ips:     zero is legitimate — it means "VM has no IPv4
 *                  NICs" (SAVE_IP early-exits in that case).
 */
#define MIN_ACCEPTABLE_VALUE_FOR_MODE         1
#define MIN_ACCEPTABLE_VALUE_FOR_NUM_ENTRIES  1
#define MIN_ACCEPTABLE_VALUE_FOR_NUM_IPS      0

/**
 * Mode of operation. Chosen explicitly on the CLI (argv[1]).
 * 1/2 keep the old IP paths. 3/4 are the zone paths.
 *
 * Defined here (not dbus_server.h) so save/load/delete configs in this
 * header can use it without a circular include.
 */
enum op_mode {
    LOAD_IP_MODE = 1,   /* Destination: program CT entries (IP path) */
    SAVE_IP_MODE = 2,   /* Source: capture CT entries by IP */
    LOAD_ZONE_MODE = 3, /* Destination: program CT entries with zone remap */
    SAVE_ZONE_MODE = 4  /* Source: capture CT entries by CT zone */
};

bool is_save_mode(enum op_mode mode);
bool is_load_mode(enum op_mode mode);

/**
 * Runtime configuration for capturing source flows.
 *
 * A migration tracks flows by IP addresses or by zones, never both,
 * so the two hashtables share a union.
 *
 * @mode selects the active table:
 *   SAVE_IP_MODE:   ips_to_migrate
 *   SAVE_ZONE_MODE: zones_to_migrate
 *
 * destroy_save_mode_config() uses @mode to free the active table.
 */
struct save_mode_config {
    enum op_mode mode;
    union {
        GHashTable *ips_to_migrate;     /* mode == SAVE_IP_MODE   */
        GHashTable *zones_to_migrate;   /* mode == SAVE_ZONE_MODE */
    };
};

/**
 * LOAD-mode runtime config bundle. Tagged by CLI mode:
 *   LOAD_IP_MODE:   src_dst_zone_map is NULL; pass-through.
 *   LOAD_ZONE_MODE: src_dst_zone_map is uint16->uint16 map, keyed by
 *                   old_ct_zone (source side), value is the new_ct_zone
 *                   (destination side) to write before programming each
 *                   CT entry.
 * Owned by load_mode_config and freed by destroy_load_mode_config.
 */
struct load_mode_config {
    enum op_mode mode;
    GHashTable *src_dst_zone_map;
};

/**
 * Log name for an op_mode value.
 *
 * @mode CLI / runtime mode tag.
 */
const char *
convert_op_mode_to_string(enum op_mode);

/**
 * Builds a hashtable of IPv4 addresses from decimal strings.
 *
 * IPv6 strings are skipped. Returns NULL if any string is not an IP address.
 * The caller owns the table.
 *
 * @ip_list  address strings.
 * @num_ips  number of elements in @ip_list.
 */
GHashTable *
create_hashtable_from_ip_list(const char *const [], int);

/**
 * Checks a port-prefixed UUID of the form port_<8-4-4-4-12>.
 *
 * @s candidate string. NULL returns false.
 */
bool
is_valid_uuid_string(const char *);

/**
 * Parses a decimal CT zone in the range 0..65535.
 *
 * Rejects whitespace, a leading sign, and trailing junk.
 * @out is written only on success.
 *
 * @s    decimal string.
 * @out  parsed zone.
 */
bool
parse_ct_zone(const char *, uint16_t *);

/**
 * Parse a CLI argument as an int >= @min_value.
 * - An empty string or trailing junk calls errx().
 * - Call only from check_args(), before fork.
 *
 * @arg_value  raw argv string.
 * @out_value  parsed int. Untouched on failure.
 * @arg_name   name used in the error.
 * @min_value  lowest accepted value, inclusive.
 */
void
ensure_cli_arg_is_int_at_least(const char *, int *, const char *, int);

/**
 * Builds a hashtable of CT zones from decimal strings.
 *
 * Returns NULL if any string is not a uint16 zone. The caller owns the table.
 *
 * @zones      decimal zone strings.
 * @n_entries  number of elements in @zones.
 */
GHashTable *
create_hashtable_from_zone_list(const char *const [], int);

/**
 * Parses the flat D-Bus Clear payload into a zone hashtable.
 *
 * The payload is a flat list of pairs:
 *   [port_uuid_1, zone_1, port_uuid_2, zone_2, ...]
 *
 * OVN has a 1:1 port-to-zone mapping, so only the zone is kept.
 * The port UUID is checked and then discarded.
 *
 * @port_zone_strv  alternating port UUID and decimal zone.
 * @num_entries     length of @port_zone_strv. Must be even.
 *                  An odd length returns NULL.
 */
GHashTable *
create_hashtable_from_port_zone_pairs(const char *[], int);

/**
 * Wraps an IP hashtable in a SAVE-mode config. Takes ownership of the table.
 *
 * @ips_to_migrate non-NULL IP hashtable.
 */
struct save_mode_config *
create_save_mode_config_for_ip_mode(GHashTable *);

/**
 * Wraps a zone hashtable in a SAVE-mode config. Takes ownership of the table.
 *
 * @zones non-NULL zone hashtable.
 */
struct save_mode_config *
create_save_mode_config_for_port_zone_mode(GHashTable *);

/**
 * Frees a SAVE-mode config and the hashtable it owns.
 *
 * @save_config bundle to free. NULL is ignored.
 */
void
destroy_save_mode_config(struct save_mode_config *);

/**
 * Allocates a LOAD config for IP mode. No zone rewrite.
 */
struct load_mode_config *
create_load_mode_config_for_ip_mode(void);

/**
 * Wraps an old-zone to new-zone map in a LOAD config. Takes ownership.
 *
 * @src_dst_zone_map non-NULL map built by validate_load_zone_entries().
 */
struct load_mode_config *
create_load_mode_config_for_port_zone_mode(GHashTable *);

/**
 * Frees a LOAD config and its zone map.
 *
 * @load_config bundle to free. NULL is ignored.
 */
void
destroy_load_mode_config(struct load_mode_config *);

#endif /* COMMON_H */
