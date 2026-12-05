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

#define MIN_ACCEPTABLE_VALUE_FOR_MODE         1 // valid op-mode IDs start at 1 (1..4 enforced by check_mode())
#define MIN_ACCEPTABLE_VALUE_FOR_NUM_ENTRIES  1 // min num of entries required for zones mode
#define MIN_ACCEPTABLE_VALUE_FOR_NUM_IPS      0 // min num of IP addresses required for IP mode

/**
 * Mode of operation. Chosen explicitly on the CLI (argv[1]).
 * 1/2 keep the old IP paths. 3/4 are the zone paths.
 */
enum op_mode {
    LOAD_IP_MODE = 1,   /* Destination: program CT entries (IP path) */
    SAVE_IP_MODE = 2,   /* Source: capture CT entries by IP */
    LOAD_ZONE_MODE = 3, /* Destination: program CT entries with zone remap */
    SAVE_ZONE_MODE = 4  /* Source: capture CT entries by CT zone */
};

extern enum op_mode current_op_mode;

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
 * LOAD-mode runtime config bundle similar to save_mode_config.
 *   LOAD_IP_MODE:   src_dst_zone_map is NULL.
 *   LOAD_ZONE_MODE: src_dst_zone_map is map of old_ct_zone to new_ct_zone.
 */
struct load_mode_config {
    enum op_mode mode;
    GHashTable *src_dst_zone_map;
};

const char *
convert_op_mode_to_string(enum op_mode);

GHashTable *
create_hashtable_from_ip_list(const char *const [], int);

bool
is_valid_uuid_string(const char *);

bool
parse_ct_zone(const char *, uint16_t *);

void
ensure_cli_arg_is_int_at_least(const char *, int *, const char *, int);

GHashTable *
create_hashtable_from_zone_list(const char *const [], int);

GHashTable *
create_hashtable_from_port_zone_pairs(const char *[], int);

struct save_mode_config *
create_save_mode_config_for_ip_mode(GHashTable *);

struct save_mode_config *
create_save_mode_config_for_port_zone_mode(GHashTable *);

void
destroy_save_mode_config(struct save_mode_config *);

struct load_mode_config *
create_load_mode_config_for_ip_mode(void);

struct load_mode_config *
create_load_mode_config_for_port_zone_mode(GHashTable *);

void
destroy_load_mode_config(struct load_mode_config *);

#endif /* COMMON_H */
