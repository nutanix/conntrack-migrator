/**
 * Copyright (c) 2021, Nutanix, Inc.
 *
 * Author(s): priyankar.jain@nutanix.com
 *
 * Conntrack-Migrator v.1.0 is dual licensed under the BSD 3 Clause License or
 * the GNU General Public License version 2.
 */

/**
 * Provides the implementation for the functions that interfaces
 *   with the data_template struct.
 */

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <glib.h>

#include "conntrack_entry.h"
#include "data_template.h"

/**
 * Allocate a data_template for @mode.
 * - SAVE_IP_MODE uses CT_ATTR_V1_NUM_BITS (v1.0 / IP-mode schema).
 * - SAVE_ZONE_MODE uses CT_ATTR_MAX.
 * - Allocation failure exits the process.
 *
 * Args:
 *   @mode SAVE mode (SAVE_IP_MODE or SAVE_ZONE_MODE).
 *
 * Returns:
 *   New template. Caller frees it with data_template_destroy().
 */
struct data_template *
data_template_new(enum op_mode mode)
{
    struct data_template *data_tmpl;
    int i;
    uint8_t num_bits;

    num_bits = (mode == SAVE_IP_MODE) ? CT_ATTR_V1_NUM_BITS
                                      : CT_ATTR_MAX;

    data_tmpl = g_malloc0(sizeof(struct data_template));
    data_tmpl->num_bits = num_bits;
    data_tmpl->payload_size = num_bits * UINT8_T_SIZE;
    data_tmpl->payload = g_malloc0(sizeof(uint8_t) * num_bits);

    for (i = CT_ATTR_MIN; i < num_bits; i++) {
        data_tmpl->payload[i] = ct_entry_attr_to_size[i];
    }

    return data_tmpl;
}

/**
 * Releases the data_template struct.
 *
 * Args:
 *   @data_tmpl pointer to the data_template to be destroyed.
 */
void
data_template_destroy(struct data_template *data_tmpl)
{
    if (data_tmpl == NULL) {
        return;
    }
    if (data_tmpl->payload != NULL) {
        g_free(data_tmpl->payload);
    }
    g_free(data_tmpl);
}
