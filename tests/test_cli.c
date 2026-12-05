/**
 * Copyright (c) 2021, Nutanix, Inc.
 *
 * Author(s): abhishek.gangwar@nutanix.com
 *
 * Conntrack-Migrator v.1.0 is dual licensed under the BSD 3 Clause License or
 * the GNU General Public License version 2.
 */

#include <arpa/inet.h>
#include <err.h>
#include <errno.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#include <check.h>
#include <glib.h>
#include <uuid/uuid.h>

#include "cli.h"

GHashTable *
create_hashtable_from_ip_list(const char *const ip_list[], int num_ips)
{
    GHashTable *ht;
    int i;

    if (num_ips < 0 || (num_ips > 0 && ip_list == NULL)) {
        return NULL;
    }

    ht = g_hash_table_new(g_direct_hash, g_direct_equal);
    for (i = 0; i < num_ips; i++) {
        struct in_addr ip;

        if (inet_aton(ip_list[i], &ip) == 0) {
            g_hash_table_destroy(ht);
            return NULL;
        }
        g_hash_table_insert(ht, GUINT_TO_POINTER(ip.s_addr),
                            GINT_TO_POINTER(1));
    }
    return ht;
}

bool
is_valid_uuid_string(const char *value)
{
    uuid_t parsed;
    const char prefix[] = "port_";

    if (value == NULL || strncmp(value, prefix, sizeof(prefix) - 1) != 0) {
        return false;
    }
    return uuid_parse(value + sizeof(prefix) - 1, parsed) == 0;
}

bool
parse_ct_zone(const char *value, uint16_t *out)
{
    char *end = NULL;
    unsigned long parsed;

    if (value == NULL || out == NULL || value[0] == '\0') {
        return false;
    }

    errno = 0;
    parsed = strtoul(value, &end, 10);
    if (errno != 0 || end == value || *end != '\0' ||
        parsed > UINT16_MAX) {
        return false;
    }

    *out = (uint16_t) parsed;
    return true;
}

void
ensure_cli_arg_is_int_at_least(const char *arg_value, int *out_value,
                               const char *arg_name, int min_value)
{
    char *end = NULL;
    long parsed;

    if (arg_value == NULL || out_value == NULL || arg_name == NULL) {
        errx(EXIT_FAILURE, "Invalid integer argument");
    }

    errno = 0;
    parsed = strtol(arg_value, &end, 10);
    if (errno != 0 || end == arg_value || *end != '\0' ||
        parsed < min_value || parsed > INT_MAX) {
        errx(EXIT_FAILURE, "Invalid value for '%s'", arg_name);
    }
    *out_value = (int) parsed;
}

GHashTable *
create_hashtable_from_zone_list(const char *const zones[], int num_entries)
{
    GHashTable *ht;
    int i;

    if (num_entries < 0 || (num_entries > 0 && zones == NULL)) {
        return NULL;
    }

    ht = g_hash_table_new(g_direct_hash, g_direct_equal);
    for (i = 0; i < num_entries; i++) {
        uint16_t zone;

        if (!parse_ct_zone(zones[i], &zone)) {
            g_hash_table_destroy(ht);
            return NULL;
        }
        g_hash_table_insert(ht, GUINT_TO_POINTER((guint) zone),
                            GINT_TO_POINTER(1));
    }
    return ht;
}

struct save_mode_config *
create_save_mode_config_for_ip_mode(GHashTable *ips_to_migrate)
{
    struct save_mode_config *config;

    if (ips_to_migrate == NULL) {
        errx(EXIT_FAILURE, "NULL IP table");
    }
    config = g_malloc0(sizeof(*config));
    config->mode = SAVE_IP_MODE;
    config->ips_to_migrate = ips_to_migrate;
    return config;
}

struct save_mode_config *
create_save_mode_config_for_port_zone_mode(GHashTable *zones)
{
    struct save_mode_config *config;

    if (zones == NULL) {
        errx(EXIT_FAILURE, "NULL zone table");
    }
    config = g_malloc0(sizeof(*config));
    config->mode = SAVE_ZONE_MODE;
    config->zones_to_migrate = zones;
    return config;
}

void
destroy_save_mode_config(struct save_mode_config *config)
{
    if (config == NULL) {
        return;
    }
    if (config->mode == SAVE_IP_MODE) {
        g_hash_table_destroy(config->ips_to_migrate);
    } else if (config->mode == SAVE_ZONE_MODE) {
        g_hash_table_destroy(config->zones_to_migrate);
    }
    g_free(config);
}

struct load_mode_config *
create_load_mode_config_for_ip_mode(void)
{
    struct load_mode_config *config = g_malloc0(sizeof(*config));

    config->mode = LOAD_IP_MODE;
    return config;
}

struct load_mode_config *
create_load_mode_config_for_port_zone_mode(GHashTable *src_dst_zone_map)
{
    struct load_mode_config *config;

    if (src_dst_zone_map == NULL) {
        errx(EXIT_FAILURE, "NULL zone map");
    }
    config = g_malloc0(sizeof(*config));
    config->mode = LOAD_ZONE_MODE;
    config->src_dst_zone_map = src_dst_zone_map;
    return config;
}

void
destroy_load_mode_config(struct load_mode_config *config)
{
    if (config == NULL) {
        return;
    }
    if (config->src_dst_zone_map != NULL) {
        g_hash_table_destroy(config->src_dst_zone_map);
    }
    g_free(config);
}

static const char valid_uuid[] = "port_550e8400-e29b-41d4-a716-446655440000";
static const char second_valid_uuid[] =
    "port_550e8400-e29b-41d4-a716-446655440001";

static void
set_test_dbus_address(void)
{
    g_setenv("DBUS_SYSTEM_BUS_ADDRESS", "unix:path=/tmp/dbus/system_bus_socket",
             TRUE);
}

static void
parse_and_build(int argc, const char *const argv[],
                struct dmain_config *config)
{
    set_test_dbus_address();
    check_args(argc, argv, &config->cli);
    ck_assert_int_eq(dmain_config_build(argc, argv, config), 0);
}

static void
assert_invalid_args(int argc, const char *const argv[], bool build_config)
{
    pid_t pid;
    int status;

    set_test_dbus_address();
    pid = fork();
    ck_assert(pid >= 0);
    if (pid == 0) {
        struct dmain_config config = {0};

        check_args(argc, argv, &config.cli);
        if (build_config &&
            dmain_config_build(argc, argv, &config) == 0) {
            dmain_config_destroy(&config);
            _exit(EXIT_SUCCESS);
        }
        _exit(EXIT_FAILURE);
    }

    ck_assert(waitpid(pid, &status, 0) == pid);
    ck_assert(WIFEXITED(status));
    ck_assert_int_ne(WEXITSTATUS(status), EXIT_SUCCESS);
}

START_TEST(test_load_ip_config)
{
    const char *argv[] = {
        "conntrack_migrator", "1", "helper-load-ip", NULL
    };
    struct dmain_config config = {0};

    parse_and_build(3, argv, &config);

    ck_assert_int_eq(config.cli.mode, LOAD_IP_MODE);
    ck_assert_int_eq(config.cli.num_entries, 0);
    ck_assert_str_eq(config.helper_id, "helper-load-ip");
    ck_assert(config.load_config != NULL);
    ck_assert_int_eq(config.load_config->mode, LOAD_IP_MODE);
    ck_assert(config.load_config->src_dst_zone_map == NULL);

    dmain_config_destroy(&config);
    ck_assert(config.load_config == NULL);
}
END_TEST

START_TEST(test_save_ip_config_empty)
{
    const char *argv[] = {
        "conntrack_migrator", "2", "helper-save-ip", NULL
    };
    struct dmain_config config = {0};

    parse_and_build(3, argv, &config);

    ck_assert_int_eq(config.cli.mode, SAVE_IP_MODE);
    ck_assert_int_eq(config.cli.num_entries, 0);
    ck_assert(config.save_config != NULL);
    ck_assert(config.save_config->ips_to_migrate != NULL);
    ck_assert_int_eq(g_hash_table_size(config.save_config->ips_to_migrate), 0);

    dmain_config_destroy(&config);
}
END_TEST

START_TEST(test_save_ip_config)
{
    const char *argv[] = {
        "conntrack_migrator", "2", "helper-save-ip", "2",
        "1.1.1.1", "2.2.2.2", NULL
    };
    struct dmain_config config = {0};
    struct in_addr first_ip;
    struct in_addr second_ip;

    parse_and_build(6, argv, &config);

    inet_aton("1.1.1.1", &first_ip);
    inet_aton("2.2.2.2", &second_ip);
    ck_assert_int_eq(g_hash_table_size(config.save_config->ips_to_migrate), 2);
    ck_assert(g_hash_table_contains(config.save_config->ips_to_migrate,
                                    GUINT_TO_POINTER(first_ip.s_addr)));
    ck_assert(g_hash_table_contains(config.save_config->ips_to_migrate,
                                    GUINT_TO_POINTER(second_ip.s_addr)));

    dmain_config_destroy(&config);
}
END_TEST

START_TEST(test_save_zone_config)
{
    const char *argv[] = {
        "conntrack_migrator", "4", "helper-save-zone", "2",
        valid_uuid, "10", second_valid_uuid, "20", NULL
    };
    struct dmain_config config = {0};

    parse_and_build(8, argv, &config);

    ck_assert_int_eq(config.cli.mode, SAVE_ZONE_MODE);
    ck_assert_int_eq(config.cli.num_entries, 2);
    ck_assert(config.save_config != NULL);
    ck_assert_int_eq(config.save_config->mode, SAVE_ZONE_MODE);
    ck_assert(g_hash_table_contains(config.save_config->zones_to_migrate,
                                    GUINT_TO_POINTER(10)));
    ck_assert(g_hash_table_contains(config.save_config->zones_to_migrate,
                                    GUINT_TO_POINTER(20)));
    ck_assert_int_eq(g_hash_table_size(config.save_config->zones_to_migrate), 2);

    dmain_config_destroy(&config);
}
END_TEST

START_TEST(test_load_zone_config)
{
    const char *argv[] = {
        "conntrack_migrator", "3", "helper-load-zone", "2",
        valid_uuid, "10", "20",
        second_valid_uuid, "30", "40", NULL
    };
    struct dmain_config config = {0};
    gpointer mapped_zone;

    parse_and_build(10, argv, &config);

    ck_assert_int_eq(config.cli.mode, LOAD_ZONE_MODE);
    ck_assert_int_eq(config.cli.num_entries, 2);
    ck_assert(config.load_config != NULL);
    ck_assert(config.load_config->src_dst_zone_map != NULL);
    ck_assert(config.cli.src_dst_zone_map == NULL);
    mapped_zone = g_hash_table_lookup(config.load_config->src_dst_zone_map,
                                       GUINT_TO_POINTER(10));
    ck_assert_int_eq(GPOINTER_TO_UINT(mapped_zone), 20);

    dmain_config_destroy(&config);
}
END_TEST

START_TEST(test_invalid_cli_inputs)
{
    const char *missing_mode[] = {"conntrack_migrator", "1", NULL};
    const char *invalid_mode[] = {"conntrack_migrator", "9", "helper", NULL};
    const char *wrong_shape[] = {
        "conntrack_migrator", "4", "helper", "1", valid_uuid, NULL
    };
    const char *invalid_ip[] = {
        "conntrack_migrator", "2", "helper", "1", "not-an-ip", NULL
    };
    const char *invalid_uuid[] = {
        "conntrack_migrator", "4", "helper", "1", "not-a-uuid", "10", NULL
    };
    const char *duplicate_uuid[] = {
        "conntrack_migrator", "4", "helper", "2",
        valid_uuid, "10", valid_uuid, "20", NULL
    };
    const char *invalid_zone[] = {
        "conntrack_migrator", "4", "helper", "1", valid_uuid, "65536", NULL
    };

    assert_invalid_args(2, missing_mode, false);
    assert_invalid_args(3, invalid_mode, false);
    assert_invalid_args(5, wrong_shape, false);
    assert_invalid_args(5, invalid_ip, true);
    assert_invalid_args(6, invalid_uuid, false);
    assert_invalid_args(8, duplicate_uuid, false);
    assert_invalid_args(6, invalid_zone, false);
}
END_TEST

START_TEST(test_destroy_cli_config)
{
    struct dmain_config config = {0};

    config.cli.src_dst_zone_map =
        g_hash_table_new(g_direct_hash, g_direct_equal);
    dmain_config_destroy(&config);
    ck_assert(config.cli.src_dst_zone_map == NULL);
    ck_assert(config.helper_id == NULL);
    dmain_config_destroy(NULL);
}
END_TEST

Suite *
cli_suite(void)
{
    Suite *suite = suite_create("CLI");
    TCase *test_case = tcase_create("Core");

    tcase_add_test(test_case, test_load_ip_config);
    tcase_add_test(test_case, test_save_ip_config_empty);
    tcase_add_test(test_case, test_save_ip_config);
    tcase_add_test(test_case, test_save_zone_config);
    tcase_add_test(test_case, test_load_zone_config);
    tcase_add_test(test_case, test_invalid_cli_inputs);
    tcase_add_test(test_case, test_destroy_cli_config);
    suite_add_tcase(suite, test_case);

    return suite;
}

int
main(void)
{
    int failed;
    SRunner *runner = srunner_create(cli_suite());

    srunner_run_all(runner, CK_NORMAL);
    failed = srunner_ntests_failed(runner);
    srunner_free(runner);
    return failed == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
