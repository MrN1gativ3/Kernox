#include "dashboard_model.h"

int main(void)
{
    g_assert_cmpint(dashboard_prevention_state("LoadState=loaded\nActiveState=active\n"),
                    ==, PREVENTION_ATTACHED);
    g_assert_cmpint(dashboard_prevention_state("ActiveState=activating\nLoadState=loaded\n"),
                    ==, PREVENTION_CHANGING);
    g_assert_cmpint(dashboard_prevention_state("LoadState=loaded\nActiveState=inactive\n"),
                    ==, PREVENTION_OFF);
    g_assert_cmpint(dashboard_prevention_state("LoadState=not-found\nActiveState=inactive\n"),
                    ==, PREVENTION_NOT_INSTALLED);
    g_assert_cmpint(dashboard_prevention_state("LoadState=loaded\nActiveState=failed\n"),
                    ==, PREVENTION_FAILED);
    g_assert_cmpint(dashboard_prevention_state("ActiveState=active\n"),
                    ==, PREVENTION_UNKNOWN);
    const char *header = "kernox-alerts-v1\t100\t1000\ncoverage\t1\t0\t0\t0\t0\n";
    struct dashboard_snapshot snapshot;
    g_assert_true(dashboard_parse_snapshot(header, &snapshot));
    g_assert_cmpuint(snapshot.alert_count, ==, 0);
    g_assert_true(snapshot.monitored);
    g_assert_cmpint(dashboard_alert_view(&snapshot, FALSE, FALSE), ==, DASHBOARD_WAITING);
    g_assert_cmpint(dashboard_alert_view(&snapshot, TRUE, FALSE), ==, DASHBOARD_DISCONNECTED);
    g_assert_cmpint(dashboard_alert_view(&snapshot, TRUE, TRUE), ==, DASHBOARD_QUIET);
    snapshot.monitored = FALSE;
    g_assert_cmpint(dashboard_alert_view(&snapshot, TRUE, TRUE), ==, DASHBOARD_NO_COVERAGE);

    g_autofree char *alert = g_strconcat(header,
        "alert\t1\tCVE-2026-145930\t2\t900\t1797590000000\t72\t73\t1000\t0\t500\n", NULL);
    g_assert_true(dashboard_parse_snapshot(alert, &snapshot));
    g_assert_cmpuint(snapshot.alert_count, ==, 1);
    g_assert_cmpint(dashboard_alert_view(&snapshot, TRUE, FALSE), ==, DASHBOARD_HISTORY);
    g_assert_cmpstr(snapshot.alerts[0].id, ==, "CVE-2026-145930");
    g_assert_cmpuint(snapshot.alerts[0].version, ==, 2);
    g_assert_cmpuint(snapshot.alerts[0].old_euid, ==, 1000);
    g_assert_cmpuint(snapshot.alerts[0].new_euid, ==, 0);
    g_assert_cmpuint(snapshot.alerts[0].received_ms, ==, G_GUINT64_CONSTANT(1797590000000));

    g_autofree char *telemetry = g_strconcat(header, "event\tsetup\n", NULL);
    g_assert_false(dashboard_parse_snapshot(telemetry, &snapshot));
    g_assert_cmpuint(snapshot.alert_count, ==, 1);
    g_assert_false(dashboard_parse_snapshot("kernox-alerts-v1\t100\t1000\n", &snapshot));
    g_autofree char *web = g_strconcat(header,
        "web-alert\t1\tweb-shell\t1\t900\t1797590000000\t23\t23\t33\t21\t1\t3\n", NULL);
    g_assert_true(dashboard_parse_snapshot(web, &snapshot));
    g_assert_true(snapshot.alerts[0].web_shell);
    g_assert_cmpuint(snapshot.alerts[0].ppid, ==, 21);
    g_autofree char *bad_web = g_strconcat(header,
        "web-alert\t1\tCVE-2026-12345\t1\t900\t1797590000000\t23\t23\t33\t21\t1\t3\n", NULL);
    g_assert_false(dashboard_parse_snapshot(bad_web, &snapshot));
    g_autofree char *generic = g_strconcat(header,
        "signed-alert\t1\tfixture-exec\t1\t900\t1797590000000\t12\t12\t1000\t1\n", NULL);
    g_assert_true(dashboard_parse_snapshot(generic, &snapshot));
    g_assert_true(snapshot.alerts[0].generic_alert);
    g_assert_cmpuint(snapshot.alerts[0].evidence, ==, 1);
    g_autofree char *described = g_strconcat(header,
        "signed-alert\t1\tfixture-exec\t2\t900\t1797590000000\t12\t12\t1000\t1"
        "\tObserved \"test\" evidence.\tPotential match worth reviewing.\n", NULL);
    g_assert_true(dashboard_parse_snapshot(described, &snapshot));
    g_assert_cmpstr(snapshot.alerts[0].text.description, ==, "Observed \"test\" evidence.");
    g_assert_cmpstr(snapshot.alerts[0].text.potential, ==, "Potential match worth reviewing.");
    g_autofree char *context = g_strconcat(header,
        "signed-alert\t1\tfixture-exec\t2\t900\t1797590000000\t12\t12\t1000\t1"
        "\tObserved fixture.\tPotential match.\tworker\tparent\t8\t3\n", NULL);
    g_assert_true(dashboard_parse_snapshot(context, &snapshot));
    g_assert_cmpstr(snapshot.alerts[0].process.task, ==, "worker");
    g_assert_cmpstr(snapshot.alerts[0].process.parent, ==, "parent");
    g_assert_cmpuint(snapshot.alerts[0].process.ppid, ==, 8);
    g_assert_cmpuint(snapshot.alerts[0].process.cpu, ==, 3);
    return 0;
}
