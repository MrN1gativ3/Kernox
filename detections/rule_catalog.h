#ifndef KERNOX_RULE_CATALOG_H
#define KERNOX_RULE_CATALOG_H

struct rule_display {
    unsigned int number;
    const char *id, *name, *cve, *operation;
};

/* Keep assigned numbers stable so saved alerts still identify the same rule. */
static const struct rule_display rule_catalog[] = {
    {1, "CVE-2026-145930", "kTLS privilege escalation", "CVE-2026-145930", NULL},
    {2, "CVE-2026-53034", "UNIX socket map update fault", "CVE-2026-53034", NULL},
    {3, "CVE-2026-74335", "BPF task lookup fault", "CVE-2026-74335", NULL},
    {4, "CVE-2026-98941", "ext4 I/O completion fault", "CVE-2026-98941", NULL},
    {5, "CVE-2026-99141", "ftrace graph reader fault", "CVE-2026-99141", NULL},
    {6, "CVE-2026-99179", "watch queue notification fault", "CVE-2026-99179", NULL},
    {7, "afalg-deny", "kernel crypto socket exposure", "CVE-2026-31431",
     "Denies new userspace AF_ALG sockets in the protected cgroup."},
    {8, "l2cap-deny", "Bluetooth L2CAP exposure", "CVE-2026-99239",
     "Denies local L2CAP socket creation, bind, and connect operations. Radio-side traffic is outside this scope."},
    {9, "libvirt-ro-deny", "libvirt read-only socket exposure", "CVE-2026-15268",
     "Denies new connections to standard libvirt read-only Unix sockets in the protected cgroup."},
    {10, "pppoe-deny", "PPPoE socket exposure", "CVE-2026-68121",
     "Denies new PPPoE socket creation and connections. Existing sessions remain outside this control."},
    {11, "tcp-filter-deny", "TCP socket filter exposure", "CVE-2026-53236",
     "Denies classic filter attachment to TCP sockets. Ordinary TCP traffic remains available."},
    {12, "tun-deny", "TUN/TAP device exposure", "CVE-2026-81000",
     "Denies TUN/TAP creation, opens, and queue attachment. Existing attached descriptors remain outside this control."},
};

#endif
