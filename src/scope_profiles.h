#ifndef KERNOX_SCOPE_PROFILES_H
#define KERNOX_SCOPE_PROFILES_H

/* Each signed profile binds a specific LSM hook set. */
#define KERNOX_SCOPED_PROFILES(X) \
    X("tcp-filter-deny", "lsm/socket_setsockopt", NULL, NULL, NULL) \
    X("libvirt-ro-deny", "lsm/unix_stream_connect", NULL, NULL, NULL) \
    X("tun-deny", "lsm/tun_dev_create", "lsm/tun_dev_open", "lsm/tun_dev_attach", "lsm/tun_dev_attach_queue") \
    X("pppoe-deny", "lsm/socket_create", "lsm/socket_connect", NULL, NULL) \
    X("l2cap-deny", "lsm/socket_create", "lsm/socket_connect", "lsm/socket_bind", NULL)

#endif
