# Web service shell execution

The `web-shell` rule reports successful shell execution with a direct parent whose kernel task name matches PHP-FPM, Apache, or NGINX. It matches the task names `sh`, `bash`, `dash`, `zsh`, `ksh`, `ash`, and `fish`. Each alert includes the matched parent family and shell name, parent PID, executing PID and TID, UID, and monotonic timestamp. It captures no command arguments or executable paths.

Task names can be changed. Legitimate application tasks can launch shells, and wrappers, renamed processes, and deeper ancestry can evade this direct-parent match. Treat the record as behavioral evidence for review. The rule assigns no CVE and makes no enforcement decision.

Build and review the bundle on the build machine. It uses the reserved ID `web-shell`, mode `behavior`, and ABI `kernox-web-shell-v1`. Sign the generated manifest on the maintainer's signing machine after reviewing the object digest. Keep the private key there.

```sh
make package-web-shell
bundle=build/packages/web-shell-v1
gpg --local-user "$MAINTAINER_FINGERPRINT" --detach-sign \
    --output "$bundle/manifest.sig" "$bundle/manifest"
./build/kernox verify-package /path/to/alert-maintainers.gpg "$bundle"
```

Follow the [operator guide](../../README.md) to sync the verified bundle and inspect alerts. Update the daemon and dashboard together to read the new evidence records.
