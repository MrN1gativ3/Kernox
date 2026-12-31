.PHONY: enforcement-signing-test

build/kernox-ktls-guard: src/prevention_guard.c src/prevention_policy.h src/package.c src/package.h src/scope_profiles.h src/prevention_allowlist.h | build
	$(CC) $(CPPFLAGS) $(CFLAGS) $(WARNINGS) -Isrc $(shell $(PKG_CONFIG) --cflags libbpf libcrypto libsystemd) \
		$< src/package.c $(LDFLAGS) $(shell $(PKG_CONFIG) --libs libbpf libcrypto libsystemd) -o $@

build/ktls-vm-client: tests/ktls_vm_client.c | build
	$(CC) $(CPPFLAGS) $(CFLAGS) $(WARNINGS) $(shell $(PKG_CONFIG) --cflags openssl) \
		$< $(LDFLAGS) $(shell $(PKG_CONFIG) --libs openssl) -o $@

build/ktls-vm-tcp: tests/ktls_vm_tcp.c | build
	$(CC) $(CPPFLAGS) $(CFLAGS) $(WARNINGS) $< $(LDFLAGS) -o $@

enforcement-signing-test: all scoped-prevention build/afalg_deny.bpf.o build/alert-fixture.bpf.o
	sh tests/daemon.sh ./build/kernox build/ktls.bpf.o signing ./build/kernox-ktls-guard build/afalg_deny.bpf.o
