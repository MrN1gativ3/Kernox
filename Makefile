CC ?= cc
CLANG ?= clang
PKG_CONFIG ?= pkg-config
CFLAGS ?= -O2 -g
WARNINGS = -Wall -Wextra -Werror
DETECTION = detections/CVE-2026-145930
# Clang's BPF target does not infer the host multiarch directory for UAPI headers.
BPF_REPRO_FLAGS = -fdebug-prefix-map="$(CURDIR)=." -fmacro-prefix-map="$(CURDIR)=."
BPF_INCLUDES = -idirafter /usr/include/$(shell $(CC) -dumpmachine)

.PHONY: all test clean
.DELETE_ON_ERROR:

all: build/kernox build/ktls.bpf.o build/kernox-network

build:
	mkdir -p $@

build/ktls.bpf.o: $(DETECTION)/ktls.bpf.c $(DETECTION)/ktls.h src/process_context.h src/process_context.bpf.h | build
	$(CLANG) -target bpf -O2 -g $(WARNINGS) $(BPF_INCLUDES) $(BPF_REPRO_FLAGS) -Isrc -c $< -o $@

build/network.bpf.o: src/network.bpf.c src/network_headers.h | build
	$(CLANG) -target bpf -O2 -g $(WARNINGS) $(BPF_INCLUDES) $(BPF_REPRO_FLAGS) -c $< -o $@

build/network_object.h: build/network.bpf.o
	python3 -c 'import sys; print("static const unsigned char network_object[] = {", ",".join(map(str, open(sys.argv[1], "rb").read())), "};")' $< > $@

build/kernox-network: src/network.c src/network_headers.h build/network_object.h | build
	$(CC) $(CPPFLAGS) $(CFLAGS) $(WARNINGS) -Ibuild $(shell $(PKG_CONFIG) --cflags libbpf) \
		$< $(LDFLAGS) $(shell $(PKG_CONFIG) --libs libbpf) -o $@

build/network-test: tests/network_headers.c src/network_headers.h | build
	$(CC) $(CPPFLAGS) $(CFLAGS) $(WARNINGS) -Isrc $< $(LDFLAGS) -o $@

DAEMON_SOURCES = src/kernox.c src/daemon.c src/package.c $(DETECTION)/report.c
DAEMON_HEADERS = src/process_context.h src/alert_text.h src/alert_event.h src/web_shell_history.h src/daemon.h src/package.h src/scope_profiles.h src/prevention_allowlist.h src/sensor.h src/version.h $(DETECTION)/report.h $(DETECTION)/ktls.h
FAULT_IDS := $(notdir $(patsubst %/fault.h,%,$(wildcard detections/CVE-*/fault.h)))
FAULT_OBJECTS := $(addprefix build/,$(addsuffix .fault.bpf.o,$(FAULT_IDS)))
FAULT_TESTS := $(addprefix build/,$(addsuffix .fault-test,$(FAULT_IDS)))

build/kernox: $(DAEMON_SOURCES) $(DAEMON_HEADERS) src/sensor.c src/fault_signature.c src/fault_signature.h | build
	$(CC) $(CPPFLAGS) $(CFLAGS) $(WARNINGS) -I$(DETECTION) \
		$(shell $(PKG_CONFIG) --cflags libbpf libcrypto) $(DAEMON_SOURCES) src/sensor.c src/fault_signature.c $(LDFLAGS) \
		$(shell $(PKG_CONFIG) --libs libbpf libcrypto) -o $@

.PHONY: fault-signatures
fault-signatures: $(FAULT_OBJECTS)

build/fault-signature-test: tests/fault_signature.c src/fault_signature.c src/fault_signature.h | build
	$(CC) $(CPPFLAGS) $(CFLAGS) $(WARNINGS) -Isrc tests/fault_signature.c src/fault_signature.c $(LDFLAGS) -o $@

build/%.fault-test: tests/fault_signature.c detections/%/fault.h src/fault_signature.c src/fault_signature.h | build
	$(CC) $(CPPFLAGS) $(CFLAGS) $(WARNINGS) -Isrc -include detections/$*/fault.h \
		tests/fault_signature.c src/fault_signature.c $(LDFLAGS) -o $@

.PHONY: fault-signature-profile-test
fault-signature-profile-test: $(FAULT_TESTS)
	@set -e; for test in $(FAULT_TESTS); do \
		"$$test"; rule=$${test#build/}; \
		printf 'PASS %s matcher accepted the positive and rejected near misses\n' "$${rule%.fault-test}"; \
	done

build/%.fault.bpf.o: detections/fault_probe.bpf.c detections/%/fault.h src/fault_signature.h src/alert_event.h src/process_context.bpf.h src/process_context.h | build
	$(CLANG) -target bpf -O2 -g $(WARNINGS) $(BPF_INCLUDES) $(BPF_REPRO_FLAGS) -Isrc \
		-include detections/$*/fault.h -c $< -o $@

build/filter-test: tests/filter.c $(DETECTION)/ktls.h | build
	$(CC) $(CPPFLAGS) $(CFLAGS) $(WARNINGS) -I$(DETECTION) $< $(LDFLAGS) -o $@

build/loopback-test: tests/loopback_events.c $(DETECTION)/report.c $(DETECTION)/report.h $(DETECTION)/ktls.h | build
	$(CC) $(CPPFLAGS) $(CFLAGS) $(WARNINGS) -I$(DETECTION) $< $(DETECTION)/report.c $(LDFLAGS) -o $@

build/kernox-attested-test: CPPFLAGS += -DKERNOX_ATTESTATION_VERIFIER='"$(abspath tests/attestation-verifier.py)"'
build/kernox-test build/kernox-attested-test: $(DAEMON_SOURCES) $(DAEMON_HEADERS) tests/sensor_stub.c | build
	$(CC) $(CPPFLAGS) $(CFLAGS) $(WARNINGS) -Isrc -Idetections -I$(DETECTION) \
		$(shell $(PKG_CONFIG) --cflags libcrypto) $(DAEMON_SOURCES) tests/sensor_stub.c $(LDFLAGS) \
		$(shell $(PKG_CONFIG) --libs libcrypto) -o $@

test: all build/filter-test build/loopback-test build/kernox-test build/kernox-attested-test build/alert-fixture.bpf.o build/network-test build/fault-signature-test fault-signature-profile-test fault-signatures
	sh tests/runtime-deps.sh
	sh tests/attestation.sh
	sh tests/uninstall.sh
	python3 -B tests/exposure.py
	python3 -B tests/module_policy.py
	./build/filter-test
	./build/fault-signature-test
	./build/network-test
	sh tests/cli.sh ./build/kernox
	sh tests/integrity.sh ./build/kernox
	sh tests/daemon.sh ./build/kernox-test build/ktls.bpf.o
	sh tests/daemon.sh ./build/kernox-test build/ktls.bpf.o cves
	./build/loopback-test > build/loopback_events.jsonl
	diff -u tests/loopback_events.jsonl build/loopback_events.jsonl
	./build/loopback-test --privilege > build/privilege_event.jsonl
	diff -u tests/privilege_event.jsonl build/privilege_event.jsonl

clean:
	rm -rf build

.PHONY: dashboard
dashboard: build/kernox-dashboard

GTK_PKG = $(shell $(PKG_CONFIG) --exists gtk4 && echo gtk4 || echo gtk+-3.0)
build/dashboard-resources.c: assets/kernox.gresource.xml assets/kernox.svg | build
	glib-compile-resources --sourcedir=assets --generate-source --target=$@ $<

build/kernox-dashboard: src/dashboard.c src/dashboard_model.c src/dashboard_model.h src/process_context.h src/alert_text.h src/web_shell_history.h src/prevention_allowlist.h src/scope_profiles.h detections/rule_catalog.h build/dashboard-resources.c | build
	@$(PKG_CONFIG) --exists $(GTK_PKG) || { echo "Install the GTK 4 or GTK 3 development files for your Linux distribution" >&2; exit 1; }
	$(CC) $(CPPFLAGS) $(CFLAGS) $(WARNINGS) $(shell $(PKG_CONFIG) --cflags $(GTK_PKG) 2>/dev/null) \
		$< src/dashboard_model.c build/dashboard-resources.c $(LDFLAGS) $(shell $(PKG_CONFIG) --libs $(GTK_PKG) 2>/dev/null) -o $@

.PHONY: dashboard-test
dashboard-test: build/dashboard-model-test
	./build/dashboard-model-test

build/dashboard-model-test: tests/dashboard_model.c src/dashboard_model.c src/dashboard_model.h src/process_context.h src/alert_text.h src/web_shell_history.h | build
	$(CC) $(CPPFLAGS) $(CFLAGS) $(WARNINGS) -Isrc $(shell $(PKG_CONFIG) --cflags glib-2.0) \
		$< src/dashboard_model.c $(LDFLAGS) $(shell $(PKG_CONFIG) --libs glib-2.0) -o $@

.PHONY: install-desktop panel
install-desktop: all dashboard
	sh desktop/install.sh

panel: build/kernox-panel@local.kernox.shell-extension.zip

build/kernox-panel@local.kernox.shell-extension.zip: desktop/panel/extension.js desktop/panel/alert-snapshot.js desktop/panel/metadata.json desktop/panel/panel-symbolic.svg | build
	mkdir -p build/panel
	cp desktop/panel/extension.js desktop/panel/alert-snapshot.js desktop/panel/metadata.json desktop/panel/panel-symbolic.svg build/panel/
	gnome-extensions pack --force --extra-source=panel-symbolic.svg --extra-source=alert-snapshot.js --out-dir=build build/panel

include detections/prevention.mk
include detections/CVE-2026-31431/targets.mk

SCOPED_IDS := $(notdir $(patsubst %/scope.h,%,$(wildcard detections/CVE-*/scope.h)))
SCOPED_OBJECTS := $(addprefix build/,$(addsuffix .scope.bpf.o,$(SCOPED_IDS)))
.PHONY: scoped-prevention
scoped-prevention: build/kernox-ktls-guard $(SCOPED_OBJECTS)

build/%.scope.bpf.o: detections/scope_guard.bpf.c detections/%/scope.h src/prevention_policy.h | build
	$(CLANG) -target bpf -O2 -g $(WARNINGS) $(BPF_INCLUDES) $(BPF_REPRO_FLAGS) -Isrc \
		-include detections/$*/scope.h -c $< -o $@

POLICY_OUTPUT ?= bundle-output
.PHONY: package-esp-prevention package-rxrpc-prevention
package-esp-prevention:
	mkdir -p "$(POLICY_OUTPUT)"
	mkdir "$(POLICY_OUTPUT)/esp-prevention"
	cp detections/CVE-2026-43284/esp.policy "$(POLICY_OUTPUT)/esp-prevention/manifest"

package-rxrpc-prevention:
	mkdir -p "$(POLICY_OUTPUT)"
	mkdir "$(POLICY_OUTPUT)/rxrpc-prevention"
	cp detections/CVE-2026-43500/rxrpc.policy "$(POLICY_OUTPUT)/rxrpc-prevention/manifest"

build/alert-fixture.bpf.o: tests/alert_fixture.bpf.c src/alert_event.h | build
	$(CLANG) -target bpf -O2 -g $(WARNINGS) $(BPF_INCLUDES) $(BPF_REPRO_FLAGS) -Isrc -c $< -o $@

.PHONY: cve-test cve-preview
cve-preview: dashboard
cve-test cve-preview: all build/kernox-test build/filter-test fault-signature-profile-test fault-signatures
	./build/filter-test
	sh tests/daemon.sh ./build/kernox-test build/ktls.bpf.o cves $(filter cve-preview,$@)
