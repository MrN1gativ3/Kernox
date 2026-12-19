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

all: build/kernox build/ktls.bpf.o

build:
	mkdir -p $@

build/ktls.bpf.o: $(DETECTION)/ktls.bpf.c $(DETECTION)/ktls.h | build
	$(CLANG) -target bpf -O2 -g $(WARNINGS) $(BPF_INCLUDES) $(BPF_REPRO_FLAGS) -c $< -o $@

DAEMON_SOURCES = src/kernox.c src/daemon.c src/package.c $(DETECTION)/report.c
DAEMON_HEADERS = src/daemon.h src/package.h src/sensor.h $(DETECTION)/report.h $(DETECTION)/ktls.h

build/kernox: $(DAEMON_SOURCES) $(DAEMON_HEADERS) src/sensor.c | build
	$(CC) $(CPPFLAGS) $(CFLAGS) $(WARNINGS) -I$(DETECTION) \
		$(shell $(PKG_CONFIG) --cflags libbpf libcrypto) $(DAEMON_SOURCES) src/sensor.c $(LDFLAGS) \
		$(shell $(PKG_CONFIG) --libs libbpf libcrypto) -o $@

build/filter-test: tests/filter.c $(DETECTION)/ktls.h | build
	$(CC) $(CPPFLAGS) $(CFLAGS) $(WARNINGS) -I$(DETECTION) $< $(LDFLAGS) -o $@

build/loopback-test: tests/loopback_events.c $(DETECTION)/report.c $(DETECTION)/report.h $(DETECTION)/ktls.h | build
	$(CC) $(CPPFLAGS) $(CFLAGS) $(WARNINGS) -I$(DETECTION) $< $(DETECTION)/report.c $(LDFLAGS) -o $@

build/kernox-test: $(DAEMON_SOURCES) $(DAEMON_HEADERS) tests/sensor_stub.c | build
	$(CC) $(CPPFLAGS) $(CFLAGS) $(WARNINGS) -Isrc -I$(DETECTION) \
		$(shell $(PKG_CONFIG) --cflags libcrypto) $(DAEMON_SOURCES) tests/sensor_stub.c $(LDFLAGS) \
		$(shell $(PKG_CONFIG) --libs libcrypto) -o $@

test: all build/filter-test build/loopback-test build/kernox-test
	./build/filter-test
	sh tests/cli.sh ./build/kernox
	sh tests/integrity.sh ./build/kernox
	sh tests/daemon.sh ./build/kernox-test build/ktls.bpf.o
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

build/kernox-dashboard: src/dashboard.c src/dashboard_model.c src/dashboard_model.h build/dashboard-resources.c | build
	@$(PKG_CONFIG) --exists $(GTK_PKG) || { echo "Install GTK development headers (Fedora: gtk4-devel or gtk3-devel)" >&2; exit 1; }
	$(CC) $(CPPFLAGS) $(CFLAGS) $(WARNINGS) $(shell $(PKG_CONFIG) --cflags $(GTK_PKG) 2>/dev/null) \
		$< src/dashboard_model.c build/dashboard-resources.c $(LDFLAGS) $(shell $(PKG_CONFIG) --libs $(GTK_PKG) 2>/dev/null) -o $@

.PHONY: dashboard-test
dashboard-test: build/dashboard-model-test
	./build/dashboard-model-test

build/dashboard-model-test: tests/dashboard_model.c src/dashboard_model.c src/dashboard_model.h | build
	$(CC) $(CPPFLAGS) $(CFLAGS) $(WARNINGS) -Isrc $(shell $(PKG_CONFIG) --cflags glib-2.0) \
		$< src/dashboard_model.c $(LDFLAGS) $(shell $(PKG_CONFIG) --libs glib-2.0) -o $@

.PHONY: install-desktop panel
install-desktop: all dashboard
	sh desktop/install.sh

panel: build/kernox-panel@local.kernox.shell-extension.zip

build/kernox-panel@local.kernox.shell-extension.zip: desktop/panel/extension.js desktop/panel/metadata.json desktop/panel/panel-symbolic.svg | build
	mkdir -p build/panel
	cp desktop/panel/extension.js desktop/panel/metadata.json desktop/panel/panel-symbolic.svg build/panel/
	gnome-extensions pack --force --extra-source=panel-symbolic.svg --out-dir=build build/panel

.PHONY: package-alert
package-alert: build/ktls.bpf.o
	sh tools/prepare-package.sh build/ktls.bpf.o build/packages/dirty-wrap-v1 kernox-ktls-v1 CVE-2026-145930 1 telemetry

include $(DETECTION)/enforcement/targets.mk
