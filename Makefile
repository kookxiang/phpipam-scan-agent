GO ?= go
BIN_DIR ?= bin
BINARY ?= $(BIN_DIR)/phpipam-scan-agent
MAIN_PKG ?= ./cmd/scanner
GOFLAGS ?=
VERSION ?= dev
LDFLAGS ?= -X main.version=$(VERSION)
PREFIX ?= /usr/local
INSTALL_BIN ?= $(PREFIX)/bin/phpipam-scan-agent
SYSTEMD_UNIT_DIR ?= /etc/systemd/system
SYSTEMD_DEFAULT_DIR ?= /etc/default
SERVICE_NAME ?= phpipam-scan-agent
RPM_VERSION ?= 0.0.0
RPM_RELEASE ?= 0
RPM_TOPDIR ?= $(BIN_DIR)/rpmbuild
RPMBUILD_FLAGS ?=

.PHONY: all build rpm fmt test clean install uninstall

all: build

build:
	mkdir -p $(BIN_DIR)
	$(GO) build $(GOFLAGS) -trimpath -ldflags "$(LDFLAGS)" -o $(BINARY) $(MAIN_PKG)

rpm:
	mkdir -p "$(RPM_TOPDIR)/SOURCES"
	tar -czf "$(RPM_TOPDIR)/SOURCES/phpipam-scan-agent-$(RPM_VERSION).tar.gz" \
		LICENSE Makefile README.md go.mod scanner.example.yaml cmd internal deploy/systemd
	rpmbuild -bb $(RPMBUILD_FLAGS) \
		--define "_topdir $(abspath $(RPM_TOPDIR))" \
		--define "package_version $(RPM_VERSION)" --define "package_release $(RPM_RELEASE)" \
		deploy/rpm/phpipam-scan-agent.spec

fmt:
	gofmt -w cmd internal

test:
	$(GO) test ./...

clean:
	rm -rf $(BIN_DIR)

install:
	test -x $(BINARY) || (echo "missing $(BINARY); run 'make build' first" && exit 1)
	install -d $(dir $(INSTALL_BIN))
	install -m 0755 $(BINARY) $(INSTALL_BIN)
	install -d $(SYSTEMD_UNIT_DIR)
	install -m 0644 deploy/systemd/$(SERVICE_NAME).service $(SYSTEMD_UNIT_DIR)/$(SERVICE_NAME).service
	install -d $(SYSTEMD_DEFAULT_DIR)
	test -f $(SYSTEMD_DEFAULT_DIR)/$(SERVICE_NAME) || install -m 0644 deploy/systemd/$(SERVICE_NAME).default $(SYSTEMD_DEFAULT_DIR)/$(SERVICE_NAME)

uninstall:
	rm -f $(INSTALL_BIN)
	rm -f $(SYSTEMD_UNIT_DIR)/$(SERVICE_NAME).service
