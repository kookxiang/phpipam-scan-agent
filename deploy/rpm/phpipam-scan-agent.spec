%global debug_package %{nil}
%{!?_unitdir: %global _unitdir %{_prefix}/lib/systemd/system}

Name:           phpipam-scan-agent
Version:        %{package_version}
Release:        %{package_release}
Summary:        Scan agent for phpIPAM
License:        MIT
URL:            https://github.com/kookxiang/phpipam-scan-agent
Source0:        %{name}-%{version}.tar.gz
BuildRequires:  golang >= 1.26
BuildRequires:  make
Requires:       ca-certificates
Requires:       systemd

%description
A Go scan agent that discovers and updates addresses through the phpIPAM API.

%prep
%setup -q -c

%build
# Use Go's bundled time zones when the host has no zoneinfo files.
CGO_ENABLED=0 %make_build build GOFLAGS=-tags=timetzdata VERSION=%{version}-%{release}

%install
install -D -m 0755 bin/%{name} %{buildroot}%{_bindir}/%{name}
sed 's|^ExecStart=/usr/local/bin/|ExecStart=%{_bindir}/|' \
    deploy/systemd/%{name}.service > %{name}.service
install -D -m 0644 %{name}.service %{buildroot}%{_unitdir}/%{name}.service
install -D -m 0600 deploy/systemd/%{name}.default %{buildroot}%{_sysconfdir}/default/%{name}

%post
if [ -d /run/systemd/system ]; then
    systemctl daemon-reload || :
fi

%preun
if [ "$1" -eq 0 ]; then
    if [ -d /run/systemd/system ]; then
        systemctl --no-reload disable --now %{name}.service || :
    else
        systemctl --no-reload disable %{name}.service || :
    fi
fi

%postun
if [ -d /run/systemd/system ]; then
    systemctl daemon-reload || :
fi

%files
%license LICENSE
%doc README.md scanner.example.yaml
%{_bindir}/%{name}
%{_unitdir}/%{name}.service
%dir %{_sysconfdir}/default
%config(noreplace) %{_sysconfdir}/default/%{name}
