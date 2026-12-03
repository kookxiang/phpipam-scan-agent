# phpipam-scan-agent

Minimal Go scanner that mirrors the useful parts of `phpipam-agent` without MySQL access and prefers the official phpIPAM API whenever possible.

> [!WARNING]
> The agent writes `lastSeen`, `last_access`, `lastScan`, and `lastDiscovery`
> using local time, matching the original PHP agent behavior.
>
> The agent host and the phpIPAM server should use the same time zone.
> If they do not, configure the agent process time zone explicitly,
> for example with `TZ=Asia/Shanghai` in `/etc/default/phpipam-scan-agent`
> or in the container environment.

## Usage

```bash
make build
./bin/phpipam-scan-agent -config scanner.yaml
./bin/phpipam-scan-agent -version
./bin/phpipam-scan-agent -config scanner.yaml update
./bin/phpipam-scan-agent -config scanner.yaml discover
./bin/phpipam-scan-agent -config scanner.yaml update discover
./bin/phpipam-scan-agent -config scanner.yaml update,discover
```

Docker or container-style usage can skip the config file entirely:

```bash
export PHPIPAM_SERVER="https://phpipam.example.com"
export PHPIPAM_AGENT_CODE="scanagent-code-from-phpipam"
export PHPIPAM_APP_ID="myapp"
export PHPIPAM_APP_CODE="static-app-token"

./bin/phpipam-scan-agent
```

## RPM installation

The [kookxiang RPM repository](https://rpm.kookxiang.com/repodata/repomd.xml)
provides an x86_64 Linux package. On openSUSE, add the repository and install
the agent:

```bash
sudo zypper addrepo --refresh https://rpm.kookxiang.com/ kookxiang
sudo zypper refresh kookxiang
sudo zypper install --from kookxiang phpipam-scan-agent
```

On MicroOS, use `sudo transactional-update pkg install --from kookxiang phpipam-scan-agent`
for the install step and reboot into the new snapshot.

On Fedora or other DNF-based systems, create `/etc/yum.repos.d/kookxiang.repo`:

```ini
[kookxiang]
name=kookxiang RPM repository
baseurl=https://rpm.kookxiang.com/
enabled=1
repo_gpgcheck=1
gpgcheck=0
gpgkey=https://rpm.kookxiang.com/repodata/repomd.xml.key
```

Then run `sudo dnf install phpipam-scan-agent`. Both clients verify the signed
repository metadata and the package checksum. When prompted to trust the repository
key, check the fingerprint `9542 4CDC D4CD 8C29 C55F ED7A D456 72A6 825D E8B2`.

Edit `/etc/default/phpipam-scan-agent`, then enable and start the service:

```bash
sudo systemctl enable --now phpipam-scan-agent
```

The RPM installs the binary at `/usr/bin/phpipam-scan-agent` and the unit at
`/usr/lib/systemd/system/phpipam-scan-agent.service`. Upgrades preserve your edited
environment file. To apply an upgrade to a running agent, run
`sudo systemctl try-restart phpipam-scan-agent`.

If you previously ran `make install`, back up and move the old unit out of
`/etc/systemd/system` so systemd can load the packaged unit. Move the old binary
out of `/usr/local/bin` so command-line invocations use the packaged binary.
Keep your existing environment file and run `sudo systemctl daemon-reload`.
If the old unit was enabled, run `sudo systemctl reenable phpipam-scan-agent`
and `sudo systemctl try-restart phpipam-scan-agent` to switch over.

## Systemd

Build as your normal user, then install as root:

```bash
make build
sudo make install
sudo systemctl daemon-reload
sudo systemctl enable --now phpipam-scan-agent
```

Installed paths:
- binary: `/usr/local/bin/phpipam-scan-agent`
- unit: `/etc/systemd/system/phpipam-scan-agent.service`
- environment file: `/etc/default/phpipam-scan-agent`

`make install` does not run `make build`. If `bin/phpipam-scan-agent` is missing, install fails immediately.

The service reads environment from `/etc/default/phpipam-scan-agent`.

The scanner sends raw ICMP echo requests. The bundled systemd unit runs with `DynamicUser=yes` and grants only `CAP_NET_RAW`, so it does not need to run as root.

If no mode is provided, the scanner runs `update` and then `discover` by default.
The process runs one cycle immediately on startup, then repeats every 30 minutes by default.

## Config

Copy [`scanner.example.yaml`](./scanner.example.yaml) to `scanner.yaml` and edit:

```yaml
server_url: "https://phpipam.example.com"
scanagent_code: "scanagent-code-from-phpipam"
api:
  app_id: "myapp"
  app_code: "static-app-token"
interval: "30m"
```

`server_url` should point at the phpIPAM server root, for example `https://host`.
The scanner builds the official API base internally as `/api/{app_id}`.

Environment variables are also supported and override file values:
- `PHPIPAM_SERVER`
- `PHPIPAM_AGENT_CODE`
- `PHPIPAM_APP_ID`
- `PHPIPAM_APP_CODE`
- `PHPIPAM_INTERVAL`
- `DHCPD_LEASES_FILE`

The intended runtime config is just:
- server address
- `scanagent_code`
- `api.app_id`
- `api.app_code`

Timeout, concurrency, reverse DNS, and HTTP transport behavior use built-in defaults and do not need to be configured unless we later decide to expose them again.
`interval` uses Go duration syntax such as `30m`, `30s`, or `1h`. If omitted, it defaults to `30m`.
If reverse DNS does not return a hostname, you can optionally set `dhcpd_leases_path`
or `DHCPD_LEASES_FILE` to an ISC `dhcpd.leases` file and the agent will use it as
a fallback hostname source.

## Development

```bash
make fmt
make test
make build
make build VERSION=v0.1.0
```

On Linux with Go 1.26+ and `rpmbuild`, build an RPM under `bin/rpmbuild/RPMS/`:

```bash
make rpm RPM_VERSION=0.1.0 RPM_RELEASE=0
```

Pass `RPMBUILD_FLAGS=--nodeps` if Go was installed outside the system RPM database.
GitHub Actions builds the x86_64 RPM after the Go tests pass and verifies that
it installs on openSUSE Tumbleweed before publishing. Pushing
a version tag such as `v0.1.0` publishes release `0` to the RPM repository.
Later pushes to `master` use the latest reachable version tag on the first-parent
history and the number of commits since that tag, such as `0.1.0-1`. Publishing
uses the repository's `NORA_TOKEN` Actions secret.
