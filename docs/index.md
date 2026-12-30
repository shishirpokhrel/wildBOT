# Getting Started

<video controls="" autoplay="" name="media"><source src="https://github.com/blacklanternsecurity/wildbot/assets/20261699/e539e89b-92ea-46fa-b893-9cde94eebf81" type="video/mp4"></video>

_A WILDBOT scan in real-time - visualization with [VivaGraphJS](https://github.com/blacklanternsecurity/wildbot-vivagraphjs)_

## Installation

!!! info "Supported Platforms"

    Only **Linux** is supported at this time. **Windows** and **macOS** are *not* supported. If you use one of these platforms, consider using [Docker](#docker).

WILDBOT offers multiple methods of installation, including **pipx** and **Docker**. If you're looking to tinker or write your own module, see [Setting up a Dev Environment](./dev/dev_environment.md).

### [Python (pip / pipx)](https://pypi.org/project/wildbot/)


???+ note inline end

    `pipx` installs WILDBOT inside its own virtual environment.

```bash
# stable version
pipx install wildbot

# bleeding edge (dev branch)
pipx install git+https://github.com/blacklanternsecurity/wildbot@dev

# execute wildbot command
wildbot --help
```

Installing `dev` from git can build dependencies from source, which may need a [Rust toolchain](https://rustup.rs).

### Docker

Docker images are provided on [Docker Hub](https://hub.docker.com/r/blacklanternsecurity/wildbot) and [GHCR](https://github.com/blacklanternsecurity/wildbot/pkgs/container/wildbot), along with helper script `wildbot-docker.sh` to persist your scan data. Releases are on Docker Hub as `stable` and `stable-full`. The bleeding edge `dev` and `dev-full` images are built from every push to `dev` and published to GHCR at `ghcr.io/blacklanternsecurity/wildbot`. `-full` images are larger and have all of WILDBOT's module dependencies preinstalled (wordlists, pip packages, etc.). Docker Hub's `dev` tags and the `--pre` PyPI builds are no longer updated.

Scans are output to `~/.wildbot/scans` (the usual place for WILDBOT scan data).

```bash
# dev (bleeding edge)
docker run -it ghcr.io/blacklanternsecurity/wildbot:dev --help
# dev (bleeding edge - full)
docker run -it ghcr.io/blacklanternsecurity/wildbot:dev-full --help

# stable
docker run -it blacklanternsecurity/wildbot:stable --help
# stable (full)
docker run -it blacklanternsecurity/wildbot:stable-full --help

# helper script
git clone https://github.com/blacklanternsecurity/wildbot && cd wildbot
./wildbot-docker.sh --help
```

Note: If you need to pass in a custom preset, you can do so by mapping the preset into the container:

```bash
# use the preset `my_preset.yml` from the current directory
docker run --rm -it \
  -v "$HOME/.wildbot/scans:/root/.wildbot/scans" \
  -v "$PWD/my_preset.yml:/my_preset.yml" \
  blacklanternsecurity/wildbot -p /my_preset.yml
```

## Example Commands

Below are some examples of common scans.

<!-- WILDBOT EXAMPLE COMMANDS -->
**Subdomains:**

```bash
# Perform a full subdomain enumeration on evilcorp.com
wildbot -t evilcorp.com -p subdomain-enum
```

**Subdomains (passive only):**

```bash
# Perform a passive-only subdomain enumeration on evilcorp.com
wildbot -t evilcorp.com -p subdomain-enum -rf passive
```

**Subdomains + port scan + web screenshots:**

```bash
# Port-scan every subdomain, screenshot every webpage, output to current directory
wildbot -t evilcorp.com -p subdomain-enum -m portscan gowitness -n my_scan -o .
```

**Subdomains + basic web scan:**

```bash
# A basic web scan includes robots.txt, storage buckets, IIS shortnames, and other non-intrusive web modules
wildbot -t evilcorp.com -p subdomain-enum web
```

**Web spider:**

```bash
# Crawl www.evilcorp.com up to a max depth of 2, automatically extracting emails, secrets, etc.
wildbot -t www.evilcorp.com -p spider -c web.spider_distance=2 web.spider_depth=2
```

**Everything everywhere all at once:**

```bash
# Subdomains, emails, cloud buckets, port scan, basic web, web screenshots, nuclei
wildbot -t evilcorp.com -p kitchen-sink
```
<!-- END WILDBOT EXAMPLE COMMANDS -->

## API Keys

WILDBOT works just fine without API keys. However, there are certain modules that need them to function. If you have API keys and want to make use of these modules, you can place them either in your preset:

```yaml title="my_preset.yml"
description: My custom subdomain enum preset

include:
  - subdomain-enum
  - cloud-enum

config:
  modules:
    shodan_dns:
      api_key: deadbeef
    virustotal:
      api_key: cafebabe
```

...in WILDBOT's global secrets file (`~/.config/wildbot/secrets.yml`):

Note: this will ensure the API keys are used in all scans, regardless of preset.

```yaml title="~/.config/wildbot/secrets.yml"
modules:
  shodan_dns:
    api_key: deadbeef
  virustotal:
    api_key: cafebabe
```

...or directly on the command-line:

```bash
# specify API key with -c
wildbot -t evilcorp.com -f subdomain-enum -c modules.shodan_dns.api_key=deadbeef modules.virustotal.api_key=cafebabe
```

For more information, see [Configuration](./scanning/configuration.md). For a full list of modules, including which ones require API keys, see [List of Modules](./modules/list_of_modules.md).

[Next Up: Scanning -->](./scanning/index.md){ .md-button .md-button--primary }
