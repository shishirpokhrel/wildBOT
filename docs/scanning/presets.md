# Presets

Once you start customizing WILDBOT, your commands can start to get really long. Presets let you put all your scan settings in a single file:

```bash
wildbot -p ./my_preset.yml
```

A Preset is a YAML file that can include scan targets, modules, and config options like API keys.

A typical preset looks like this:

<!-- WILDBOT SUBDOMAIN ENUM PRESET -->
```yaml title="subdomain-enum.yml"
description: Enumerate subdomains via APIs, brute-force

flags:
  - subdomain-enum

output_modules:
  - subdomains

```
<!-- END WILDBOT SUBDOMAIN ENUM PRESET -->

!!! danger "A preset is executable code, not just data"
    A preset can load custom Python modules (`module_dirs`) and run Jinja/Python `conditions`. Both execute with your privileges the moment the preset is loaded or validated, **before the scan starts**. WILDBOT makes a best-effort to harden this path (a trust prompt for custom module folders, a sandbox for conditions, input validation on config), but these are courtesy safeguards, **not a security boundary**.

    Treat a preset from anyone else exactly as you would a Python script from an untrusted source: read it before you run it, and only run presets you trust.

## How to use Presets (`-p`)

WILDBOT ships with a collection of presets for common tasks like subdomain enumeration and web spidering. The defaults live in `wildbot/presets` inside the installed package. You can also place custom presets anywhere and reference them by path.

To list them, you can do:

```bash
# list available presets
wildbot -lp
```

Enable them with `-p`:

```bash
# do a subdomain enumeration
wildbot -t evilcorp.com -p subdomain-enum

# multiple presets - subdomain enumeration + web spider
wildbot -t evilcorp.com -p subdomain-enum spider

# start with a preset but only enable modules that have the 'passive' flag
wildbot -t evilcorp.com -p subdomain-enum -rf passive

# preset + manual config override
wildbot -t www.evilcorp.com -p spider -c web.spider_distance=10
```

You can build on the default presets, or create your own. Here's an example of a custom preset that builds on `subdomain-enum`:

```yaml title="my_subdomains.yml"
description: Do a subdomain enumeration + basic web scan + nuclei

target:
  - evilcorp.com

include:
  # include these default presets
  - subdomain-enum
  - web

modules:
  # enable nuclei in addition to the other modules
  - nuclei

config:
  # global config options
  web:
    http_proxy: http://127.0.0.1:8080
  # module config options
  modules:
    # api keys
    securitytrails:
      api_key: 21a270d5f59c9b05813a72bb41707266
    virustotal:
      # multiple API keys are allowed
      api_key:
        - 4f41243847da693a4f356c0486114bc6
        - 5bc6ed268ab6488270e496d3183a1a27
```

To execute your custom preset, you do:

```bash
wildbot -p ./my_subdomains.yml
```

## Preset Load Order

When you enable multiple presets, the order matters. In the case of a conflict, the last preset will always win. This means, for example, if you have a custom preset called `my_spider` that sets `web.spider_distance` to 1:

```yaml title="my_spider.yml"
config:
  web:
    spider_distance: 1
```

...and you enable it alongside the default `spider` preset in this order:

```bash
wildbot -t evilcorp.com -p ./my_spider.yml spider
```

...the value of `web.spider_distance` will be overridden by `spider`. To ensure this doesn't happen, you would want to switch the order of the presets:

```bash
wildbot -t evilcorp.com -p spider ./my_spider.yml
```

## Preset Validation

WILDBOT automatically validates presets when they load. If your preset has a typo in a top-level key, an unknown module name, or an invalid config option, WILDBOT will catch it and suggest the closest match:

```text
$ wildbot -p ./mypreset.yml
ERROR  [preset:modlues] Could not find preset option "modlues". Did you mean "modules"?
```

This also applies to module config and flags -- for example, misspelling a module name under `config.modules` or using a flag that doesn't exist will produce a helpful error.

To inspect the final merged preset that WILDBOT will use (after all includes and overrides are applied), use `--current-preset`:

```bash
# show the final resolved preset
wildbot -p ./mypreset.yml --current-preset

# show the full config including defaults
wildbot -p ./mypreset.yml --current-preset-full
```

## Preset YAML Reference

Here is the full list of supported top-level keys in a preset YAML file:

| Key | Type | Description |
|-----|------|-------------|
| `target` (or `targets`) | list | In-scope targets (see [Accepted Input Types](index.md#accepted-input-types)) |
| `seeds` | list | Seed events to feed into modules. If omitted, targets are used as seeds |
| `blacklist` | list | Excluded targets. Takes ultimate precedence |
| `modules` | list | Scan modules to enable |
| `output_modules` | list | Output modules (default: `csv`, `txt`, `json`) |
| `exclude_modules` | list | Modules to exclude |
| `flags` | list | Enable all modules with these flags |
| `require_flags` | list | Only enable modules that have these flags |
| `exclude_flags` | list | Exclude modules that have any of these flags |
| `config` | dict | Config overrides (global and per-module) |
| `include` (or `presets`) | list | Other presets to include |
| `module_dirs` | list | Additional directories to load modules from |
| `conditions` | list | Jinja2 conditions evaluated before scan start |
| `scan_name` | string | Custom scan name (default: random, e.g. `demonic_jimmy`) |
| `output_dir` | string | Custom output directory (default: `~/.wildbot`) |
| `description` | string | Human-readable description of the preset |
| `verbose` | bool | Enable verbose logging |
| `debug` | bool | Enable debug logging |
| `silent` | bool | Silence all stderr output |

## Advanced Usage

WILDBOT Presets support advanced features like file-based targets, custom modules, and custom conditions.

### Files as Targets

You can specify file paths in your preset's `target`, `seeds`, or `blacklist` fields. WILDBOT will read each file and expand its lines as individual entries:

```yaml title="my_preset.yml"
target:
  - targets.txt
  - extra.evilcorp.com

seeds:
  - seeds.txt

blacklist:
  - /home/user/blacklist.txt
```

Relative paths (like `targets.txt`) are resolved relative to the preset file's directory first, then the current working directory. Absolute paths are used as-is.

You can mix file paths and literal targets in the same list. If an entry doesn't point to an existing file, it is treated as a literal target.

### Custom Modules

If you want to use a custom WILDBOT `.py` module, you can either move it into `wildbot/modules` where WILDBOT is installed, or add its parent folder to `module_dirs` like so:

```yaml title="custom_modules.yml"
# load extra WILDBOT modules from this location
module_dirs:
  - /home/user/custom_modules
```

Custom modules are Python code that runs with your privileges, and even validating a malicious module can result in code execution. Only load module folders you trust. To protect you, WILDBOT:

- Asks you to confirm each custom module folder before reading anything in it. The prompt lists the modules in the folder.
- Refuses to load a folder or module file that is world-writable, since anyone on the system could have planted or modified it. The error tells you how to fix the permissions.
- Points out, in the prompt, any part of the folder owned by another user (anyone other than you or root), since that user can change the code. This is common when running WILDBOT with `sudo`, or in Docker with a folder mounted from the host.
- Refuses a custom module that has the same name as an existing module (built-in or from another custom folder). Custom modules can never replace existing ones. If you want a modified version of a built-in module, give your copy a different name and enable it instead of the original.

!!! warning
    Passing `-y` / `--yes` answers yes to the trust prompt automatically. Only use `-y` with presets whose module folders you trust. `-S` / `--silent` doesn't answer it: since the prompt can't be shown, WILDBOT stops with an error unless you also pass `-y`.

When WILDBOT is used as a Python library, there is no prompt; it logs a warning for each custom module folder instead.

`module_dirs` only works at the top level of a preset. Setting it as a config option (in `wildbot.yml`, under `config:` in a preset, or with `-c module_dirs=...`) is deprecated and ignored, and logs a warning at scan start.

### Conditions

Sometimes, you might need to add custom logic to a preset. WILDBOT supports this via `conditions`. The `conditions` attribute allows you to specify a list of custom conditions that will be evaluated before the scan starts. This is useful for last-minute sanity checks, like warning about or aborting on a risky combination of settings.

```yaml title="my_preset.yml"
description: Abort if nuclei templates aren't specified

modules:
  - nuclei

conditions:
  - |
    {% if not config.modules.nuclei.templates %}
      {{ abort("Don't forget to set your templates!") }}
    {% endif %}
```

```yaml title="my_preset.yml"
description: Abort if webbrute and the web spider are both enabled

modules:
  - webbrute

conditions:
  - |
    {% if config.web.spider_distance > 0 and config.web.spider_depth > 0 %}
      {{ abort("Don't run webbrute with the web spider enabled; remove one of them.") }}
    {% endif %}
```

Conditions use [Jinja](https://palletsprojects.com/p/jinja/), which means they can contain Python code. They run inside a sandbox and are given a **read-only snapshot** of the preset and config: a condition can inspect the scan's settings and `warn` or `abort`, but it cannot modify the preset or reach WILDBOT internals. The available variables are:

- `preset` - a read-only snapshot of the current preset (its modules, flags, config, etc.)
- `config` - a read-only snapshot of the current config
- `warn(message)` - display a custom warning message to the user
- `abort(message)` - abort the scan with an optional message

If you aren't able to accomplish what you want with conditions, or if you need access to a new variable/function, please let us know on [Github](https://github.com/blacklanternsecurity/wildbot/issues/new/choose).

[Next Up: Events -->](./events.md){ .md-button .md-button--primary }
