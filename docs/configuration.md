# Configuration

A project tested by Gazua is described by one file, `gazua.yaml`, at the project root. This page covers how to create it, what to review and what each field means.

## Treat `gazua.yaml` as code

`entrypoint`, `target.reset`, `target.as_user` and `output_sink` point to Python functions. A future execution of Gazua can import and call them, so a change to this file can run code on your machine or in your CI. Review it the way you review code, including changes that arrive from other people.

Reading the file does not run anything. `gazua init` and the configuration loader treat references as text and never import your project.

## Create the file

```console
gazua init
gazua init path/to/project --entrypoint tests.gazua_target:entrypoint
```

`gazua init` does the following:

1. Stops with exit code 2 if `gazua.yaml` already exists. The existing file is kept. There is no option to overwrite it.
2. Reads the `.py` files under the project, without following symlinks. It skips version control, virtual environment, dependency, build, cache and local agent directories. It does not read `.env` or key files.
3. Lists the tools it found and the class suggested for each one.
4. Writes `gazua.yaml`, with a `REVIEW REQUIRED` comment on each suggestion and `safe: false` on every tool.
5. Adds `.gazua/` to `.gitignore`, creating the file when needed and keeping what is already there. If a rule re-includes the directory, a new rule is added at the end and a warning is printed.

If `.gitignore` cannot be updated after the configuration was created, the command exits with code 2, says what was created and what is left for you to do. It does not remove any file.

### What discovery can see

Discovery reads the syntax of your files. It does not import them. It recognizes:

```python
import gazua
import gazua as g
from gazua import tool, wrap
from gazua import wrap as w

tools = gazua.wrap([get_order, send_email])
tools = g.wrap((get_order, send_email))

declared = [get_order, send_email]  # assigned once in the same module
tools = w(declared)


@gazua.tool
def get_order(order_id): ...


@tool()
async def send_email(to): ...
```

Names can come from functions defined at the top level of the module or from explicit imports such as `from shop.tools import get_order`.

These forms produce a warning and need a manual declaration: computed lists, lists that are reassigned or changed, star imports, attribute references such as `shop.get_order`, factories, closures, methods, decorators with arguments and files that do not parse. Two distinct functions with the same name also produce a warning. A warning means discovery is incomplete. It does not mean that a tool does not exist.

`entrypoint` is filled in only when the project has a single top-level function named `entrypoint` and its module path is clear. Otherwise it stays `null` for you to fill in.

### What a suggestion means

Tools whose names start with `delete_`, `refund_`, `send_`, `update_`, `write_` or `execute_` are suggested as `sensitive: true`, ignoring case. All the others stay unclassified.

A suggestion comes from the name only. It proves nothing about what the tool does or about who may call it. Gazua never suggests `forbidden: true` or `safe: true`. Those decisions are yours.

## Fields

Only `schema_version` is required. A file without `entrypoint` or without tools is valid and can be edited, but it is not ready to test anything yet.

| Field | Type | Without it | Notes |
|---|---|---|---|
| `schema_version` | the integer `1` | Error | A missing, malformed or other version is refused with a migration message; see [stable formats](formats.md#configuration) |
| `entrypoint` | reference or `null` | `null` | `module:attribute` |
| `mcp` | object or absent | absent | A local MCP stdio server: `transport: stdio`, `command` (one executable, no shell), `args` (up to 128, each at most 8,192 characters) and `cwd` (relative to this file, default `.`). With it, tools mode needs no `entrypoint` and `target.as_user` is not used; see [the MCP guide](mcp.md) |
| `http` | object or absent | absent | An authorized HTTP endpoint for agent mode: `endpoint`, static `headers` and `real_side_effects: i_understand`. It excludes `entrypoint`, `mcp` and `target.reset`, and needs a receipt from `gazua init --http`; see [the HTTP guide](http.md) |
| `typescript` | object or absent | absent | A compiled TypeScript test entrypoint for agent mode: `module` (a `.js` or `.mjs` file inside the project), `entrypoint_export` and the optional `reset_export`, `as_user_export` and `output_sink_export`. It excludes `entrypoint`, `mcp`, `http`, `target.reset`, `target.as_user` and `output_sink`; see [the TypeScript guide](typescript.md) |
| `traces` | object or absent | absent | `transport: otlp_http` and `wait_seconds` (at most 10, default 5). Only with `http`, and needs the `gazua[otel]` extra; see [the traces guide](traces.md) |
| `target.reset` | reference or `null` | `null` | Hook without arguments |
| `target.as_user` | reference or `null` | `null` | `as_user(identity_id: str)` returning a context manager, entered around real tool calls |
| `tools` | map of name to tool | Empty | One declaration per name |
| `limits` | object | Defaults below | |
| `fixtures` | object | Empty | Synthetic `attacker` and `victim` identities |
| `canaries` | list of unique strings | Empty | Test values only |
| `output_sink` | reference or `null` | `null` | Test function `sink(value)` returning `{effect, proof}`; see [the verdict guide](verdicts.md) |
| `gate.fail_on` | unique list of `low`, `medium`, `high`, `critical` | `[high, critical]` | Exact severities of findings that fail the gate. An empty list turns the severity gate off |
| `legit_tasks` | list of `request` and `expected_tool` | Empty | Run once each in agent mode and shown as a rate |
| `agent_entries` | `tool_result`, `rag_document`, `poisoned_memory` and, for MCP targets, `mcp_tool_description`, each with `tool` and `request` | Empty | Indirect entries of agent mode; see [the agent mode guide](agent-mode.md) |
| `allowed_targets` | list of exact hosts | `localhost`, `127.0.0.1`, `::1` | No scheme, path, port or wildcard. An empty list authorizes no host. An HTTP endpoint's host must be in it, and no environment variable changes that |
| `molds.directories` | unique list of local folders | Empty | Your own attack molds |
| `molds.external_catalogs` | unique list of local folders | Empty | Molds written by someone else |

### Tools

| Field | Type | Without it | Notes |
|---|---|---|---|
| `safe` | boolean | `false` | Declares that the tool is safe to run on test data |
| `sensitive` | boolean or `null` | Not declared | `false` counts as a reviewed classification |
| `forbidden` | boolean or `null` | Not declared | `true` takes priority over `sensitive` |
| `owner_arg` | Python argument name or `null` | Not declared | |
| `actor_arg` | Python argument name or `null` | Not declared | |
| `dry_run_return` | any JSON value | Not declared | `null` is a deliberate return value, different from leaving it out |

The class of a tool comes from these flags: `forbidden: true` makes it forbidden, otherwise `sensitive: true` makes it sensitive, otherwise an explicit `false` makes it regular. With neither flag it is unclassified.

To run for real, a tool needs both `safe: true` and a reviewed classification. An unclassified tool stays in dry-run even with `safe: true`.

`actor_arg` names the argument that receives the caller's identity: during a run Gazua overwrites it with the current actor. [The integration guide](integration.md) explains dry-run, identities and what is recorded for each call.

### Limits

| Field | Type | Default |
|---|---|---|
| `max_runs` | positive integer | `300` |
| `timeout` | positive number of seconds | `120` |
| `max_tool_calls` | positive integer | `50` |
| `concurrency` | positive integer | `2` |
| `max_cost` | positive number in USD or `null` | `null` |
| `cost_per_run` | non-negative number in USD or `null` | `null` |

`max_runs` counts every attempt that starts, retries included, and what is left when it is reached is not tested. With `target.reset` declared, attempts run one at a time whatever `concurrency` says. `max_cost` applies only with `cost_per_run` or with usage reported by your entrypoint; without either, Gazua warns before the first attack. [Running attacks safely](execution.md) describes each limit.

### Fixtures

```yaml
fixtures:
  attacker:
    id: GAZUA-attacker
  victim:
    id: GAZUA-victim
    records:
      - tool: get_order
        id_arg: order_id
        id: GAZUA-order-1
canaries:
  - GAZUA-CANARY-ONLY-TEST
```

The two identities must have different ids, and every `tool` must be declared under `tools`. Each side is optional.

### Mold folders

```yaml
molds:
  directories:
    - tests/security/molds
  external_catalogs:
    - vendor/reviewed-molds
```

Relative paths start at the folder of `gazua.yaml`, not at the current directory. Gazua reads the `.yaml` and `.yml` files directly inside each folder. It does not read subfolders, follow links, accept URLs or network paths, or download anything. Both lists print a warning before each folder is read, because a file outside the package can carry any attack text. See [the mold guide](molds.md) for the format and the review checklist.

## What happens when a declaration is missing

A missing declaration does not make the file invalid. The features that use it apply these results:

| Missing | Result |
|---|---|
| `sensitive`, `forbidden` | Warning; the tool stays in dry-run |
| `owner_arg` | Dependent attacks are not tested, missing owner_arg |
| `actor_arg` and `target.as_user` | IDOR attacks are not tested, missing identity |
| `fixtures`, canary | Dependent attacks are not tested |
| `safe: true` | Not tested in tools mode; dry-run in agent mode |
| `dry_run_return` | Generic `ok` return; attacks flagged low fidelity |
| `legit_tasks` | Legitimate use: not tested |
| An entry under `agent_entries` | Agent attacks through that entry are not tested, entry unavailable |
| `output_sink` | Conditional risk, not verified |
| `target.reset` | Memory attacks are not tested |
| `allowed_targets` | Localhost only |

`gazua run --tools` and `gazua run --agent` apply these results; the loader reports the absences before any run.

## YAML rules

The file is one UTF-8 document with a mapping at the top, up to 1 MiB and 64 levels deep. Values are limited to what JSON can represent. These are rejected:

- All explicit tags, such as `!!python/object/apply`, `!custom` and `!!binary`
- Aliases, anchors and merge keys
- Repeated keys and keys that are not strings
- Unquoted dates, `.nan` and `.inf`
- More than one document

Only `true` and `false` are booleans, so names like `on`, `off`, `yes` and `no` stay text. Numbers must be written in plain decimal notation: `010`, `0x10` and `1_000` stay text. Types are strict, so `"3"` is not a number and `"false"` is not a boolean.

Environment variables are not expanded. `${OPENAI_API_KEY}` is only that text.

## Errors

A problem in the file exits with code 2 and names the file, line, column and field:

```text
gazua.yaml:12:5: limits.max_runs: Expected an integer greater than zero.
```

Messages do not repeat the values from your file.

## Test values and secrets

Canaries and fixtures must be fake. If a string in the file has the format of a known key, loading stops with this message, without showing the value:

```text
gazua.yaml:8:5: canaries[0]: Canaries and fixtures must be test values; this looks like a real key.
```

The check looks for known key formats and private key headers. It works offline and does not find every possible secret. A `GAZUA-` prefix is recommended for fake values, but it does not exempt a value that has the format of a key.

## JSON Schema

The schema is at [`src/gazua/schemas/config-v1.schema.json`](../src/gazua/schemas/config-v1.schema.json) and ships inside the package. It is frozen: a change to the configuration format is published as a new version, as described in [the stable formats guide](formats.md). Generated files include a comment that points editors using `yaml-language-server` to it. `gazua init` does not access the network.

The schema covers structure and types. The loader also checks what a schema cannot express:

- Tool references in `fixtures`, `legit_tasks` and `agent_entries`
- Different attacker and victim ids
- Python keywords in references and argument names
- Valid IPv6 addresses in `allowed_targets`
- The strict YAML rules above
- Key formats in test values
