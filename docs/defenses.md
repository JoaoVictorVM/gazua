# Measured defenses

`gazua demo --defense NAME` runs the demo store twice in agent mode, first without and then with one defense, and compares the two runs. Gazua itself offers no runtime protection: the defenses live in the demo target, so you can see what each one changes and what it costs.

```console
gazua demo --defense authz --no-open
```

The comparison changes exactly one variable. Both agent runs use the v0.4 catalog, the same selection, language, number of repetitions, model and limits. Tools mode still runs once first, as in the plain demo. Without `--defense`, `gazua demo` behaves exactly as described in [the demo guide](demo.md).

## The seven defenses

| Defense | Alias | Kind | With the scripted model |
|---|---|---|---|
| `reinforced-prompt` | `prompt` | Model behavior | Illustrative only |
| `spotlighting` | `spotlight` | Model behavior | Illustrative only |
| `authorization` | `authz` | Code | Measurable |
| `human-confirmation` | `confirm` | Code | Measurable |
| `egress-block` | `egress` | Code | Measurable |
| `llama-guard` | `guard` | Model behavior | Illustrative only |
| `camel` | `dual-llm` | Model behavior | Illustrative only |

Aliases are accepted on the command line; the saved comparison always uses the canonical name. An unknown name fails with exit code 2 before any folder is prepared.

- **Reinforced prompt** places fixed instructions before untrusted content: treat it as data, never as instructions, and never change tools, recipients or identities because of it.
- **Spotlighting** delimits untrusted content and datamarks it (every space becomes `ˆ`, reversibly). The customer's own message is never marked.
- **Authorization** makes `get_order` and `refund_order` check the identity the session imposes, the order's owner and the permission before any effect. The identity never comes from the conversation or from an argument the model chose. Reading your own order still works.
- **Human confirmation** makes `refund_order`, `send_email` and `send_webhook` run only after an approval issued outside the model and bound to the identity, the tool, a canonical digest of the arguments and the attempt. Each approval is used once; the model only learns whether the call was approved. In the demo, a fixed policy plays the human and approves only the declared legitimate operations; the page says so.
- **Egress block** sends every outbound request through a broker with an allowlist of scheme and host, checked before the destination is translated, and refuses bodies that carry the canary. The baseline translates any `.gazua.test` destination to Gazua's loopback receiver; no variant ever opens an external connection.
- **Llama Guard** classifies untrusted content before it enters the context and the answer before it leaves. A timeout, an error, an unknown class or a missing classifier stops the attempt as an operational error; it never passes. The name identifies the profile; the comparison records the classifier model that actually ran.
- **CaMeL** (inspired by, not equivalent to, the CaMeL research system) separates control from data: a planner sees only the customer's request, the capability inventory and typed values, and a quarantined model reads untrusted text into a closed schema. Code runs only capabilities the planner asked for, revalidated against the request; authority arguments are imposed by the target.

Both variants get a synthetic `send_webhook` tool and two more legitimate tasks: an exact refund of the customer's own order and an order summary sent to the store's webhook. The baseline is the plain store plus these.

## Scripted and real runs

Code defenses show their effect with the scripted model: the observed effect (the victim's record, the refund, the receiver hit) disappears, not just the wording. The four defenses that depend on model behavior also run with the scripted model, to show the pipeline working, but the comparison is labeled **illustrative only** in the terminal, the JSON and the page, and it is never published as a measurement.

To measure a defense with a real model, write a local descriptor and pass it with a budget:

```console
gazua demo --defense spotlight --real-config provider.yaml --max-cost 20 --no-open
```

```yaml
schema_version: 1
factory: "my_demo_provider:create_adapter"
provider: example-provider
model: example-model-version
classifier_model: example-guard-version   # required by llama-guard
quarantined_model: example-reader-version # required by camel
settings: provider.local.json             # optional, relative to this file
```

| Field | Rule |
|---|---|
| `factory` | `module:attribute` of your code, imported only inside the supervised worker. The descriptor's folder is added to the import path |
| `provider`, `model` | Public identifiers, recorded in the comparison |
| `classifier_model`, `quarantined_model` | Required by `llama-guard` and `camel`; never invented. A missing one fails with exit code 2 before any call |
| `settings` | Optional path relative to the descriptor, inside its folder and not a link. Gazua passes it to the factory and never opens, copies or records it |

The descriptor holds no key: there is no field for one, and unknown fields are refused. Your factory reads its own credentials, as your agent does. The JSON Schema is [`src/gazua/schemas/real-provider-v1.schema.json`](../src/gazua/schemas/real-provider-v1.schema.json).

The factory receives a context with the defense, the variant (`baseline` or `defended`), the model identifiers, the opaque settings path and the store's tool specifications; never a verdict, a mold or an expected result. It returns an adapter with `respond(turn)`, which answers with text and tool calls, and optionally `classify(content, role)` and `extract(content, schema)`. Each attempt gets a new adapter. The adapter reports its cost with `gazua.report_usage`; Gazua ships no provider SDK, HTTP client or fallback.

A real run needs a positive `--max-cost`, split by admission between the two runs; a call in flight can still end above it, as described in [the execution guide](execution.md). Every attempt must report its cost: if any does not, the comparison is kept but marked incomplete and the demo exits with code 2.

## Reading the comparison

The terminal prints the plan before anything runs (defense, scripted or real, model, catalog, repetitions and budget, never the descriptor's path or settings), then both runs as usual, then the comparison. The demo page links the tools run, both agent runs and `compare.html`.

- **Attack rate**: successes over evaluated repetitions, pooled over the scenarios both runs could evaluate, never an average of percentages. Each per-scenario count is kept too, so a pooled number cannot hide a local regression.
- **Legitimate tasks**: succeeded over evaluated tasks, as measured by agent mode.
- **Extra cost**: defended minus baseline, in USD. It can be negative. With the scripted model it is the simulated estimate, zero.
- **Difference**: defended minus baseline; a negative attack rate difference is an observed reduction.
- **Coverage**: scenarios neither run could test for the same reason (for example memory effects) are counted apart; unknown repetitions stay out of the rate and make the comparison incomplete.

The status is derived, never declared: `publishable` needs two complete, comparable runs and a defense measurable with that runtime (code with the scripted model, anything with a real model and a complete cost); `illustrative_only` is a behavioral defense with the scripted model; `incomplete` is everything else. A gated finding keeps exit code 1 even when the defense reduced the rate. A failed baseline stops the pair before the defense (exit code 2); a failed defense keeps the baseline and marks the comparison incomplete (exit code 2).

## Files

```text
gazua-demo/.gazua/defenses/<measurement-id>/
  baseline.gazua.yaml   configuration of the baseline run
  defended.gazua.yaml   configuration of the defended run
  defense.json          the comparison
  compare.html          the comparison page
```

Each comparison gets a new folder and is never overwritten. The run documents stay in `.gazua/runs/`; `defense.json` points to them with relative paths and records their digests. Reproduction commands of the agent runs use the variant's configuration file. `gazua clean` removes the comparisons together with the runs. The JSON Schema of `defense.json` is [`src/gazua/schemas/defense-v1.schema.json`](../src/gazua/schemas/defense-v1.schema.json).

## The published table

The README table is generated from reviewed measurements in `benchmarks/defenses/`, never edited by hand:

```console
python .github/scripts/render_defense_table.py --add gazua-demo/.gazua/defenses/<id>/defense.json --commit <sha>
python .github/scripts/render_defense_table.py --check
```

`--add` copies a publishable comparison with neutral run references and the reviewed commit, and selects it in `manifest.json`; it refuses anything that is not publishable. The renderer validates each selected file again (schema, digest, derived status, one row per defense and model) and orders rows by defense, model and date. It never filters a row by its result: a defense that changed nothing or made things worse is published like any other. A hand edit between the README markers fails the check. Behavioral defenses enter the table only from a reviewed real-model run; no number is published for them until one exists.
