# opencode config (`office.json`)

JSON has no comments, so the per-key notes are here. [A] means assumed: the key was not checked against current
opencode docs or a live binary. Sources: opencode.ai/docs/providers and /docs/config, read on 21 Dec 2026 through a
summarising fetch, not verbatim. opencode is not installed here.

## OpenRouter through keyproxy (added with `keyproxy/`)

```json
"providers": {"openrouter": {"settings": {"baseURL": "http://127.0.0.1:9081/openrouter/v1",
                                          "apiKey": "office-keyproxy-injects-the-real-key"}}}
```

| Key | Status |
|---|---|
| `providers` (plural, top level), keyed by provider id | matches the current docs (summarised fetch), where `providers.openrouter.settings.baseURL` is the documented way to point the built-in OpenRouter provider at a gateway; keep the native package (no `package` key). [A] against whatever opencode release is actually installed |
| `settings.baseURL` | matches the current docs (same example), [A] against the installed release. keyproxy maps `/openrouter/v1/...` to `https://openrouter.ai/api/v1/...` |

`office.json` now mixes two schema generations: `providers` from the current docs, and `tools` plus `permission`
from the older shape that `tests/test_launchers.py` asserts. No single opencode release is known to accept the whole
file.
| `settings.apiKey` | [A] the docs show `settings.apiKey` only for the Ollama and Bifrost providers. It is here so the built-in provider starts without `OPENROUTER_API_KEY` in the seat. The value is a placeholder, and keyproxy strips whatever Authorization the seat sends |
| model ids | `OFFICE_MODEL=openrouter/<vendor>/<model>` [A]: the `<provider id>/<model>` form is documented, and the nested slash for OpenRouter ids is assumed |
| per-request OpenRouter `provider` routing (`order`, `allow_fallbacks`, `data_collection`, `zdr`) | [A] not documented for opencode. The docs list a per-model `body` (merged into request bodies, shown inside `variants`) and `headers`, but don't say whether `body` reaches OpenRouter as-is. Unneeded if the key's guardrail enforces ZDR and the provider allow-list (see `keyproxy/README.md`) |

## Existing keys: a risk found while doing this (not changed here)

The current docs list `permissions` (plural), `policies`, `providers`, `agents` and `plugins`. They do not list
`tools` or `permission` (singular), which `office.json` uses to turn the built-in tools off. Those docs also don't
mention `OPENCODE_CONFIG`, which `office-launch` relies on. If this opencode release ignores or rejects the old keys,
the "built-ins off" guarantee for opencode seats doesn't hold. Before using an opencode seat, install opencode, check
that the config loads, and check that a built-in tool is refused (see `launchers/README.md`). Then move `tools` and
`permission` to `permissions` or `policies` as the docs describe. `tests/test_launchers.py` asserts the old keys and
would need the same change.

The docs also describe a `policies` key, with `provider.use` allow and deny rules, that could restrict a seat to the
`openrouter` provider only. It isn't used here [A].
