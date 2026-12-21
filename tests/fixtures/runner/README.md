# Runner fixtures (recorded shapes, placeholder content)

Event streams replayed by the fake `claude` / `codex` in `tests/test_runner.py`. Every text, id, model and time is
a placeholder (`TEXT`, `SESSION`, `THREAD`, `MODEL`, epoch `1900000000`); no conversation content was copied.

Where each shape comes from (21 Dec 2026, offline):
- codex exec --json event names `thread.started`, `turn.started`, `turn.completed`, `turn.failed`, `item.*`,
  `error`: present in the codex 0.172.0 binary. `turn.failed.error.message` / `error.message` field names and the
  `usage` body: [A] (from upstream exec docs as remembered, not observed live).
- codex `rate_limits` body (`primary`/`secondary` `used_percent`, `window_minutes`, `resets_at`): copied in
  structure from local `~/.codex/sessions` rollout `event_msg`/`token_count` records. Whether `exec --json` emits it
  at all is [A]; the classifier also accepts it at the top level.
- codex error texts ("You've hit your usage limit", "401 Unauthorized", "stream disconnected ... 503",
  "ran out of room in the model's context window"): [A].
- claude stream-json `system/init`, `assistant`, `result` (`subtype`, `is_error`, `result`): [A] shape as
  documented for `claude -p --output-format stream-json`. `stream-json requires --verbose` was confirmed with the
  2.1.353 binary.
- claude `assistant.error` values `authentication_failed`, `rate_limit`, `server_error`, `billing_error`: seen as
  the top-level `error` field on API-error assistant records in local Claude Code transcripts (`authentication_failed`
  observed; the others [A]).
- claude `rate_limit_event` / `rate_limit_info` with `status` (`allowed`/`allowed_warning`/`rejected`),
  `utilization` (0..1) and `resetsAt` (unix s): names present in the 2.1.353 binary and its help text; the
  exact nesting is [A]. `system/api_retry` fields: [A].
- claude usage-limit result text `"Claude AI usage limit reached|<epoch>"` and `"Invalid API key · Please run
  /login"`: [A] (historic CLI wording).
- `codex_recovered_task.jsonl`, `claude_recovered_task.jsonl` (added 21 Dec 2026): composed from the shapes above,
  not a single recorded run. A transient error event (codex `error` "stream disconnected", claude `assistant`
  `error: server_error`) the harness carried on from, followed by a final task failure (`turn.failed` context
  window, `result` `error_max_turns`). Whether a harness really emits a transient error and then keeps going in
  one launch is [A]; the classifier must not let it outrank the final failure either way.
- stderr lines in `tests/test_runner.py` CASES (`ERROR ...`, `Error: ...`, `WARN ...`): placeholder text in the
  shape of a harness's own error line [A]; no stderr was recorded live.
- Refusal fixtures (added 21 Dec 2026, synthetic): `claude_refusal.jsonl` puts `stop_reason: "refusal"` (a
  documented Messages API stop reason) on the stream-json `assistant` message; that claude -p carries it there, and
  then still ends with `result/success`, is [A]. `claude_refusal_policy.jsonl` uses the CLI's "appears to violate our
  Usage Policy" error text [A: wording as remembered]. `codex_refusal.jsonl` (a `content_filter` / usage-policy
  `turn.failed`) and `codex_refusal_item.jsonl` (an item of type `refusal`, after the Responses API `refusal`
  content type) are [A]: no codex refusal was observed.
