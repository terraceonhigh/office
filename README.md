# Office

An open-source control plane for AI agent seats.

- The agent is everything outside the model.
- Each seat runs in its own container, and its only tool is `office.bash` over MCP.
- A gateway checks every call against per-seat policy, requires approvals bound to the exact request, and keeps an audit log.

See [docs/DESIGN.md](docs/DESIGN.md) for the full design and [docs/V1-SCOPE.md](docs/V1-SCOPE.md) for what v1 builds.

Status: v1 under construction.
