"""Office gate: per-seat policy, argument checks, caps, approvals and audit for agentgateway (SPEC section 3).

gate.core, gate.policy and gate.store are stdlib only. gate.extmcp_server (grpcio/protobuf) is the
only module with third-party dependencies, and nothing here imports it.
"""
