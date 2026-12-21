"""Generate the ExtMcp gRPC stubs from the vendored proto into gate/_gen/ (build time, not committed).

Needs grpcio-tools (Apache-2.0), build time only: it is the official protoc bundle for Python.
Usage: python -m gate.build_stubs
"""
from __future__ import annotations

import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
PROTO_DIR = HERE / "_vendor" / "agentgateway"
OUT = HERE / "_gen"


def build() -> Path:
    from grpc_tools import protoc
    import grpc_tools
    include = Path(grpc_tools.__file__).resolve().parent / "_proto"     # google/protobuf/struct.proto
    OUT.mkdir(exist_ok=True)
    rc = protoc.main(["protoc", f"-I{PROTO_DIR}", f"-I{include}", f"--python_out={OUT}",
                      f"--grpc_python_out={OUT}", str(PROTO_DIR / "ext_mcp.proto")])
    if rc != 0:
        raise SystemExit(f"protoc failed with exit code {rc}")
    return OUT


if __name__ == "__main__":
    print(build(), file=sys.stderr)
