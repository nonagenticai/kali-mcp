#!/bin/bash
set -e

# This script runs under tini as PID 1 (see Dockerfile ENTRYPOINT). tini reaps the
# orphaned MCP child processes that supergateway's shell-spawned process groups leave
# reparented to PID 1.

# Ensure the working directory exists when /tmp is a fresh emptyDir
# (readOnlyRootFilesystem deploys mount writable scratch volumes there).
mkdir -p /tmp/workspace

# Start the Kali API server (Flask on port 5000)
kali-server-mcp --ip 127.0.0.1 --port 5000 &

# Wait until the API is healthy
echo "[*] Waiting for Kali API server on port 5000..."
until curl -sf http://localhost:5000/health > /dev/null 2>&1; do
    sleep 1
done
echo "[+] Kali API server is ready"

# Expose MCP via Streamable HTTP. No --cors: MCP clients are not browsers, and
# the gateway is fronted by the licence gate at the Istio ingress.
#
# supergateway spawns --stdio through `/bin/sh -c` (shell: true, detached: true) for
# each request. `exec` makes dash replace itself with mcp-server/python3 instead of
# forking a grandchild that would be orphaned to PID 1 when supergateway ends the child.
echo "[*] Starting MCP gateway on port 8000..."
exec supergateway \
    --stdio "exec mcp-server --server http://localhost:5000" \
    --port 8000 \
    --outputTransport streamableHttp
