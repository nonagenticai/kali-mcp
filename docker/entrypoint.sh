#!/bin/bash
set -e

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
echo "[*] Starting MCP gateway on port 8000..."
exec supergateway \
    --stdio "mcp-server --server http://localhost:5000" \
    --port 8000 \
    --outputTransport streamableHttp
