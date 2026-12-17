FROM kalilinux/kali-rolling

RUN apt-get update && \
    apt-get install -y --no-install-recommends \
    # --- MCP Server & Runtime ---
    mcp-kali-server \
    nodejs \
    npm \
    tini \
    # --- Core Utilities ---
    curl \
    wget \
    libcap2-bin \
    net-tools \
    iputils-ping \
    perl \
    libnet-ssleay-perl \
    dnsutils \
    whois \
    # --- Port Scanning & Network Discovery ---
    nmap \
    masscan \
    arp-scan \
    netcat-traditional \
    # --- OSINT & Reconnaissance ---
    whatweb \
    theharvester \
    fierce \
    dnsrecon \
    amass \
    sublist3r \
    wafw00f \
    # --- Web Application Testing ---
    gobuster \
    dirb \
    nikto \
    ffuf \
    wfuzz \
    commix \
    arjun \
    nuclei \
    wpscan \
    # --- Network & AD Pentesting ---
    enum4linux \
    crackmapexec \
    smbclient \
    impacket-scripts \
    responder \
    snmp \
    tcpdump \
    tshark \
    # --- Exploitation ---
    sqlmap \
    hydra \
    exploitdb \
    # --- Password & Hash Cracking ---
    john \
    hashcat \
    hash-identifier \
    cewl \
    crunch \
    # --- Forensics & Reverse Engineering ---
    binwalk \
    foremost \
    steghide \
    libimage-exiftool-perl \
    # --- Wordlists ---
    seclists \
    wordlists \
    && apt-get clean && rm -rf /var/lib/apt/lists/*

# Ensure rockyou.txt is present and decompressed at the canonical path.
# The `wordlists` package ships it gzipped; several tools/prompts expect the
# plaintext file at /usr/share/wordlists/rockyou.txt.
RUN if [ -f /usr/share/wordlists/rockyou.txt.gz ]; then \
        gunzip -k /usr/share/wordlists/rockyou.txt.gz; \
    fi && \
    if [ ! -f /usr/share/wordlists/rockyou.txt ] && \
       [ -f /usr/share/seclists/Passwords/Leaked-Databases/rockyou.txt.tar.gz ]; then \
        tar -xzf /usr/share/seclists/Passwords/Leaked-Databases/rockyou.txt.tar.gz \
            -C /usr/share/wordlists/; \
    fi

# Refresh offline exploit/vuln databases at build time so runs don't depend on
# whatever the apt snapshot shipped.
RUN searchsploit -u || true && \
    nuclei -update-templates || true

RUN npm install -g supergateway

# tini is PID 1 and reaps adopted orphans. supergateway's default streamableHttp mode is
# stateless (one child per MCP request), spawned with `shell: true, detached: true`:
# Node's direct child is `/bin/sh -c "mcp-server ..."`, and dash forks `python3 client.py`
# instead of exec'ing it. When the request ends supergateway signals the process group;
# Node reaps the sh but the orphaned python3 is reparented to PID 1 and node never
# wait()s it, leaving one permanent zombie per MCP request (measured 2026-12-17 in a
# fresh pod: ~50 zombies; 8 requests grew the count 56 -> 64). tini as PID 1 adopts and
# reaps them.
RUN command -v tini && test -x /usr/bin/tini && /usr/bin/tini -- /bin/true

# kali-rolling ships OpenSSL 3.6, which no longer supports SSLv3 — but Kali's wide-compatibility
# profile (included from /etc/ssl/openssl.cnf and selected by `ssl_conf = ssl_sect`) still sets
# `MinProtocol = SSLv3`. Any TLS init in a libssl consumer then aborts: dig exits 134
# ("isc__tls_initialize(): RUNTIME_CHECK(OPENSSL_init_ssl(opts, NULL) == 1) failed") and core-
# dumps, while `openssl` itself keeps working, so the image looks healthy (measured 2026-12-10 in
# the deployed kali-mcp pod, image sha-3900702). Raising the floor to TLSv1 keeps the profile's
# SECLEVEL=0 weak-cipher intent for every protocol libssl still supports.
RUN sed -i 's/^MinProtocol = SSLv3$/MinProtocol = TLSv1/' /etc/ssl/kali.cnf && \
    ! grep -q '^MinProtocol = SSLv3$' /etc/ssl/kali.cnf && \
    grep -q '^MinProtocol = TLSv1$' /etc/ssl/kali.cnf

# The Kali nmap binary ships file capabilities including cap_net_bind_service.
# The deployed container drops ALL capabilities and adds only NET_RAW/NET_ADMIN;
# execve rejects a file whose requested caps are not in the bounding set with
# EPERM, so nmap could not start. Keep only the capabilities the pod grants.
RUN setcap cap_net_admin,cap_net_raw=eip /usr/lib/nmap/nmap && \
    getcap /usr/lib/nmap/nmap | grep -q 'cap_net_admin,cap_net_raw=eip' && \
    ! getcap /usr/lib/nmap/nmap | grep -q 'cap_net_bind_service'

# Abuse hardening for the packaged mcp-kali-server Flask backend (bounded command
# output, concurrency caps, process-group timeouts, request limits, no CORS) plus
# its runtime self-test. The patcher fails the build if upstream code moves.
COPY patch_server.py test_server.py /opt/kali-mcp-hardening/
RUN python3 /opt/kali-mcp-hardening/patch_server.py

COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh

RUN mkdir -p /tmp/workspace
WORKDIR /tmp/workspace

EXPOSE 8000

HEALTHCHECK --interval=10s --timeout=5s --start-period=30s --retries=5 \
  CMD curl -sf http://localhost:5000/health || exit 1

ENTRYPOINT ["/usr/bin/tini", "--", "/entrypoint.sh"]
