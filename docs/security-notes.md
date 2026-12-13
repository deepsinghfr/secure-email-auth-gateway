# Security Notes and Technical Scope

## What this application does
It parses raw RFC 5322 header fields and displays the authentication verdicts reported in `Authentication-Results` or `Received-SPF`. It extracts visible From and Return-Path domains, notes the presence of a DKIM-Signature header, and gives exact-domain alignment hints.

## What it does not do
- It does not perform an SPF evaluation against the sending IP and live DNS.
- It does not verify DKIM cryptographic signatures or canonicalization.
- It does not retrieve DMARC DNS policy or calculate full relaxed organizational-domain alignment.
- It does not sign outbound messages or run an SMTP server.
- It cannot establish that an `Authentication-Results` header is genuine.

A full production gateway needs trusted SMTP ingress, trusted-header boundary handling (remove untrusted inbound Authentication-Results fields before adding its own), SPF evaluation using the connecting IP and MAIL FROM/HELO identity, DKIM signature verification over canonicalized headers/body, DMARC policy/alignment evaluation, DNS caching and timeout handling, reputation/rate controls, and operational monitoring.

## Safe handling
Treat raw headers as potentially sensitive. Process locally where possible, limit input size, avoid persistent storage, do not log raw content, and use TLS plus access controls for hosted deployments.
