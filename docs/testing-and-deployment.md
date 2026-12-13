# Testing and Deployment

## Controlled test plan

1. Use a domain you control and a mailbox at an independent receiving provider.
2. Publish SPF and DKIM DNS records using values supplied by your sending provider.
3. Configure the provider/MTA to sign outgoing mail with the published DKIM selector.
4. Publish DMARC with `p=none` and a valid aggregate-report mailbox.
5. Send a test message to the independent mailbox.
6. Open the received message's **original/raw source** and inspect `Authentication-Results`, `Received-SPF`, `DKIM-Signature`, `From`, and `Return-Path`.
7. Paste the header into the web tool or save it and run the CLI.
8. Confirm that SPF and DKIM pass and at least one passing mechanism aligns with the visible From domain.
9. Review DMARC aggregate reports over an appropriate observation period before moving to `quarantine`, then `reject`.

Do not send spoofed messages to third parties or test domains you do not control. Use an authorized lab mailbox and follow provider terms.

## Sample header for local parser testing

```text
From: Alice Example <alice@example.com>
Return-Path: <bounce@example.com>
Authentication-Results: mx.receiver.test; spf=pass smtp.mailfrom=example.com; dkim=pass header.d=example.com header.s=s2026; dmarc=pass header.from=example.com
DKIM-Signature: v=1; a=rsa-sha256; d=example.com; s=s2026; c=relaxed/relaxed; h=from:to:subject; bh=EXAMPLE; b=EXAMPLE
```

The sample is synthetic and is not a real cryptographic signature.

## Production deployment

- Do not use Flask's built-in development server in production.
- Run behind a production WSGI server (for example, Gunicorn or Waitress) and HTTPS reverse proxy.
- Restrict access with authentication if hosted beyond localhost.
- Keep request size limits, rate limits, dependency updates, and security headers.
- Avoid logging raw headers: they may contain addresses, message IDs, routing data, and other sensitive metadata.
- Use a trusted receiver's Authentication-Results header; do not trust arbitrary header text supplied by an unknown sender.
