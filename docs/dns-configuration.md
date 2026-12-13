# SPF, DKIM, and DMARC DNS Configuration

Use a domain you own and a mail service authorized to send for it. DNS values below are examples only. Obtain the exact sending hosts, IPs, and DKIM public key from your provider.

## 1. SPF

SPF is published as a TXT record at the domain's DNS name.

Example when a domain sends only through a provider that documents the `include` mechanism:

```dns
example.com.  TXT  "v=spf1 include:spf.mailprovider.example -all"
```

If the organization also sends from a fixed, documented IPv4 address:

```dns
example.com.  TXT  "v=spf1 ip4:203.0.113.25 include:spf.mailprovider.example -all"
```

- Replace the example IP and provider include with values supplied by your real provider.
- Publish **one SPF record** per domain; combine authorized mechanisms into that record.
- Start with `~all` (softfail) during inventory if necessary, then move to `-all` after confirming all legitimate senders.
- SPF checks the SMTP envelope identity (MAIL FROM / Return-Path), not necessarily the visible From address.
- SPF has a DNS lookup limit of 10 mechanisms that cause lookups; avoid excessive nested includes.

## 2. DKIM

Generate a 2048-bit RSA key pair:

```bash
chmod +x scripts/generate_dkim_keys.sh
./scripts/generate_dkim_keys.sh s2026
```

The script creates:
- `dkim-keys/s2026.private` — private signing key. Keep it in the mail provider or a secrets manager. Never publish or commit it.
- `dkim-keys/s2026.public.pem` — public key.

Publish the public key as a TXT record at:

```dns
s2026._domainkey.example.com. TXT "v=DKIM1; k=rsa; p=<PUBLIC_KEY_BODY>"
```

Replace `<PUBLIC_KEY_BODY>` with the one-line base64 public key printed by the script. DNS providers may split long TXT strings into quoted chunks; the concatenated TXT value must be correct.

**Signing outgoing email:** configure your MTA or email service to sign messages using the private key and selector `s2026`, with a signing domain (d=) aligned to your visible From domain. This project generates keys but does not implement an SMTP server or DKIM signing MTA. Use the provider's DKIM configuration or a controlled mail server such as Postfix with an appropriate DKIM signer.

## 3. DMARC

Start in monitoring mode:

```dns
_dmarc.example.com. TXT "v=DMARC1; p=none; rua=mailto:dmarc-reports@example.com; adkim=r; aspf=r; pct=100"
```

- `p=none`: collect reports without requesting quarantine/rejection.
- `rua`: aggregate report destination. Use a mailbox or reporting service configured to receive DMARC XML reports.
- `adkim=r` and `aspf=r`: relaxed alignment; this is commonly used for initial deployment.
- Ensure the report address exists and can receive reports.

After inventorying all legitimate senders, fixing SPF/DKIM alignment, and reviewing aggregate reports, move gradually to enforcement:

```dns
_dmarc.example.com. TXT "v=DMARC1; p=quarantine; rua=mailto:dmarc-reports@example.com; adkim=r; aspf=r; pct=25"
```

Increase `pct` after observing results, then progress to:

```dns
_dmarc.example.com. TXT "v=DMARC1; p=reject; rua=mailto:dmarc-reports@example.com; adkim=r; aspf=r; pct=100"
```

Do not enforce until all legitimate sources (marketing platforms, ticketing systems, CRMs, scanners, cloud apps, and third-party senders) have been inventoried and aligned.

## 4. Verify DNS

Use:

```bash
dig TXT example.com
dig TXT s2026._domainkey.example.com
dig TXT _dmarc.example.com
```

Or use `nslookup -type=TXT` on systems without `dig`. DNS propagation can take time depending on TTL and provider behavior.

## 5. Alignment in brief

DMARC passes when at least one of these is true:
- SPF passes and the authenticated MAIL FROM domain aligns with the visible RFC5322.From domain; or
- DKIM passes and at least one valid DKIM signature's `d=` domain aligns with the visible From domain.

Relaxed alignment permits organizational-domain alignment; strict alignment requires exact domain matching. This lab's UI reports exact-domain hints only and does not implement the full public-suffix organizational-domain algorithm.
