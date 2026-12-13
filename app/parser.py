"""Parse email authentication results from raw RFC 5322 message headers.

This is a header-analysis utility, not a cryptographic SPF/DKIM/DMARC verifier.
It trusts only the Authentication-Results field selected by the user/operator.
"""
from email import policy
from email.parser import BytesParser
from email.utils import parseaddr
import re


AUTH_METHODS = ("spf", "dkim", "dmarc")
VALID_RESULTS = {
    "pass", "fail", "softfail", "neutral", "none", "temperror",
    "permerror", "policy", "bestguesspass"
}


def _clean_domain(value):
    if not value:
        return None
    value = value.strip().strip('"').strip().lower().rstrip(".")
    if value.startswith("smtp."):
        value = value[5:]
    return value or None


def _parse_auth_clause(clause):
    """Parse one authserv-id method=result clause and its key=value properties."""
    clause = clause.strip()
    match = re.match(r"(?i)^(spf|dkim|dmarc)\s*=\s*([a-z0-9_-]+)", clause)
    if not match:
        return None
    method = match.group(1).lower()
    result = match.group(2).lower()
    if result not in VALID_RESULTS:
        result = "unknown"
    tail = clause[match.end():]
    props = {}
    for prop_match in re.finditer(
        r'(?i)([a-z][a-z0-9_.-]*)\s*=\s*("(?:[^"\\]|\\.)*"|[^\s;]+)',
        tail
    ):
        props[prop_match.group(1).lower()] = prop_match.group(2).strip('"')
    domain = props.get("header.d") or props.get("smtp.mailfrom") or props.get("header.from")
    return {
        "method": method,
        "result": result,
        "domain": _clean_domain(domain),
        "properties": props,
        "raw": clause
    }


def _split_auth_results(value):
    # Semicolon separates authserv-id / method clauses. Commas are uncommon
    # inside Authentication-Results but can separate multiple method clauses.
    return [part.strip() for part in re.split(r";(?=(?:[^']|'[^']*')*$)", value) if part.strip()]


def _get_header_values(message, name):
    return [str(v) for v in message.get_all(name, [])]


def parse_raw_headers(raw_text):
    if not isinstance(raw_text, str) or not raw_text.strip():
        raise ValueError("Please provide a non-empty raw email header.")

    raw_bytes = raw_text.replace("\r\n", "\n").replace("\r", "\n").encode("utf-8", "replace")
    # Only parse the header section; accepting a full .eml is also supported.
    header_blob = raw_bytes.split(b"\n\n", 1)[0]
    message = BytesParser(policy=policy.default).parsebytes(header_blob + b"\n\n")

    from_value = str(message.get("From", ""))
    from_address = parseaddr(from_value)[1]
    from_domain = _clean_domain(from_address.rsplit("@", 1)[1]) if "@" in from_address else None
    return_path = str(message.get("Return-Path", ""))
    return_address = parseaddr(return_path)[1]
    return_domain = _clean_domain(return_address.rsplit("@", 1)[1]) if "@" in return_address else None

    auth_results = _get_header_values(message, "Authentication-Results")
    received_spf = _get_header_values(message, "Received-SPF")
    dkim_signatures = _get_header_values(message, "DKIM-Signature")

    parsed = []
    authserv_ids = []
    for value in auth_results:
        chunks = _split_auth_results(value)
        if chunks:
            authserv_ids.append(chunks[0].split()[0])
        for clause in chunks[1:]:
            record = _parse_auth_clause(clause)
            if record:
                parsed.append(record)

    # Some providers publish SPF only in Received-SPF.
    for value in received_spf:
        match = re.search(r"(?i)\b(pass|fail|softfail|neutral|none|temperror|permerror)\b", value)
        if match and not any(x["method"] == "spf" for x in parsed):
            props = {}
            for key, val in re.findall(r"(?i)([a-z][a-z0-9_-]*)=(\"[^\"]+\"|\S+)", value):
                props[key.lower()] = val.strip('"')
            parsed.append({
                "method": "spf",
                "result": match.group(1).lower(),
                "domain": _clean_domain(props.get("envelope-from")),
                "properties": props,
                "raw": value
            })

    summary = {}
    for method in AUTH_METHODS:
        candidates = [x for x in parsed if x["method"] == method]
        # Prefer the first result from the selected trusted receiver header.
        summary[method] = candidates[0] if candidates else {
            "method": method, "result": "none", "domain": None,
            "properties": {}, "raw": ""
        }

    spf_domain = summary["spf"].get("domain") or return_domain
    dkim_domain = summary["dkim"].get("domain")
    dmarc_domain = summary["dmarc"].get("domain") or from_domain

    # Relaxed alignment compares organizational domains in a production DMARC
    # evaluator. Here we provide a transparent exact-domain hint only.
    alignment = {
        "spf_exact_from_domain": bool(from_domain and spf_domain and from_domain == spf_domain),
        "dkim_exact_from_domain": bool(from_domain and dkim_domain and from_domain == dkim_domain),
        "note": "Exact-domain hints only; relaxed organizational-domain alignment is not calculated."
    }

    return {
        "from": from_value,
        "from_domain": from_domain,
        "return_path": return_path,
        "return_path_domain": return_domain,
        "authserv_ids": authserv_ids,
        "authentication_results_headers": auth_results,
        "received_spf_headers": received_spf,
        "dkim_signature_present": bool(dkim_signatures),
        "dkim_signature_headers": dkim_signatures,
        "results": summary,
        "alignment": alignment,
        "warnings": _build_warnings(auth_results, summary, from_domain)
    }


def _build_warnings(auth_headers, summary, from_domain):
    warnings = []
    if not auth_headers:
        warnings.append(
            "No Authentication-Results header found. Results cannot be confirmed from this header alone."
        )
    if not from_domain:
        warnings.append("Could not extract a valid domain from the From header.")
    if auth_headers:
        warnings.append(
            "Treat Authentication-Results as trustworthy only when it was added by your receiving mail system; attackers can inject forged copies."
        )
    if summary["dmarc"]["result"] == "none":
        warnings.append("No DMARC result was parsed. Check the receiver's Authentication-Results field.")
    if summary["dkim"]["result"] == "pass" and not summary["dkim"].get("domain"):
        warnings.append("DKIM passed but no signing domain (header.d) was parsed.")
    return warnings
