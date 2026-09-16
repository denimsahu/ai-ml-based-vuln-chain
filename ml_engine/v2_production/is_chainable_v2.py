"""
is_chainable_v2.py — V2 labeling function, rewritten to actually branch on the
8 raw CVSS sub-metrics rather than carrying them as decorative unused features.

Each rule below is annotated with WHY it uses the specific sub-metric it uses,
so this doubles as report material for "how V2's rules differ from V1's."
"""

# Ordinal encodings agreed in the schema design step (rank-based, not the
# official CVSS sub-weights, for time's sake).
AV_RANK = {"PHYSICAL": 0, "LOCAL": 1, "ADJACENT_NETWORK": 2, "NETWORK": 3}
CIA_RANK = {"NONE": 0, "LOW": 1, "HIGH": 2}
PR_RANK = {"HIGH": 0, "LOW": 1, "NONE": 2}


def grants_credential_material(vuln: dict) -> bool:
    """Heuristic: does this vuln plausibly hand the attacker something
    (data, a modified state, a token) usable to satisfy ANOTHER vuln's
    privileges_required barrier?

    Uses confidentiality (info disclosure -> credentials/tokens leaked) OR
    integrity (attacker can modify state -> e.g. flip their own role/flag)
    at HIGH impact. This replaces V1's guessed 'privilege == admin' context
    field with a signal derived from the vuln's actual real-world impact.
    """
    return (
        CIA_RANK[vuln["confidentiality"]] >= CIA_RANK["LOW"]
        or CIA_RANK[vuln["integrity"]] == CIA_RANK["HIGH"]
    )


def crosses_trust_boundary(vuln: dict) -> bool:
    """CVSS Scope=CHANGED is NVD's own signal that exploiting this vuln
    reaches beyond its own vulnerable component. That is close to a formal
    definition of 'this is a plausible stepping stone into something else.'
    """
    return vuln["scope"] == "CHANGED"


def is_chainable_v2(vulnA: dict, vulnB: dict, same_target: bool) -> bool:
    """
    vulnA, vulnB: dicts with keys matching the V2 per-vuln schema:
        type, attack_vector, attack_complexity, privileges_required,
        user_interaction, scope, confidentiality, integrity, availability,
        input_type, exposes_session
    same_target: renamed from V1's 'same_scope' to avoid colliding with the
        CVSS 'scope' field now that it's a real feature (see design note).
    """
    # --- Hard gate, unchanged from V1 (just renamed) ---
    if not same_target:
        return False

    tA, tB = vulnA["type"], vulnB["type"]

    # --- Rule 1: File Upload -> LFI/RCE style chains ---
    # V1 fired on type-pair alone. V2 adds a sanity gate: a File Upload
    # vuln that doesn't even reach HIGH integrity impact probably isn't a
    # "write arbitrary file -> get code exec" case (could be a harmless
    # avatar upload). This uses the real granularity to filter out
    # type-matches that don't actually look dangerous enough to chain.
    if {tA, tB} == {"File Upload", "LFI"}:
        upload_vuln = vulnA if tA == "File Upload" else vulnB
        if CIA_RANK[upload_vuln["integrity"]] == CIA_RANK["HIGH"]:
            return True

    # --- Rule 2: XSS -> session hijack ---
    # V1 used only a hand-set exposes_session flag. V2 requires the XSS
    # instance to ALSO show Scope=CHANGED — CVSS's own signal that this
    # particular XSS crosses the browser/app trust boundary, which is
    # exactly what session hijack requires. (Empirically 75% of real XSS
    # CVEs are Scope=CHANGED, so this is a real, non-trivial filter, not
    # a rule that always fires.)
    if "XSS" in (tA, tB):
        xss_vuln = vulnA if tA == "XSS" else vulnB
        other = vulnB if tA == "XSS" else vulnA
        if crosses_trust_boundary(xss_vuln) and other["exposes_session"] == 1:
            return True

    # --- Rule 3: privilege escalation chains (generalized) ---
    # V1: "SQLi + (either privilege == admin)" — used a hand-guessed
    # context field. V2 replaces the guess with a real mechanism: does
    # EITHER vuln plausibly grant credential material (via real
    # confidentiality/integrity impact) that would satisfy the OTHER
    # vuln's actual privileges_required barrier? This generalizes beyond
    # just SQLi to any type pair where this mechanism plausibly applies.
    if {tA, tB} & {"SQLi", "IDOR"}:
        for grantor, target in ((vulnA, vulnB), (vulnB, vulnA)):
            if (
                grants_credential_material(grantor)
                and PR_RANK[target["privileges_required"]] <= PR_RANK["LOW"]
            ):
                return True

    # --- Rule 4: SSRF pivoting inward ---
    # V1: type-pair only (SSRF + File Upload/LFI). V2 adds: SSRF
    # instances that show Scope=CHANGED are the ones reaching into
    # internal services (empirically SSRF is CHANGED 53% of the time,
    # notably higher than most types) — that's the mechanistic reason
    # SSRF can pivot into a File Upload/LFI target at all.
    if "SSRF" in (tA, tB) and ({tA, tB} & {"File Upload", "LFI"}):
        ssrf_vuln = vulnA if tA == "SSRF" else vulnB
        if crosses_trust_boundary(ssrf_vuln):
            return True

    # --- Rule 5: CSRF + Weak Session Handling ---
    # V1: type-pair only. V2 adds a real sanity check: CSRF's chaining
    # value here depends on genuinely needing victim interaction
    # (empirically 88% of real CSRF CVEs are user_interaction=REQUIRED,
    # so this mostly confirms rather than blocks — but it stops the rule
    # from firing on the rare CSRF variant that doesn't fit the pattern).
    if {tA, tB} == {"CSRF", "Weak Session Handling"}:
        csrf_vuln = vulnA if tA == "CSRF" else vulnB
        wsh_vuln = vulnB if tA == "CSRF" else vulnA
        if (
            csrf_vuln["user_interaction"] == "REQUIRED"
            and PR_RANK[wsh_vuln["privileges_required"]] == PR_RANK["NONE"]
        ):
            return True

    # --- Rule 6: generic low-barrier heuristic ---
    # V1: "both low-auth AND session exposed" using a hand-set
    # auth_required flag. V2 replaces auth_required with the REAL
    # privileges_required field directly (no proxy needed anymore).
    if (
        PR_RANK[vulnA["privileges_required"]] == PR_RANK["NONE"]
        and PR_RANK[vulnB["privileges_required"]] == PR_RANK["NONE"]
        and (vulnA["exposes_session"] == 1 or vulnB["exposes_session"] == 1)
    ):
        return True

    return False
