#!/usr/bin/env python3
"""
guest_audit.py  —  Entra ID Guest & External Collaboration Auditor
Author: Russell

Comprehensive guest and external collaboration audit across 6 check categories.
Requires: Azure CLI logged in with appropriate Graph API permissions.
Outputs: single CSV + single TXT report + findings report.
"""

VERSION = "1.1.0"

import subprocess, json, sys, os, csv, argparse
from datetime import datetime, timezone, timedelta
from collections import defaultdict

# ───────────────────────────────────────────────────────────────
# Color helpers
# ───────────────────────────────────────────────────────────────
class C:
    _on = True
    RED = "\033[91m"; YEL = "\033[93m"; GRN = "\033[92m"
    CYN = "\033[96m"; MAG = "\033[95m"; BLD = "\033[1m"
    RST = "\033[0m"
    @classmethod
    def off(cls):
        for a in ("RED","YEL","GRN","CYN","MAG","BLD","RST"):
            setattr(cls, a, "")
        cls._on = False

def sev_color(s):
    return {
        "CRITICAL": C.RED, "HIGH": C.RED, "MEDIUM": C.YEL,
        "LOW": C.CYN, "INFO": C.GRN
    }.get(s, "")

# ───────────────────────────────────────────────────────────────
# Section metadata  (number → (title, one-liner, api endpoint))
# ───────────────────────────────────────────────────────────────
SECTIONS = {
    1: ("GUEST USER INVENTORY AND LIFECYCLE",
        "Pulls every guest account and flags stale guests (no sign-in in 90+ days), disabled guests, and pending invitations.",
        "GET /users?$filter=userType eq 'Guest'"),
    2: ("PRIVILEGED GUEST DETECTION",
        "Cross-references guest accounts against privileged directory roles to find guests with admin access.",
        "GET /directoryRoles, /directoryRoles/{id}/members"),
    3: ("GUEST GROUP AND APPLICATION OWNERSHIP",
        "Checks whether any guest accounts own groups or applications, which gives them control over those resources.",
        "GET /users/{id}/ownedObjects (sampled)"),
    4: ("GUEST DIRECTORY ACCESS LEVEL",
        "Checks the authorization policy to determine how much of the directory guest users can read.",
        "GET /policies/authorizationPolicy"),
    5: ("GUEST INVITATION POLICY",
        "Checks who is allowed to invite new guest users into the tenant and whether guests can invite other guests.",
        "GET /policies/authorizationPolicy"),
    6: ("CROSS-TENANT ACCESS AND MFA TRUST",
        "Checks whether the tenant trusts MFA and device claims from external organizations, and reviews partner-specific overrides.",
        "GET /policies/crossTenantAccessPolicy/default, /partners"),
}

# ───────────────────────────────────────────────────────────────
# Finding class
# ───────────────────────────────────────────────────────────────
class Finding:
    def __init__(self, sec, sev, finding, target="", evidence="", rec=""):
        self.sec = sec
        self.sev = sev
        self.finding = finding
        self.target = target
        self.evidence = evidence
        self.rec = rec

# ───────────────────────────────────────────────────────────────
# Graph API helpers
# ───────────────────────────────────────────────────────────────
def graph(endpoint, verbose=False):
    """Query Microsoft Graph v1.0. Handles pagination automatically."""
    if endpoint.startswith("http"):
        url = endpoint
    else:
        url = f"https://graph.microsoft.com/v1.0{endpoint}"

    all_items = []
    while url:
        try:
            r = subprocess.run(
                ["az", "rest", "--method", "GET", "--uri", url, "--output", "json"],
                capture_output=True, text=True, timeout=120
            )
        except subprocess.TimeoutExpired:
            print(f"  {C.YEL}Timeout querying: {endpoint}{C.RST}")
            return None

        if r.returncode != 0:
            err = r.stderr.strip()
            print(f"  {C.YEL}API error: {err[:200]}{C.RST}")
            if verbose and len(err) > 200:
                print(f"  {err[200:]}")
            return None

        try:
            data = json.loads(r.stdout)
        except json.JSONDecodeError:
            print(f"  {C.YEL}Invalid JSON from: {endpoint}{C.RST}")
            return None

        if "value" in data:
            all_items.extend(data["value"])
            url = data.get("@odata.nextLink")
        else:
            return data  # single-object response

    return all_items


def graph_beta(endpoint, verbose=False):
    """Query Microsoft Graph beta endpoint."""
    if endpoint.startswith("http"):
        url = endpoint
    else:
        url = f"https://graph.microsoft.com/beta{endpoint}"
    return graph(url, verbose)


# ───────────────────────────────────────────────────────────────
# Phase 1: Data collection
# ───────────────────────────────────────────────────────────────
def fetch_all(verbose):
    d = {}

    # ── Guest users ──
    print(f"\n{C.CYN}Collecting guest user data...{C.RST}")
    guests = graph(
        "/users?$filter=userType eq 'Guest'"
        "&$select=id,displayName,userPrincipalName,mail,"
        "createdDateTime,accountEnabled,externalUserState,signInActivity",
        verbose)

    if guests is None:
        # signInActivity may require P1/P2 licensing; retry without it
        print(f"  {C.YEL}Retrying without sign-in activity data...{C.RST}")
        guests = graph(
            "/users?$filter=userType eq 'Guest'"
            "&$select=id,displayName,userPrincipalName,mail,"
            "createdDateTime,accountEnabled,externalUserState",
            verbose)
        d["has_signin_data"] = False
    else:
        d["has_signin_data"] = any(
            g.get("signInActivity") for g in (guests or []))

    d["guests"] = guests if guests else []
    print(f"  Found {len(d['guests'])} guest account(s)")

    # ── Directory roles and their members ──
    print(f"{C.CYN}Collecting directory role memberships...{C.RST}")
    roles = graph("/directoryRoles?$select=id,displayName", verbose)
    d["roles"] = roles if roles else []

    role_members = {}
    for role in d["roles"]:
        members = graph(
            f"/directoryRoles/{role['id']}/members"
            f"?$select=id,displayName,userPrincipalName,userType",
            verbose)
        if members:
            role_members[role["id"]] = {
                "name": role.get("displayName", "Unknown"),
                "members": members,
            }
    d["role_members"] = role_members

    # ── Guest ownership (sampled to avoid throttling) ──
    print(f"{C.CYN}Checking guest ownership of groups and applications...{C.RST}")
    guest_ids = [g["id"] for g in d["guests"]]
    sample = guest_ids[:50]
    d["ownership_sampled"] = len(guest_ids) > 50
    d["ownership_sample_size"] = len(sample)

    guest_ownership = {}
    for gid in sample:
        owned = graph(
            f"/users/{gid}/ownedObjects?$select=id,displayName",
            verbose)
        if owned:
            guest_ownership[gid] = owned
    d["guest_ownership"] = guest_ownership

    # ── Authorization policy ──
    print(f"{C.CYN}Collecting authorization policy...{C.RST}")
    authz = graph("/policies/authorizationPolicy", verbose)
    d["authz_policy"] = authz

    # ── Cross-tenant access: default ──
    print(f"{C.CYN}Collecting cross-tenant access policy...{C.RST}")
    ct_default = graph(
        "/policies/crossTenantAccessPolicy/default", verbose)
    d["ct_default"] = ct_default

    # ── Cross-tenant access: partners ──
    ct_partners = graph(
        "/policies/crossTenantAccessPolicy/partners", verbose)
    d["ct_partners"] = ct_partners if isinstance(ct_partners, list) else []

    return d


# ───────────────────────────────────────────────────────────────
# Phase 2: Analysis functions
# ───────────────────────────────────────────────────────────────

def a01_guest_inventory(d, verbose):
    """Section 1: Guest user inventory and lifecycle."""
    findings = []
    guests = d.get("guests", [])

    if not guests:
        findings.append(Finding(1, "INFO",
            "No guest accounts found in the tenant.",
            evidence="userType eq Guest filter returned 0 results"))
        return findings

    findings.append(Finding(1, "INFO",
        f"Tenant has {len(guests)} guest account(s).",
        evidence=f"Total guest count: {len(guests)}"))

    now = datetime.now(timezone.utc)
    stale_days = 90
    stale = []
    never_signed_in = []
    disabled = []
    pending = []

    has_signin = d.get("has_signin_data", False)

    for g in guests:
        name = (g.get("displayName")
                or g.get("userPrincipalName")
                or g.get("id"))

        if not g.get("accountEnabled", True):
            disabled.append(name)

        state = g.get("externalUserState", "")
        if state and state.lower() in (
                "pendinginvitation", "pendingacceptance", "pending"):
            pending.append(name)

        if has_signin:
            sia = g.get("signInActivity") or {}
            last = None
            last_str = (sia.get("lastSignInDateTime")
                        or sia.get("lastNonInteractiveSignInDateTime"))
            if last_str:
                try:
                    last = datetime.fromisoformat(
                        last_str.replace("Z", "+00:00"))
                except (ValueError, TypeError):
                    pass

            if last is None:
                never_signed_in.append(name)
            elif (now - last).days > stale_days:
                stale.append(name)

    if has_signin and stale:
        findings.append(Finding(1, "MEDIUM",
            f"{len(stale)} guest account(s) have not signed in for over "
            f"{stale_days} days. Stale guest accounts increase the attack "
            f"surface because they may be forgotten but still have access "
            f"to shared resources.",
            target="; ".join(stale),
            evidence=f"signInActivity.lastSignInDateTime older than "
                     f"{stale_days} days",
            rec="Portal: Entra admin center > Identity > Users > select "
                "each guest > Review access. CLI: az rest --method DELETE "
                "--url 'https://graph.microsoft.com/v1.0/users/{userId}' "
                "for each guest whose business need has ended. Implement "
                "recurring access reviews via Identity Governance > "
                "Access Reviews."))

    if has_signin and never_signed_in:
        findings.append(Finding(1, "LOW",
            f"{len(never_signed_in)} guest account(s) have never signed in. "
            f"These accounts were invited but never used.",
            target="; ".join(never_signed_in),
            evidence="signInActivity is null (no recorded sign-in)",
            rec="Portal: Entra admin center > Identity > Users > filter "
                "by User type = Guest, sort by last sign-in. Delete "
                "unclaimed accounts. CLI: az rest --method DELETE --url "
                "'https://graph.microsoft.com/v1.0/users/{userId}' for "
                "each unclaimed guest."))

    if disabled:
        findings.append(Finding(1, "LOW",
            f"{len(disabled)} guest account(s) are disabled but still "
            f"present in the directory. Disabled accounts cannot sign in "
            f"but may still appear in group memberships and permission "
            f"assignments.",
            target="; ".join(disabled),
            evidence="accountEnabled = false",
            rec="Portal: Entra admin center > Identity > Users > filter "
                "by User type = Guest and Account enabled = No. Delete "
                "accounts no longer needed. CLI: az rest --method DELETE "
                "--url 'https://graph.microsoft.com/v1.0/users/{userId}'."))

    if pending:
        findings.append(Finding(1, "INFO",
            f"{len(pending)} guest invitation(s) are still pending "
            f"acceptance.",
            target="; ".join(pending),
            evidence="externalUserState = PendingInvitation"))

    if not has_signin:
        findings.append(Finding(1, "INFO",
            "Sign-in activity data was not available for guest accounts. "
            "This typically requires Azure AD P1 or P2 licensing and "
            "AuditLog.Read.All permission. Stale guest detection is "
            "limited without this data.",
            evidence="signInActivity field not returned by the API"))

    return findings


def a02_privileged_guests(d, verbose):
    """Section 2: Privileged guest detection."""
    findings = []
    guests = d.get("guests", [])
    guest_ids = {g["id"] for g in guests}
    role_members = d.get("role_members", {})

    if not guests:
        findings.append(Finding(2, "INFO",
            "No guest accounts to check for privilege.",
            evidence="No guests in tenant"))
        return findings

    if not role_members:
        findings.append(Finding(2, "INFO",
            "Could not retrieve directory role memberships.",
            evidence="directoryRoles query returned no data"))
        return findings

    priv_guests = []
    for rid, rdata in role_members.items():
        rname = rdata["name"]
        for m in rdata["members"]:
            if (m.get("id") in guest_ids
                    or m.get("userType", "").lower() == "guest"):
                gname = (m.get("displayName")
                         or m.get("userPrincipalName")
                         or m.get("id"))
                priv_guests.append(f"{gname} ({rname})")

    if priv_guests:
        findings.append(Finding(2, "HIGH",
            f"{len(priv_guests)} guest account(s) hold privileged "
            f"directory roles. External identities with admin roles can "
            f"read or modify tenant configuration, which is rarely "
            f"justified and significantly increases the blast radius of "
            f"a compromised partner account.",
            target="; ".join(priv_guests),
            evidence="Guest userType found in directoryRoles membership",
            rec="Portal: Entra admin center > Identity > Roles & admins "
                "> select the role > remove the guest account. If admin "
                "access is genuinely required, use Privileged Identity "
                "Management (PIM) for time-limited activation: Identity "
                "Governance > PIM > Entra roles > assign eligible (not "
                "active) role. CLI: az rest --method DELETE --url "
                "'https://graph.microsoft.com/v1.0/directoryRoles/"
                "{roleId}/members/{guestId}/$ref'."))
    else:
        findings.append(Finding(2, "INFO",
            "No guest accounts hold privileged directory roles.",
            evidence="Cross-referenced guest IDs against all "
                     "directoryRoles members, no matches"))

    return findings


def a03_guest_ownership(d, verbose):
    """Section 3: Guest group and application ownership."""
    findings = []
    guests = d.get("guests", [])
    ownership = d.get("guest_ownership", {})
    sampled = d.get("ownership_sampled", False)
    sample_size = d.get("ownership_sample_size", 0)

    if not guests:
        findings.append(Finding(3, "INFO",
            "No guest accounts to check for ownership.",
            evidence="No guests in tenant"))
        return findings

    guest_map = {
        g["id"]: (g.get("displayName")
                  or g.get("userPrincipalName")
                  or g["id"])
        for g in guests
    }

    group_owners = []
    app_owners = []

    for gid, owned_objects in ownership.items():
        gname = guest_map.get(gid, gid)
        for obj in owned_objects:
            otype = obj.get("@odata.type", "")
            oname = obj.get("displayName", "Unknown")
            if "group" in otype.lower():
                group_owners.append(
                    f"{gname} owns group '{oname}'")
            elif ("application" in otype.lower()
                  or "servicePrincipal" in otype.lower()):
                app_owners.append(
                    f"{gname} owns app '{oname}'")

    if group_owners:
        findings.append(Finding(3, "MEDIUM",
            f"{len(group_owners)} guest account(s) own groups in the "
            f"tenant. A group owner can add or remove members, which "
            f"means an external identity controls access to whatever "
            f"resources that group grants.",
            target="; ".join(group_owners),
            evidence="ownedObjects includes microsoft.graph.group",
            rec="Portal: Entra admin center > Identity > Groups > "
                "select the group > Owners > remove the guest and add "
                "an internal account. CLI: az rest --method DELETE "
                "--url 'https://graph.microsoft.com/v1.0/groups/"
                "{groupId}/owners/{guestId}/$ref', then add the "
                "internal owner with --method POST."))

    if app_owners:
        findings.append(Finding(3, "HIGH",
            f"{len(app_owners)} guest account(s) own applications. An "
            f"application owner can add credentials and modify "
            f"permissions, which could allow the external identity to "
            f"escalate privileges or access data through the "
            f"application's service principal.",
            target="; ".join(app_owners),
            evidence="ownedObjects includes microsoft.graph.application "
                     "or servicePrincipal",
            rec="Portal: Entra admin center > Identity > Applications > "
                "App registrations > select the app > Owners > remove "
                "the guest and add an internal account. Also review the "
                "app's API permissions under Manage > API permissions. "
                "CLI: az rest --method DELETE --url "
                "'https://graph.microsoft.com/v1.0/applications/"
                "{appId}/owners/{guestId}/$ref'."))

    if not group_owners and not app_owners:
        findings.append(Finding(3, "INFO",
            f"No guest accounts own groups or applications "
            f"(checked {sample_size} of {len(guests)} guests).",
            evidence="ownedObjects returned no group or application "
                     "objects"))

    if sampled:
        findings.append(Finding(3, "INFO",
            f"Ownership check was sampled ({sample_size} of "
            f"{len(guests)} guests) to avoid API throttling. "
            f"Remaining guests were not checked.",
            evidence=f"Sample size: {sample_size}/{len(guests)}"))

    return findings


def a04_guest_access_level(d, verbose):
    """Section 4: Guest directory access level."""
    findings = []
    authz = d.get("authz_policy")

    if authz is None:
        findings.append(Finding(4, "INFO",
            "Could not retrieve the authorization policy. This check "
            "requires Policy.Read.All permission.",
            evidence="GET /policies/authorizationPolicy returned an "
                     "error"))
        return findings

    role_id = authz.get("guestUserRoleId", "").lower()

    MEMBER_LIKE = "a0b1b346-4d3e-4e8b-98f8-753987be4970"
    LIMITED     = "10dae51f-b6af-4016-8d66-8c2a99b929b3"
    RESTRICTED  = "2af84b1e-32c8-42b7-82bc-daa82404023b"

    if role_id == MEMBER_LIKE:
        findings.append(Finding(4, "HIGH",
            "Guest users have the same directory access as member users. "
            "This means any guest can enumerate all users, groups, "
            "applications, and other directory objects, which provides "
            "an external attacker with a complete map of the "
            "organization.",
            evidence=f"guestUserRoleId = {role_id} "
                     f"(same as member users)",
            rec="Portal: Entra admin center > Identity > External "
                "Identities > External collaboration settings > "
                "Guest user access > change to 'Guest users have "
                "limited access' or 'Guest user access is restricted'. "
                "CLI: az rest --method PATCH --url "
                "'https://graph.microsoft.com/v1.0/policies/"
                "authorizationPolicy' --body '{\"guestUserRoleId\":"
                "\"10dae51f-b6af-4016-8d66-8c2a99b929b3\"}'."))
    elif role_id == LIMITED:
        findings.append(Finding(4, "INFO",
            "Guest users have limited directory access. Guests can see "
            "their own profile and the profiles of other users when "
            "given the full object ID, but cannot enumerate the "
            "directory.",
            evidence=f"guestUserRoleId = {role_id} (limited access)"))
    elif role_id == RESTRICTED:
        findings.append(Finding(4, "INFO",
            "Guest users have the most restricted directory access. "
            "Guests can only see their own profile.",
            evidence=f"guestUserRoleId = {role_id} "
                     f"(most restricted)"))
    else:
        findings.append(Finding(4, "MEDIUM",
            f"Guest user access level uses an unrecognized role ID: "
            f"{role_id}. Verify this setting manually in the Entra "
            f"admin center.",
            evidence=f"guestUserRoleId = {role_id} "
                     f"(not a standard value)",
            rec="Portal: Entra admin center > Identity > External "
                "Identities > External collaboration settings > "
                "Guest user access. Verify the value matches your "
                "intended policy."))

    return findings


def a05_invitation_policy(d, verbose):
    """Section 5: Guest invitation policy."""
    findings = []
    authz = d.get("authz_policy")

    if authz is None:
        findings.append(Finding(5, "INFO",
            "Could not retrieve the authorization policy. This check "
            "requires Policy.Read.All permission.",
            evidence="GET /policies/authorizationPolicy returned an "
                     "error"))
        return findings

    allow = (authz.get("allowInvitesFrom") or "").lower()

    if allow == "everyone":
        findings.append(Finding(5, "HIGH",
            "Anyone, including existing guest users, can invite new "
            "guests into the tenant. This means a compromised or "
            "malicious guest can bring in additional external identities "
            "without admin approval.",
            evidence="allowInvitesFrom = everyone",
            rec="Portal: Entra admin center > Identity > External "
                "Identities > External collaboration settings > "
                "Guest invite settings > change to 'Only users assigned "
                "to specific admin roles can invite guest users' or "
                "'Admins and users in the guest inviter role can invite'. "
                "CLI: az rest --method PATCH --url "
                "'https://graph.microsoft.com/v1.0/policies/"
                "authorizationPolicy' --body '{\"allowInvitesFrom\":"
                "\"adminsAndGuestInviters\"}'."))
    elif allow in ("adminsguestinvitersandallmembers",
                   "adminsandguestinvitersandallmembers"):
        findings.append(Finding(5, "MEDIUM",
            "All member users can invite guest users. While guests "
            "cannot invite other guests, any compromised internal "
            "account can bring external identities into the tenant.",
            evidence=f"allowInvitesFrom = "
                     f"{authz.get('allowInvitesFrom', '')}",
            rec="Portal: Entra admin center > Identity > External "
                "Identities > External collaboration settings > "
                "Guest invite settings > change to 'Admins and users "
                "in the guest inviter role can invite'. CLI: az rest "
                "--method PATCH --url 'https://graph.microsoft.com/"
                "v1.0/policies/authorizationPolicy' --body "
                "'{\"allowInvitesFrom\":\"adminsAndGuestInviters\"}'."))
    elif allow in ("adminsandguestinviters",
                   "adminsguestinviters"):
        findings.append(Finding(5, "INFO",
            "Only administrators and users with the Guest Inviter role "
            "can invite guests.",
            evidence=f"allowInvitesFrom = "
                     f"{authz.get('allowInvitesFrom', '')}"))
    elif allow == "none":
        findings.append(Finding(5, "INFO",
            "Guest invitations are disabled. No one can invite "
            "external users.",
            evidence="allowInvitesFrom = none"))
    else:
        findings.append(Finding(5, "INFO",
            f"Guest invitation policy is set to: "
            f"{authz.get('allowInvitesFrom', 'unknown')}.",
            evidence=f"allowInvitesFrom = "
                     f"{authz.get('allowInvitesFrom', '')}"))

    return findings


def a06_cross_tenant_trust(d, verbose):
    """Section 6: Cross-tenant access and MFA trust."""
    findings = []
    ct = d.get("ct_default")
    partners = d.get("ct_partners", [])

    if ct is None:
        findings.append(Finding(6, "INFO",
            "Could not retrieve the cross-tenant access policy. This "
            "check requires Policy.Read.All permission.",
            evidence="GET /policies/crossTenantAccessPolicy/default "
                     "returned an error"))
        return findings

    # ── Default inbound trust ──
    inbound_trust = ct.get("inboundTrust") or {}
    mfa_trusted = inbound_trust.get("isMfaAccepted", False)
    compliant_trusted = inbound_trust.get(
        "isCompliantDeviceAccepted", False)
    hybrid_trusted = inbound_trust.get(
        "isHybridAzureADJoinedDeviceAccepted", False)

    trust_items = []
    if mfa_trusted:
        trust_items.append("MFA claims")
    if compliant_trusted:
        trust_items.append("compliant device claims")
    if hybrid_trusted:
        trust_items.append("hybrid-joined device claims")

    if trust_items:
        sev = "MEDIUM" if mfa_trusted else "LOW"
        mfa_note = ""
        if mfa_trusted:
            mfa_note = (
                " When MFA is trusted, guests from any external tenant "
                "can satisfy this tenant's MFA requirement using their "
                "home tenant's MFA, which this tenant does not control.")
        findings.append(Finding(6, sev,
            f"The default cross-tenant policy trusts "
            f"{', '.join(trust_items)} from all external "
            f"organizations.{mfa_note}",
            evidence=f"inboundTrust: isMfaAccepted={mfa_trusted}, "
                     f"isCompliantDeviceAccepted={compliant_trusted}, "
                     f"isHybridAzureADJoinedDeviceAccepted="
                     f"{hybrid_trusted}",
            rec="Portal: Entra admin center > Identity > External "
                "Identities > Cross-tenant access settings > Default "
                "settings > Inbound > Trust settings > uncheck 'Trust "
                "multi-factor authentication from Microsoft Entra "
                "tenants'. Then for each approved partner, go to "
                "Organizational settings > Add organization > configure "
                "inbound trust per partner. CLI: az rest --method PATCH "
                "--url 'https://graph.microsoft.com/v1.0/policies/"
                "crossTenantAccessPolicy/default' --body "
                "'{\"inboundTrust\":{\"isMfaAccepted\":false}}'."))
    else:
        findings.append(Finding(6, "INFO",
            "The default cross-tenant policy does not trust MFA or "
            "device claims from external organizations. Guests are "
            "challenged by this tenant's own Conditional Access "
            "policies.",
            evidence="inboundTrust: all trust flags are false"))

    # ── Partner-specific overrides ──
    if partners:
        trust_partners = []
        for p in partners:
            tid = p.get("tenantId", "unknown")
            pt = p.get("inboundTrust") or {}
            if pt.get("isMfaAccepted", False):
                trust_partners.append(tid)

        if trust_partners:
            findings.append(Finding(6, "INFO",
                f"{len(trust_partners)} partner tenant(s) have MFA "
                f"trust explicitly configured. Verify that each "
                f"partner tenant has adequate MFA policies.",
                target="; ".join(trust_partners),
                evidence="Partner inboundTrust.isMfaAccepted = true"))

        findings.append(Finding(6, "INFO",
            f"{len(partners)} partner tenant(s) have explicit "
            f"cross-tenant access configurations.",
            evidence=f"crossTenantAccessPolicy/partners returned "
                     f"{len(partners)} entries"))
    else:
        findings.append(Finding(6, "INFO",
            "No partner-specific cross-tenant access configurations "
            "found. Only default settings apply.",
            evidence="crossTenantAccessPolicy/partners returned "
                     "0 entries"))

    return findings


# ───────────────────────────────────────────────────────────────
# Cross-section conclusions
# ───────────────────────────────────────────────────────────────

def _evidence_for(all_findings, sec, sevs=None):
    hits = [f for f in all_findings
            if f.sec == sec and (sevs is None or f.sev in sevs)]
    if not hits:
        return "No relevant findings in this section"
    return "; ".join(h.finding[:150] for h in hits[:3])


def _targets_for(all_findings, sec, sevs=None):
    hits = [f for f in all_findings
            if f.sec == sec and f.target
            and (sevs is None or f.sev in sevs)]
    if not hits:
        return ""
    return "; ".join(h.target for h in hits[:3])


def compile_conclusions(all_findings):
    conclusions = []

    has_priv = any(f.sec == 2 and f.sev in ("HIGH", "CRITICAL")
                   for f in all_findings)
    has_member_access = any(f.sec == 4 and f.sev in ("HIGH", "CRITICAL")
                           for f in all_findings)
    has_open_invite = any(f.sec == 5 and f.sev in ("HIGH", "MEDIUM")
                         for f in all_findings)
    has_stale = any(f.sec == 1 and f.sev == "MEDIUM"
                    for f in all_findings)
    has_mfa_trust = any(f.sec == 6 and f.sev == "MEDIUM"
                        and "MFA" in f.finding
                        for f in all_findings)
    has_app_owners = any(f.sec == 3 and f.sev == "HIGH"
                         for f in all_findings)

    # 1: Privileged guests + member-like access
    if has_priv and has_member_access:
        priv_names = _targets_for(all_findings, 2, {"HIGH", "CRITICAL"})
        conclusions.append(Finding(0, "CRITICAL",
            "Guest accounts hold privileged admin roles AND guests have "
            "member-like directory access. An attacker who compromises "
            "any guest account can enumerate the entire directory, and "
            "guest accounts with admin roles can modify tenant "
            "configuration. This combination gives external identities "
            "the same effective access as internal administrators.",
            target=priv_names,
            evidence=(
                f"Privileged guest(s): {priv_names or 'see Section 2 output'}. "
                f"guestUserRoleId is set to member-like access "
                f"(a0b1b346-4d3e-4e8b-98f8-753987be4970) in the "
                f"authorization policy"),
            rec="Portal: Entra admin center > Identity > Roles & admins "
                "> remove guests from admin roles. Then Identity > "
                "External Identities > External collaboration settings "
                "> Guest user access > change to 'Limited access'. "
                "See individual finding remediations for CLI commands."))

    # 2: Open invitations + stale guests = guest sprawl
    if has_open_invite and has_stale:
        stale_names = _targets_for(all_findings, 1, {"MEDIUM"})
        stale_desc = _evidence_for(all_findings, 1, {"MEDIUM"})
        conclusions.append(Finding(0, "HIGH",
            "Guest invitations are broadly permitted AND stale guest "
            "accounts already exist. Without invitation restrictions "
            "and lifecycle management, the number of unreviewed "
            "external identities will continue to grow, increasing "
            "the attack surface over time.",
            target=stale_names,
            evidence=(
                f"allowInvitesFrom is set to a permissive value in the "
                f"authorization policy. {stale_desc}"),
            rec="Portal: Entra admin center > Identity > External "
                "Identities > External collaboration settings > "
                "restrict Guest invite settings. Then set up recurring "
                "access reviews via Identity Governance > Access Reviews "
                "> New access review > scope to Guest users. "
                "See individual finding remediations for CLI commands."))

    # 3: Trusted external MFA + open invitations
    if has_mfa_trust and has_open_invite:
        conclusions.append(Finding(0, "MEDIUM",
            "The tenant trusts external MFA by default AND guest "
            "invitations are broadly open. Anyone who is invited will "
            "satisfy this tenant's MFA requirement using their own "
            "organization's MFA, which this tenant does not audit or "
            "control.",
            evidence=(
                "allowInvitesFrom is set to a permissive value and "
                "inboundTrust.isMfaAccepted is true in the default "
                "cross-tenant access policy. Any invited guest's home "
                "tenant MFA satisfies this tenant's MFA requirements "
                "without verification"),
            rec="Portal: Entra admin center > Identity > External "
                "Identities > Cross-tenant access settings > Default "
                "settings > disable MFA trust. Then restrict guest "
                "invite settings in External collaboration settings. "
                "See individual finding remediations for CLI commands."))

    # 4: Guest app ownership = privilege escalation path
    if has_app_owners:
        app_names = _targets_for(all_findings, 3, {"HIGH"})
        conclusions.append(Finding(0, "HIGH",
            "Guest accounts own applications in this tenant. An "
            "application owner can add credentials to the app and use "
            "the app's service principal permissions to access data or "
            "escalate privileges, effectively using the app as a "
            "backdoor that persists even if the guest's direct access "
            "is revoked.",
            target=app_names,
            evidence=(
                f"Graph API /users/{{id}}/ownedObjects returned "
                f"application objects owned by guest accounts: "
                f"{app_names or 'see Section 3 output'}"),
            rec="Portal: Entra admin center > Identity > Applications "
                "> App registrations > select each affected app > "
                "Owners > remove the guest and add an internal owner. "
                "Also review API permissions under the app's Manage > "
                "API permissions. See individual finding remediations "
                "for CLI commands."))

    return conclusions


# ───────────────────────────────────────────────────────────────
# Output: Console
# ───────────────────────────────────────────────────────────────
def print_findings(sec_num, title, oneliner, api, findings, verbose):
    print(f"\n{'='*70}")
    print(f"{C.BLD}SECTION {sec_num}: {title}{C.RST}")
    print(f"  {C.MAG}{oneliner}{C.RST}")
    print(f"  API: {api}")
    print(f"{'='*70}")

    if not findings:
        print(f"  {C.GRN}No findings.{C.RST}")
        return

    for f in findings:
        sc = sev_color(f.sev)
        print(f"\n  {sc}[{f.sev}]{C.RST} {f.finding}")
        if f.target:
            print(f"    {C.CYN}Affected:{C.RST} {f.target}")
        if f.evidence:
            print(f"    {C.CYN}Evidence:{C.RST} {f.evidence}")
        if f.rec:
            print(f"    {C.CYN}Remediation:{C.RST} {f.rec}")


# ───────────────────────────────────────────────────────────────
# Output: CSV
# ───────────────────────────────────────────────────────────────
def write_csv(all_findings, conclusions, outdir):
    path = os.path.join(outdir, "guest_audit.csv")
    with open(path, "w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["Section", "Severity", "Finding",
                     "Affected Assets", "Evidence", "Remediation"])
        for f in all_findings:
            sec_title = SECTIONS.get(f.sec, ("", "", ""))[0]
            w.writerow([
                f"Section {f.sec}: {sec_title}",
                f.sev, f.finding, f.target, f.evidence, f.rec])
        for f in conclusions:
            w.writerow([
                "CROSS-SECTION CONCLUSION",
                f.sev, f.finding, f.target, f.evidence, f.rec])
    return path


# ───────────────────────────────────────────────────────────────
# Output: TXT report
# ───────────────────────────────────────────────────────────────
def write_txt(all_findings, conclusions, outdir):
    path = os.path.join(outdir, "guest_audit.txt")
    lines = []
    lines.append("=" * 70)
    lines.append("ENTRA ID GUEST & EXTERNAL COLLABORATION AUDIT REPORT")
    lines.append(f"Generated: "
                 f"{datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')}")
    lines.append(f"Tool version: {VERSION}")
    lines.append("=" * 70)

    by_sec = defaultdict(list)
    for f in all_findings:
        by_sec[f.sec].append(f)

    for sec_num in sorted(SECTIONS.keys()):
        title, oneliner, api = SECTIONS[sec_num]
        lines.append(f"\n{'='*70}")
        lines.append(f"SECTION {sec_num}: {title}")
        lines.append(f"  {oneliner}")
        lines.append(f"  API: {api}")
        lines.append(f"{'='*70}")

        sec_findings = by_sec.get(sec_num, [])
        if not sec_findings:
            lines.append("  No findings.")
            continue

        for f in sec_findings:
            lines.append(f"\n  [{f.sev}] {f.finding}")
            if f.target:
                lines.append(f"    Affected: {f.target}")
            if f.evidence:
                lines.append(f"    Evidence: {f.evidence}")
            if f.rec:
                lines.append(f"    Remediation: {f.rec}")

    if conclusions:
        lines.append(f"\n{'='*70}")
        lines.append("CROSS-SECTION CONCLUSIONS")
        lines.append(f"{'='*70}")
        for i, c in enumerate(conclusions, 1):
            lines.append(f"\n  Conclusion {i}: [{c.sev}] {c.finding}")
            if c.target:
                lines.append(f"    Affected: {c.target}")
            if c.evidence:
                lines.append(f"    Evidence: {c.evidence}")
            if c.rec:
                lines.append(f"    Remediation: {c.rec}")

    lines.append(f"\n{'='*70}")
    lines.append("SUMMARY")
    lines.append(f"{'='*70}")
    sev_counts = defaultdict(int)
    for f in all_findings + conclusions:
        sev_counts[f.sev] += 1
    for s in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
        if sev_counts[s]:
            lines.append(f"  {s}: {sev_counts[s]}")

    with open(path, "w") as fh:
        fh.write("\n".join(lines) + "\n")
    return path


# ───────────────────────────────────────────────────────────────
# Output: Findings report (report-ready)
# ───────────────────────────────────────────────────────────────
def _finding_title(f):
    keywords = {
        "stale": "Stale Guest Accounts Without Lifecycle Review",
        "never signed in":
            "Guest Accounts That Have Never Signed In",
        "disabled but still":
            "Disabled Guest Accounts Present in Directory",
        "privileged directory roles":
            "Guest Accounts with Privileged Admin Roles",
        "own groups":
            "Guest Accounts with Group Ownership",
        "own applications":
            "Guest Accounts with Application Ownership",
        "same directory access as member":
            "Guest Users Have Member-Level Directory Access",
        "unrecognized role":
            "Unrecognized Guest Access Level Configuration",
        "including existing guest users, can invite":
            "Unrestricted Guest Invitation Policy",
        "all member users can invite":
            "Broad Guest Invitation Policy",
        "default cross-tenant policy trusts":
            "Default Cross-Tenant MFA and Device Trust Enabled",
        "admin roles AND guests have member":
            "Privileged Guests Combined with Member-Level "
            "Directory Access",
        "broadly permitted AND stale":
            "Guest Sprawl from Open Invitations and Missing "
            "Lifecycle Management",
        "trusts external MFA by default AND":
            "Weakened MFA Posture from Open Invitations and "
            "Blanket External Trust",
        "own applications in this tenant":
            "Privilege Escalation Path via Guest Application "
            "Ownership",
    }

    text = f.finding.lower()
    for kw, title in keywords.items():
        if kw.lower() in text:
            return title

    if f.sec == 0:
        return "Cross-Section Finding: Guest Collaboration Risk"
    sec_title = SECTIONS.get(f.sec, ("Unknown", "", ""))[0]
    return f"Guest Audit Finding: {sec_title.title()}"


def write_findings_report(all_findings, conclusions, outdir):
    path = os.path.join(outdir, "guest_findings.txt")
    lines = []
    lines.append("=" * 70)
    lines.append("GUEST & EXTERNAL COLLABORATION — PENTEST FINDINGS REPORT")
    lines.append(f"Generated: "
                 f"{datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')}")
    lines.append(f"Tool version: {VERSION}")
    lines.append("=" * 70)
    lines.append("")
    lines.append("Each finding below is formatted for direct inclusion "
                 "in a penetration")
    lines.append("test report. Copy the relevant findings into your "
                 "report template.")
    lines.append("")

    actionable = ([f for f in all_findings
                   if f.sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW")]
                  + [c for c in conclusions
                     if c.sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW")])

    if not actionable:
        lines.append("No actionable findings. All checks returned "
                     "INFO-level results.")
        with open(path, "w") as fh:
            fh.write("\n".join(lines) + "\n")
        return path

    sev_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
    actionable.sort(key=lambda f: sev_order.get(f.sev, 99))

    for i, f in enumerate(actionable, 1):
        sec_label = (f"Section {f.sec}" if f.sec
                     else "Cross-Section Conclusion")
        lines.append(f"{'─'*70}")
        lines.append(f"Finding {i}")
        lines.append(f"{'─'*70}")
        lines.append(f"  Finding Name:    {_finding_title(f)}")
        lines.append(f"  Severity:        {f.sev}")
        lines.append(f"  Audit Section:   {sec_label}")
        lines.append(f"  Description:     {f.finding}")
        lines.append(f"  Evidence:        {f.evidence}")
        lines.append(f"  Remediation:     "
                     f"{f.rec if f.rec else 'N/A'}")
        lines.append(f"  Affected Assets: "
                     f"{f.target if f.target else 'Tenant-wide setting'}")
        lines.append("")

    lines.append(f"{'─'*70}")
    lines.append(f"Total actionable findings: {len(actionable)}")
    sev_counts = defaultdict(int)
    for f in actionable:
        sev_counts[f.sev] += 1
    for s in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
        if sev_counts[s]:
            lines.append(f"  {s}: {sev_counts[s]}")
    lines.append(f"{'─'*70}")

    with open(path, "w") as fh:
        fh.write("\n".join(lines) + "\n")
    return path


# ───────────────────────────────────────────────────────────────
# Main
# ───────────────────────────────────────────────────────────────
def main():
    parser = argparse.ArgumentParser(
        description=f"Entra ID Guest & External Collaboration "
                    f"Auditor v{VERSION}")
    parser.add_argument("-v", "--verbose", action="store_true",
                        help="Show extra detail for each check")
    parser.add_argument("-o", "--output-dir", default=".",
                        help="Directory for CSV, TXT, and findings "
                             "output files")
    parser.add_argument("--no-color", action="store_true",
                        help="Disable colored output")
    args = parser.parse_args()

    if args.no_color:
        C.off()

    os.makedirs(args.output_dir, exist_ok=True)

    print(f"{C.BLD}╔════════════════════════════════════════════════════════════╗{C.RST}")
    print(f"{C.BLD}║  Entra ID Guest & External Collaboration Auditor v{VERSION}  ║{C.RST}")
    print(f"{C.BLD}╚════════════════════════════════════════════════════════════╝{C.RST}")
    print(f"  {C.CYN}Started:{C.RST} "
          f"{datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')}")

    # Phase 1
    print(f"\n{C.BLD}── Phase 1: Data Collection ──{C.RST}")
    data = fetch_all(args.verbose)

    # Phase 2
    print(f"\n{C.BLD}── Phase 2: Analysis ──{C.RST}")

    analysis_funcs = [
        (1, a01_guest_inventory),
        (2, a02_privileged_guests),
        (3, a03_guest_ownership),
        (4, a04_guest_access_level),
        (5, a05_invitation_policy),
        (6, a06_cross_tenant_trust),
    ]

    all_findings = []
    for sec_num, func in analysis_funcs:
        title, oneliner, api = SECTIONS[sec_num]
        findings = func(data, args.verbose)
        all_findings.extend(findings)
        print_findings(sec_num, title, oneliner, api,
                       findings, args.verbose)

    # Cross-section conclusions
    conclusions = compile_conclusions(all_findings)
    if conclusions:
        print(f"\n{'='*70}")
        print(f"{C.BLD}CROSS-SECTION CONCLUSIONS{C.RST}")
        print(f"{'='*70}")
        for i, c in enumerate(conclusions, 1):
            sc = sev_color(c.sev)
            print(f"\n  {C.BLD}Conclusion {i}:{C.RST} "
                  f"{sc}[{c.sev}]{C.RST} {c.finding}")
            if c.target:
                print(f"    {C.CYN}Affected:{C.RST} {c.target}")
            if c.evidence:
                print(f"    {C.CYN}Evidence:{C.RST} {c.evidence}")
            if c.rec:
                print(f"    {C.CYN}Remediation:{C.RST} {c.rec}")

    # Summary
    print(f"\n{'='*70}")
    print(f"{C.BLD}SUMMARY{C.RST}")
    print(f"{'='*70}")

    sev_counts = defaultdict(int)
    for f in all_findings + conclusions:
        sev_counts[f.sev] += 1

    for s in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
        if sev_counts[s]:
            sc = sev_color(s)
            print(f"  {sc}{s}:{C.RST} {sev_counts[s]}")

    # Write output files
    print(f"\n{C.BLD}── Output Files ──{C.RST}")
    csv_path = write_csv(all_findings, conclusions, args.output_dir)
    txt_path = write_txt(all_findings, conclusions, args.output_dir)
    findings_path = write_findings_report(
        all_findings, conclusions, args.output_dir)
    print(f"  {C.GRN}CSV saved:{C.RST} {csv_path}")
    print(f"  {C.GRN}TXT saved:{C.RST} {txt_path}")
    print(f"  {C.GRN}Findings saved:{C.RST} {findings_path}")

    print(f"\n{C.BLD}Done.{C.RST}\n")


if __name__ == "__main__":
    main()
