# guest_audit.py — Entra ID Guest & External Collaboration Auditor

**Version:** 1.0.0

Single-file CLI tool that audits guest accounts and external collaboration settings in a Microsoft Entra ID tenant. Designed for penetration testing engagements. Run it from any machine with the Azure CLI installed and authenticated.

## Requirements

- Python 3.8+
- Azure CLI (`az`) logged in with a user that has these Graph API permissions:
  - `User.Read.All`
  - `Directory.Read.All`
  - `Policy.Read.All`
  - `AuditLog.Read.All` (optional, for sign-in activity / stale guest detection)

## Usage

```bash
# Basic run
python3 guest_audit.py

# Verbose output
python3 guest_audit.py -v

# Save output files to a specific directory
python3 guest_audit.py -o ./results

# Disable colors (for piping or logging)
python3 guest_audit.py --no-color
```

## What It Checks

The tool runs 6 audit sections:

1. **Guest User Inventory and Lifecycle** — Counts all guest accounts, flags stale guests (90+ days without sign-in), disabled guests still in the directory, and pending invitations.
2. **Privileged Guest Detection** — Cross-references guest accounts against directory roles to find any guest holding an admin role.
3. **Guest Group and Application Ownership** — Checks whether guests own groups or applications, which gives external identities control over internal resources.
4. **Guest Directory Access Level** — Reads the authorization policy to determine whether guests get member-like, limited, or restricted directory access.
5. **Guest Invitation Policy** — Checks who can invite guests: everyone, all members, or only admins and Guest Inviters.
6. **Cross-Tenant Access and MFA Trust** — Checks whether the tenant blindly trusts MFA and device claims from all external organizations, and lists partner-specific overrides.

After the individual sections, the tool compiles cross-section conclusions that chain findings together.

## Output Files

| File | Purpose |
|---|---|
| `guest_audit.csv` | All findings in one CSV. Import into a spreadsheet or feed into a reporting tool. |
| `guest_audit.txt` | Full text report with section headers, evidence, and remediation for each finding. |
| `guest_findings.txt` | Report-ready findings formatted for copy-paste into a pentest report (Finding Name, Severity, Description, Evidence, Remediation, Affected Assets). |

## Known Limitations

- **`az rest` token scope**: The Azure CLI's app registration has narrower Graph API scopes than the Entra admin center. Some policy endpoints (like `authenticationMethodsPolicy`) may return `AccessDenied` even when your user role would allow access in the browser. The authorization policy and cross-tenant endpoints used by this tool generally work fine.
- **Sign-in activity**: Stale guest detection requires Azure AD P1 or P2 licensing and `AuditLog.Read.All`. Without it, the tool reports that stale detection is unavailable.
- **Ownership sampling**: For tenants with more than 50 guests, the ownership check (Section 3) samples the first 50 to avoid API throttling.

## Severity Ratings

| Severity | Meaning |
|---|---|
| CRITICAL | Immediate risk, combined attack paths |
| HIGH | Significant misconfiguration or privilege issue |
| MEDIUM | Governance gap or overly permissive default |
| LOW | Cleanup items, minor hygiene issues |
| INFO | Informational, no action needed |
