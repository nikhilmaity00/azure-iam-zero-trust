# SAML 2.0 & SCIM 2.0 Enterprise Federation Playbook

Protocol-level troubleshooting reference for enterprise SSO authentication (**SAML 2.0**) and automated user lifecycle provisioning (**SCIM 2.0**) in Microsoft Entra ID and multi-IdP environments.

---

## 1. SAML 2.0 vs. OIDC vs. SCIM 2.0 (Responsibility Boundary)

| Protocol | Primary Job | Format & Transport | When It Runs |
| :--- | :--- | :--- | :--- |
| **SAML 2.0** | Enterprise SSO authentication ("Who is logging in?") | Signed XML Assertion via browser HTTP POST | **Login time only** (does not sync HR moves or offboarding) |
| **OIDC / OAuth 2.0** | Modern web/mobile/API auth & delegated authorization | JSON Web Tokens (JWT) over HTTPS + back-channel APIs | Login time & API token exchange |
| **SCIM 2.0** | Automated Joiner-Mover-Leaver (JML) provisioning | JSON REST API (`POST` / `PATCH` / `DELETE`) with Bearer token | **Background sync** (~40-min incremental cycle in Entra ID) |

---

## 2. SAML 2.0 SP-Initiated Flow

```
[User Browser] ──(1) Access App──▶ [SaaS App (Service Provider / SP)]
      ▲                                        │
      │       (2) Redirect w/ AuthnRequest     │
      ◀────────────────────────────────────────┘
      │
      ├──(3) Authenticate + MFA + Conditional Access at Entra ID (IdP)
      │      Entra signs XML Assertion with its PRIVATE key
      │
      └──(4) HTTP POST SAML Response ──▶ [SaaS App ACS URL]
             SP validates signature using Entra's PUBLIC .cer
```

---

## 3. SAML XML to Entra ID UI Decoder (Troubleshooting Map)

| Purpose | Entra Enterprise App UI Box | Inside SAML XML Assertion | Common Failure & Fix |
| :--- | :--- | :--- | :--- |
| **App Identifier** ("Who is this letter for?") | **`Identifier (Entity ID)`** | `<Audience>...</Audience>` | `Invalid Audience`: Entra UI `Identifier (Entity ID)` does not match SP metadata. |
| **Callback Endpoint** ("Where to deliver it?") | **`Reply URL (Assertion Consumer Service URL)`** | `<SubjectConfirmationData Recipient="..."/>` | `Invalid Recipient / ACS`: Entra `Reply URL` path differs from SP ACS URL. |
| **User Primary Key** ("Who logged in?") | **`Unique User Identifier (NameID)`** | `<NameID>user@domain.com</NameID>` | Duplicate account or `User not found` after email change; use an immutable ID (`objectId` / `employeeId`) when supported. |
| **Cryptographic Proof** ("Did Entra sign it?") | **`SAML Certificates`** | `<Signature>...</Signature>` | `Invalid Signature`: SP holds an expired/mismatched `.cer`. |

### Zero-Downtime SAML Signing Certificate Rotation
Unlike OIDC (which auto-discovers keys via `jwks_uri`), most SAML Service Providers store a static public `.cer` file. Activating a new certificate in Entra before updating the SP causes an immediate SSO outage.

**Safe rollover sequence:**
1. Generate the new signing certificate in Entra ID (**keep it Inactive**).
2. Download the new `.cer` (or Federation Metadata XML) and upload it to the Service Provider first.
3. Flip the new certificate to **Active** in Entra ID.

---

## 4. SCIM 2.0 Lifecycle & Offboarding Mechanics

```
[Entra ID Provisioning Engine] ──HTTPS + Secret Bearer Token──▶ [SaaS /scim/v2/Users]
   • Joiner (User assigned):     POST /Users (provisions account before first login)
   • Mover  (UPN/Role changed):  PATCH /Users/{id} (syncs updated email/attributes)
   • Leaver (Unassigned/Disabled): PATCH /Users/{id} {"active": false}
```

### Key Enterprise Caveats
1. **Soft-Disable (`PATCH {"active": false}`) vs. Hard Delete (`DELETE`):** Unassigning or disabling a user triggers `PATCH` with `"active": false` to block login and free seats while preserving ticket/audit ownership history.
2. **40-Minute Sync Latency Gap:** Entra's SCIM engine runs incremental syncs roughly every 40 minutes. For urgent terminations, trigger **Provision on demand** (or revoke SaaS sessions directly) rather than waiting for the scheduled sync cycle.
3. **SAML + SCIM Coupling:** Pairing SAML with SCIM prevents broken logins after email/UPN renames (`Mover` updates the SaaS account proactively before the next SAML assertion arrives).
