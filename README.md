# CertVault — Secure Certificate Issuing and Verification

A Flask prototype for issuing digitally signed certificates, selective disclosure using a custom Merkle Tree, one-time student claiming, expiring share links, certificate expiry, revocation, encrypted storage, role-based access and a hash-chained audit log.

## Run on Windows
1. Install Python 3.10 or newer.
2. Open PowerShell in this folder.
3. Run:
   ```powershell
   py -m venv venv
   .\venv\Scripts\Activate.ps1
   pip install -r requirements.txt
   py app.py
   ```
4. Open http://127.0.0.1:5000

If PowerShell blocks activation, run:
`Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass`

## Demo accounts
- Registrar: `registrar` / `Registrar123!`
- Student: `student` / `Student123!`
- Employer: `employer` / `Employer123!`

## Demo workflow
1. Login as registrar and issue a certificate. Copy the one-time claim code shown once.
2. Login as student, open Claim Certificate, enter certificate number and claim code.
3. Student dashboard → Share → select only the fields to disclose and set link lifetime.
4. Open the generated link in a private/incognito browser window. The public verification page displays GENUINE, TAMPERED, EXPIRED, REVOKED, or LINK EXPIRED.
5. Login as registrar to revoke a certificate or inspect the audit log.

## Merkle Tree design
- Each leaf is `SHA256("LEAF|" + field_name + "|" + field_value)`.
- Internal nodes are `SHA256("NODE|" + smaller_child_hash + larger_child_hash)`. Sorting children makes proof verification independent of left/right ordering.
- An odd unpaired node is promoted unchanged to the next level.
- A proof contains the sibling hash at each level; a promoted node has a null sibling.
- Verification recomputes the leaf and each parent and compares the final hash to the signed Merkle root.
- RSA-PSS with SHA-256 signs the Merkle root, not the full certificate document.

## Expiry
The certificate expiry date is included as a Merkle-protected field. Verification checks it separately from the share-link expiry. A certificate can therefore have a valid signature but still be EXPIRED.

## Security notes / limitations
This is an academic prototype, not production-ready. Change demo passwords and Flask secret before deployment; use HTTPS, secure cookie settings, CSRF protection, persistent key management and stronger account lockout/rate limiting before production. The prototype stores private keys locally and has no email/SMS delivery. The one-time claim code is displayed to the registrar for controlled demo handoff. The Employer demo account is provided, but public verification intentionally requires no login.

## Secure and Vulnerable mode (before/after demo)
The app reads `CERTVAULT_MODE` (default `secure`). A banner at the top of every page shows the active mode.

Windows PowerShell:
```powershell
$env:CERTVAULT_MODE="vulnerable"; py app.py   # before
$env:CERTVAULT_MODE="secure"; py app.py       # after
```

| OWASP item | Vulnerable mode | Secure mode |
|---|---|---|
| Injection | Login query built by string concatenation, `registrar' --` logs in without a password | Parameterized query, same input is rejected |
| Authentication Failures | No lockout, no rate limiting | 5 failed logins lock the account for 5 minutes, 10 login POSTs per minute per IP |
| Broken Access Control | Any logged-in user can open `/audit`, `/issue`, `/revoke`; students can open other students' share pages | `role_required` returns 403; share page checks ownership |
| Cryptographic Failures | Hardcoded session secret | Secret from `CERTVAULT_SECRET` or random at startup |
| Input validation | Student ID, year, CGPA, length and expiry checks skipped | All checks enforced |
| Other hardening (secure only) | None | CSRF token on every POST, security headers (CSP, X-Frame-Options, nosniff, Referrer-Policy), debug off |
