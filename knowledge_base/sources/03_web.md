# Cross-site scripting XSS (CWE-79)
Encode output for its context, keep template auto-escaping on, avoid innerHTML with user data, add Content Security Policy.

# Cross-site request forgery CSRF (CWE-352)
Protect state-changing requests with anti-CSRF tokens and SameSite cookies.

# Server-side request forgery SSRF (CWE-918)
Allowlist destination hosts, block private and metadata IP ranges, do not follow redirects blindly.

# Path traversal (CWE-22)
Resolve the canonical path and confirm it stays inside the allowed base directory.

# Broken access control (CWE-862)
Deny by default and check authorization on the server for every request and object.
