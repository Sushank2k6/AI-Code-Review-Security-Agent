# Hardcoded secrets (CWE-798)
Do not store passwords or API keys in source code. Read them from environment variables or a secrets manager and rotate any exposed key.

# Weak password hashing (CWE-328, CWE-916)
MD5 and SHA-1 are unsafe for passwords. Use Argon2id, scrypt or bcrypt with a per-user salt.

# Insecure deserialization (CWE-502)
Do not load untrusted data with pickle or Java native serialization. Use JSON with schema validation.

# Disabled TLS verification (CWE-295)
Never set verify=False or trust all certificates.
