# SQL injection (CWE-89). Ref: https://cheatsheetseries.owasp.org/
SQL injection happens when untrusted input is concatenated into a query. Prevent it with parameterized queries or prepared statements. Python: cursor.execute("SELECT * FROM users WHERE name = %s", (name,)). Java: PreparedStatement with ? and setString.

# Command injection (CWE-78)
Never build shell commands from user input. Python: subprocess.run(["cat", filename], check=True) without shell=True, and validate the filename. Java: ProcessBuilder with separate arguments.
