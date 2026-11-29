/**
 * Starter knowledge base for Vectorize (seed with POST /v1/knowledge/seed as an admin).
 * Short, original summaries — extend with CWE / OWASP / MITRE ATT&CK entries and your own runbooks.
 */
export const KNOWLEDGE_SEED: { id: string; kind: string; text: string }[] = [
  {
    id: "cwe-89",
    kind: "cwe",
    text: "CWE-89 SQL injection: user input concatenated into a SQL string lets an attacker read or change the database. Fix with parameterized queries / prepared statements; never build SQL with string formatting.",
  },
  {
    id: "cwe-79",
    kind: "cwe",
    text: "CWE-79 Cross-site scripting: untrusted data written into HTML without encoding runs attacker script in the victim's browser. Fix by using the framework's auto-escaping, avoiding innerHTML/dangerouslySetInnerHTML, and adding a Content-Security-Policy.",
  },
  {
    id: "cwe-78",
    kind: "cwe",
    text: "CWE-78 OS command injection: passing user input to a shell lets an attacker run commands on the server. Fix by calling the program directly with an argument array (no shell) and validating input against an allow-list.",
  },
  {
    id: "cwe-798",
    kind: "cwe",
    text: "CWE-798 Hard-coded credentials: secrets in source code leak through repositories and builds. Move them to environment variables or a secrets manager, and rotate the exposed secret immediately because git history keeps it.",
  },
  {
    id: "cwe-22",
    kind: "cwe",
    text: "CWE-22 Path traversal: file paths built from user input can escape the intended folder with ../ sequences. Resolve the path and check it stays under an allowed base directory.",
  },
  {
    id: "cwe-502",
    kind: "cwe",
    text: "CWE-502 Insecure deserialization: deserializing untrusted data (pickle, Java serialization, YAML load) can execute code. Use safe formats like JSON or safe loaders.",
  },
  {
    id: "cwe-327",
    kind: "cwe",
    text: "CWE-327 Broken cryptography: MD5, SHA-1 or DES for passwords or signatures can be cracked. Use bcrypt/argon2 for passwords and modern algorithms (AES-GCM, SHA-256+).",
  },
  {
    id: "iac-public-bucket",
    kind: "iac",
    text: "Public object storage bucket: anonymous read access exposes every file in the bucket. Remove public access, serve files through signed URLs, and enable access logging.",
  },
  {
    id: "iac-open-ingress",
    kind: "iac",
    text: "Security group or firewall rule open to 0.0.0.0/0 on SSH, RDP or database ports invites brute force. Restrict to known IP ranges or put the service behind Zero Trust access.",
  },
  {
    id: "dep-vuln",
    kind: "dependency",
    text: "Vulnerable dependency: prioritize upgrades when the vulnerable function is reachable from your code, the package is internet-facing, and a public exploit exists. Upgrade to the first fixed version and re-run tests.",
  },
  {
    id: "attack-t1552",
    kind: "attack",
    text: "MITRE ATT&CK T1552 Unsecured Credentials: attackers search code, config files and repositories for passwords and keys. Leaked secrets in a repository map to this technique.",
  },
  {
    id: "attack-t1190",
    kind: "attack",
    text: "MITRE ATT&CK T1190 Exploit Public-Facing Application: injection flaws in web apps are a common initial access path for attacks on small businesses.",
  },
];
