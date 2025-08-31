"""Vulnerability signatures and detection patterns for WebSec Scanner."""

from typing import Dict, List, Pattern
import re


class VulnerabilitySignatures:
    """Contains signatures for detecting various vulnerabilities."""
    
    # SQL Injection error patterns
    SQL_ERROR_PATTERNS: Dict[str, List[Pattern]] = {
        'mysql': [
            re.compile(r'mysql_fetch_array\(\)', re.IGNORECASE),
            re.compile(r'mysql_num_rows\(\)', re.IGNORECASE),
            re.compile(r'mysql_fetch_assoc\(\)', re.IGNORECASE),
            re.compile(r'mysql error', re.IGNORECASE),
            re.compile(r'mysql warning', re.IGNORECASE),
            re.compile(r'you have an error in your sql syntax', re.IGNORECASE),
            re.compile(r'warning: mysql', re.IGNORECASE),
            re.compile(r'mysql server version', re.IGNORECASE),
            re.compile(r'access denied for user', re.IGNORECASE),
            re.compile(r'mysql connection failed', re.IGNORECASE),
        ],
        'postgresql': [
            re.compile(r'postgresql query failed', re.IGNORECASE),
            re.compile(r'psql error', re.IGNORECASE),
            re.compile(r'postgresql error', re.IGNORECASE),
            re.compile(r'pg_query\(\)', re.IGNORECASE),
            re.compile(r'postgresql warning', re.IGNORECASE),
            re.compile(r'psql warning', re.IGNORECASE),
        ],
        'mssql': [
            re.compile(r'microsoft ole db provider for sql server', re.IGNORECASE),
            re.compile(r'odbc sql server driver', re.IGNORECASE),
            re.compile(r'sql server error', re.IGNORECASE),
            re.compile(r'mssql error', re.IGNORECASE),
            re.compile(r'sql server warning', re.IGNORECASE),
            re.compile(r'ole db provider for sql server', re.IGNORECASE),
        ],
        'oracle': [
            re.compile(r'ora-\d+', re.IGNORECASE),
            re.compile(r'oracle error', re.IGNORECASE),
            re.compile(r'oracle warning', re.IGNORECASE),
            re.compile(r'ora error', re.IGNORECASE),
            re.compile(r'ora warning', re.IGNORECASE),
        ],
        'sqlite': [
            re.compile(r'sqlite error', re.IGNORECASE),
            re.compile(r'sqlite warning', re.IGNORECASE),
            re.compile(r'sqlite3 error', re.IGNORECASE),
            re.compile(r'sqlite3 warning', re.IGNORECASE),
        ]
    }
    
    # XSS payloads for testing
    XSS_PAYLOADS: List[str] = [
        '"><svg/onload=alert(1)>',
        '"><img src=x onerror=alert(1)>',
        '"><script>alert(1)</script>',
        'javascript:alert(1)',
        '"><iframe src=javascript:alert(1)>',
        '"><body onload=alert(1)>',
        '"><div onmouseover=alert(1)>',
        '"><input onfocus=alert(1) autofocus>',
        '"><textarea onblur=alert(1)>',
        '"><select onchange=alert(1)>',
    ]
    
    # SQL Injection payloads (safe for testing)
    SQLI_PAYLOADS: List[str] = [
        "' OR '1'='1",
        "1 OR 1=1",
        "'--",
        "') OR ('1'='1",
        "' UNION SELECT NULL--",
        "' AND 1=1--",
        "' OR 1=1#",
        "' OR '1'='1'#",
        "admin'--",
        "admin'#",
    ]
    
    # CSRF token patterns
    CSRF_TOKEN_PATTERNS: List[Pattern] = [
        re.compile(r'csrf', re.IGNORECASE),
        re.compile(r'_token', re.IGNORECASE),
        re.compile(r'authenticity_token', re.IGNORECASE),
        re.compile(r'xsrf', re.IGNORECASE),
        re.compile(r'csrf_token', re.IGNORECASE),
        re.compile(r'csrf-token', re.IGNORECASE),
        re.compile(r'xsrf_token', re.IGNORECASE),
        re.compile(r'xsrf-token', re.IGNORECASE),
    ]
    
    # State-changing form actions
    STATE_CHANGE_ACTIONS: List[str] = [
        'update', 'delete', 'create', 'add', 'remove', 'modify',
        'change', 'edit', 'save', 'submit', 'post', 'put',
        'transfer', 'withdraw', 'deposit', 'purchase', 'order',
        'register', 'unregister', 'subscribe', 'unsubscribe'
    ]
    
    # Sensitive file extensions
    SENSITIVE_EXTENSIONS: List[str] = [
        '.bak', '.backup', '.old', '.tmp', '.temp', '.log',
        '.sql', '.db', '.sqlite', '.config', '.conf', '.ini',
        '.env', '.htaccess', '.htpasswd', '.git', '.svn'
    ]
    
    # Directory traversal patterns
    PATH_TRAVERSAL_PATTERNS: List[str] = [
        '../../../etc/passwd',
        '..\\..\\..\\windows\\system32\\drivers\\etc\\hosts',
        '....//....//....//etc/passwd',
        '..%2F..%2F..%2Fetc%2Fpasswd',
        '..%252F..%252F..%252Fetc%252Fpasswd',
    ]
    
    # Command injection patterns
    COMMAND_INJECTION_PATTERNS: List[str] = [
        '; ls',
        '| whoami',
        '& dir',
        '`id`',
        '$(whoami)',
        '; cat /etc/passwd',
        '| netstat -an',
        '& type C:\\windows\\system32\\drivers\\etc\\hosts',
    ]
    
    # XXE patterns
    XXE_PAYLOADS: List[str] = [
        '<?xml version="1.0" encoding="ISO-8859-1"?><!DOCTYPE foo [<!ELEMENT foo ANY ><!ENTITY xxe SYSTEM "file:///etc/passwd" >]><foo>&xxe;</foo>',
        '<?xml version="1.0" encoding="ISO-8859-1"?><!DOCTYPE data [<!ENTITY file SYSTEM "file:///etc/passwd">]><data>&file;</data>',
    ]
    
    # SSRF patterns
    SSRF_PAYLOADS: List[str] = [
        'http://localhost',
        'http://127.0.0.1',
        'http://0.0.0.0',
        'http://[::1]',
        'file:///etc/passwd',
        'dict://localhost:11211/stat',
        'ftp://localhost',
    ]


def detect_sql_error(response_text: str) -> Dict[str, bool]:
    """Detect SQL errors in response text.
    
    Args:
        response_text: Response text to analyze
        
    Returns:
        Dictionary mapping database types to detection results
    """
    results = {}
    
    for db_type, patterns in VulnerabilitySignatures.SQL_ERROR_PATTERNS.items():
        detected = any(pattern.search(response_text) for pattern in patterns)
        results[db_type] = detected
    
    return results


def detect_xss_reflection(response_text: str, payload: str) -> bool:
    """Detect XSS payload reflection in response.
    
    Args:
        response_text: Response text to analyze
        payload: XSS payload that was injected
        
    Returns:
        True if payload is reflected
    """
    # Clean the payload for comparison
    clean_payload = payload.replace('<', '').replace('>', '').replace('"', '').replace("'", '')
    
    # Check if payload content is reflected
    return clean_payload in response_text


def detect_csrf_token(html_content: str) -> bool:
    """Detect presence of CSRF tokens in HTML.
    
    Args:
        html_content: HTML content to analyze
        
    Returns:
        True if CSRF token is found
    """
    return any(pattern.search(html_content) for pattern in VulnerabilitySignatures.CSRF_TOKEN_PATTERNS)


def is_state_changing_action(action: str) -> bool:
    """Check if form action indicates state change.
    
    Args:
        action: Form action or URL path
        
    Returns:
        True if action is state-changing
    """
    action_lower = action.lower()
    return any(state_action in action_lower for state_action in VulnerabilitySignatures.STATE_CHANGE_ACTIONS)


def detect_sensitive_files(url: str) -> bool:
    """Detect potentially sensitive file extensions.
    
    Args:
        url: URL to check
        
    Returns:
        True if URL contains sensitive extension
    """
    url_lower = url.lower()
    return any(ext in url_lower for ext in VulnerabilitySignatures.SENSITIVE_EXTENSIONS)


def get_sql_payloads() -> List[str]:
    """Get SQL injection test payloads.
    
    Returns:
        List of SQL injection payloads
    """
    return VulnerabilitySignatures.SQLI_PAYLOADS.copy()


def get_xss_payloads() -> List[str]:
    """Get XSS test payloads.
    
    Returns:
        List of XSS payloads
    """
    return VulnerabilitySignatures.XSS_PAYLOADS.copy()


def get_path_traversal_payloads() -> List[str]:
    """Get path traversal test payloads.
    
    Returns:
        List of path traversal payloads
    """
    return VulnerabilitySignatures.PATH_TRAVERSAL_PATTERNS.copy()


def get_command_injection_payloads() -> List[str]:
    """Get command injection test payloads.
    
    Returns:
        List of command injection payloads
    """
    return VulnerabilitySignatures.COMMAND_INJECTION_PATTERNS.copy()


def get_xxe_payloads() -> List[str]:
    """Get XXE test payloads.
    
    Returns:
        List of XXE payloads
    """
    return VulnerabilitySignatures.XXE_PAYLOADS.copy()


def get_ssrf_payloads() -> List[str]:
    """Get SSRF test payloads.
    
    Returns:
        List of SSRF payloads
    """
    return VulnerabilitySignatures.SSRF_PAYLOADS.copy()
