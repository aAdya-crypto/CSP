"""Cross-Site Request Forgery (CSRF) vulnerability checker for WebSec Scanner."""

from typing import Any, Dict, List, Optional

from .base import BaseChecker
from ..models import Finding, Target, VulnerabilityType, Severity
from ..utils.http import HTTPClient
from ..utils.signatures import detect_csrf_token, is_state_changing_action


class CSRFChecker(BaseChecker):
    """Checker for Cross-Site Request Forgery (CSRF) vulnerabilities."""
    
    def __init__(self):
        """Initialize the CSRF checker."""
        super().__init__(
            name="CSRF",
            description="Detects CSRF vulnerabilities by analyzing forms and checking for anti-CSRF tokens"
        )
    
    def get_vulnerability_types(self) -> List[VulnerabilityType]:
        """Get vulnerability types this checker can detect.
        
        Returns:
            List of vulnerability types
        """
        return [VulnerabilityType.CSRF]
    
    def validate_target(self, target: Target) -> bool:
        """Validate if target is suitable for CSRF testing.
        
        Args:
            target: Target to validate
            
        Returns:
            True if target is valid
        """
        # CSRF checker works with forms and POST requests
        if target.method != 'POST':
            return False
        
        # Check if target has form data
        if not target.form_data:
            return False
        
        return True
    
    def check(self, target: Target, **kwargs: Any) -> List[Finding]:
        """Check target for CSRF vulnerabilities.
        
        Args:
            target: Target to check
            **kwargs: Additional arguments including HTTP client
            
        Returns:
            List of findings
        """
        http_client = kwargs.get('http_client')
        if not http_client:
            self.logger.error("HTTP client required for CSRF testing")
            return []
        
        findings = []
        
        # Check if this is a state-changing action
        if not self._is_state_changing_action(target):
            return findings
        
        # Check for CSRF protection
        csrf_protection = self._check_csrf_protection(target, http_client)
        
        if not csrf_protection['has_token']:
            # Determine severity based on context
            severity = self._determine_csrf_severity(target, csrf_protection)
            
            finding = self.create_finding(
                vulnerability_type=VulnerabilityType.CSRF,
                target=target,
                evidence=f"Missing CSRF protection for state-changing action: {target.url}",
                severity=severity,
                description=f"Cross-Site Request Forgery (CSRF) vulnerability detected. The form at {target.url} performs a state-changing action but lacks proper CSRF protection.",
                recommendation="Implement anti-CSRF tokens, use SameSite cookie attributes, and consider implementing additional CSRF protection mechanisms like double-submit cookies or custom headers.",
                cwe_id="CWE-352",
                owasp_category="A01:2021 - Broken Access Control",
                confidence=0.8
            )
            findings.append(finding)
            
            self.logger.finding(
                severity.value,
                f"CSRF vulnerability - missing protection for {target.url}"
            )
        
        return findings
    
    def _is_state_changing_action(self, target: Target) -> bool:
        """Check if the target performs a state-changing action.
        
        Args:
            target: Target to check
            
        Returns:
            True if action is state-changing
        """
        # Check URL path for state-changing keywords
        url_path = str(target.url).lower()
        if is_state_changing_action(url_path):
            return True
        
        # Check form field names for state-changing actions
        if target.form_data:
            for field_name in target.form_data.keys():
                if is_state_changing_action(field_name.lower()):
                    return True
        
        return False
    
    def _check_csrf_protection(self, target: Target, http_client: HTTPClient) -> Dict[str, Any]:
        """Check for CSRF protection mechanisms.
        
        Args:
            target: Target to check
            http_client: HTTP client for making requests
            
        Returns:
            Dictionary with CSRF protection analysis
        """
        protection_info = {
            'has_token': False,
            'has_samesite': False,
            'has_custom_header': False,
            'token_type': None,
            'token_field': None
        }
        
        # First, get the form page to analyze for CSRF tokens
        form_page_response, error = http_client.make_request('GET', str(target.url))
        if error or not form_page_response:
            return protection_info
        
        form_page_html = form_page_response.text
        
        # Check for CSRF tokens in the form page
        if detect_csrf_token(form_page_html):
            protection_info['has_token'] = True
            protection_info['token_type'] = 'form_token'
            
            # Try to identify the token field
            token_field = self._identify_csrf_token_field(form_page_html)
            if token_field:
                protection_info['token_field'] = token_field
        
        # Check for SameSite cookie attributes
        protection_info['has_samesite'] = self._check_samesite_cookies(form_page_response)
        
        # Check for custom CSRF headers
        protection_info['has_custom_header'] = self._check_custom_csrf_headers(target, http_client)
        
        return protection_info
    
    def _identify_csrf_token_field(self, html_content: str) -> Optional[str]:
        """Identify the CSRF token field name in the HTML.
        
        Args:
            html_content: HTML content to analyze
            
        Returns:
            Token field name or None
        """
        import re
        
        # Common CSRF token field patterns
        token_patterns = [
            r'name=["\'](csrf_token|_token|authenticity_token|xsrf_token)["\']',
            r'name=["\'](.*?token.*?)["\']',
            r'id=["\'](csrf_token|_token|authenticity_token|xsrf_token)["\']',
            r'id=["\'](.*?token.*?)["\']'
        ]
        
        for pattern in token_patterns:
            match = re.search(pattern, html_content, re.IGNORECASE)
            if match:
                if 'token' in match.group(1).lower():
                    return match.group(1)
        
        return None
    
    def _check_samesite_cookies(self, response: Any) -> bool:
        """Check if response has SameSite cookie attributes.
        
        Args:
            response: Response to check
            
        Returns:
            True if SameSite cookies are present
        """
        cookies = response.headers.get('Set-Cookie', '')
        if not cookies:
            return False
        
        # Check for SameSite attribute
        return 'SameSite=' in cookies
    
    def _check_custom_csrf_headers(self, target: Target, http_client: HTTPClient) -> bool:
        """Check for custom CSRF protection headers.
        
        Args:
            target: Target to check
            http_client: HTTP client for making requests
            
        Returns:
            True if custom CSRF headers are present
        """
        # Common CSRF header names
        csrf_headers = [
            'X-CSRF-Token',
            'X-XSRF-Token',
            'X-Requested-With',
            'X-CSRF-Header',
            'X-Protection-Token'
        ]
        
        # Check if any of these headers are required
        for header in csrf_headers:
            # Make a request without the header
            response_without_header, _ = http_client.make_request(
                target.method,
                str(target.url),
                data=target.form_data
            )
            
            # Make a request with the header
            headers = {header: 'test_value'}
            response_with_header, _ = http_client.make_request(
                target.method,
                str(target.url),
                data=target.form_data,
                headers=headers
            )
            
            # If responses are different, the header might be required
            if (response_without_header and response_with_header and
                response_without_header.status_code != response_with_header.status_code):
                return True
        
        return False
    
    def _determine_csrf_severity(self, target: Target, protection_info: Dict[str, Any]) -> Severity:
        """Determine the severity of a CSRF vulnerability.
        
        Args:
            target: Target being tested
            protection_info: CSRF protection analysis
            
        Returns:
            Severity level
        """
        # High severity if no protection at all
        if not any([protection_info['has_token'], protection_info['has_samesite'], protection_info['has_custom_header']]):
            return Severity.HIGH
        
        # Medium severity if some protection exists but is incomplete
        if protection_info['has_token'] or protection_info['has_samesite']:
            return Severity.MEDIUM
        
        # Low severity if custom headers are used
        if protection_info['has_custom_header']:
            return Severity.LOW
        
        return Severity.MEDIUM
    
    def get_csrf_indicators(self, target: Target) -> Dict[str, Any]:
        """Get CSRF vulnerability indicators for a target.
        
        Args:
            target: Target to analyze
            
        Returns:
            Dictionary with CSRF indicators
        """
        indicators = {
            'is_state_changing': self._is_state_changing_action(target),
            'method': target.method,
            'has_form_data': bool(target.form_data),
            'form_fields': list(target.form_data.keys()) if target.form_data else [],
            'url_path': str(target.url)
        }
        
        return indicators
