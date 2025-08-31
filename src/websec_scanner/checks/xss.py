"""Cross-Site Scripting (XSS) vulnerability checker for WebSec Scanner."""

from typing import Any, Dict, List, Optional

from .base import BaseChecker
from ..models import Finding, Target, VulnerabilityType, Severity
from ..utils.http import HTTPClient
from ..utils.signatures import detect_xss_reflection, get_xss_payloads


class XSSChecker(BaseChecker):
    """Checker for Cross-Site Scripting (XSS) vulnerabilities."""
    
    def __init__(self):
        """Initialize the XSS checker."""
        super().__init__(
            name="XSS",
            description="Detects reflected XSS vulnerabilities through payload injection and response analysis"
        )
        self.payloads = get_xss_payloads()
    
    def get_vulnerability_types(self) -> List[VulnerabilityType]:
        """Get vulnerability types this checker can detect.
        
        Returns:
            List of vulnerability types
        """
        return [VulnerabilityType.XSS]
    
    def validate_target(self, target: Target) -> bool:
        """Validate if target is suitable for XSS testing.
        
        Args:
            target: Target to validate
            
        Returns:
            True if target is valid
        """
        # Check if target has parameters to test
        if not target.parameters and not target.form_data:
            return False
        
        # Check if target method allows parameter injection
        if target.method not in ['GET', 'POST']:
            return False
        
        return True
    
    def check(self, target: Target, **kwargs: Any) -> List[Finding]:
        """Check target for XSS vulnerabilities.
        
        Args:
            target: Target to check
            **kwargs: Additional arguments including HTTP client
            
        Returns:
            List of findings
        """
        http_client = kwargs.get('http_client')
        if not http_client:
            self.logger.error("HTTP client required for XSS testing")
            return []
        
        findings = []
        
        # Test URL parameters
        if target.parameters:
            findings.extend(self._test_url_parameters(target, http_client))
        
        # Test form data
        if target.form_data:
            findings.extend(self._test_form_data(target, http_client))
        
        return findings
    
    def _test_url_parameters(self, target: Target, http_client: HTTPClient) -> List[Finding]:
        """Test URL parameters for XSS.
        
        Args:
            target: Target to test
            http_client: HTTP client for making requests
            
        Returns:
            List of findings
        """
        findings = []
        
        for param_name, param_value in target.parameters.items():
            # Skip non-string parameters
            if not isinstance(param_value, str):
                continue
            
            # Test each payload
            for payload in self.payloads:
                # Create test parameters
                test_params = target.parameters.copy()
                test_params[param_name] = payload
                
                # Make test request
                response, error = http_client.make_request(
                    target.method,
                    str(target.url),
                    params=test_params
                )
                
                if error:
                    self.logger.debug(f"Error testing parameter {param_name}: {error}")
                    continue
                
                if response is None:
                    continue
                
                # Analyze response for XSS reflection
                findings.extend(self._analyze_response(
                    target, param_name, payload, response, "URL parameter"
                ))
        
        return findings
    
    def _test_form_data(self, target: Target, http_client: HTTPClient) -> List[Finding]:
        """Test form data for XSS.
        
        Args:
            target: Target to test
            http_client: HTTP client for making requests
            
        Returns:
            List of findings
        """
        findings = []
        
        if target.method != 'POST' or not target.form_data:
            return findings
        
        for field_name, field_value in target.form_data.items():
            # Skip non-string fields
            if not isinstance(field_value, str):
                continue
            
            # Test each payload
            for payload in self.payloads:
                # Create test form data
                test_form_data = target.form_data.copy()
                test_form_data[field_name] = payload
                
                # Make test request
                response, error = http_client.make_request(
                    'POST',
                    str(target.url),
                    data=test_form_data
                )
                
                if error:
                    self.logger.debug(f"Error testing form field {field_name}: {error}")
                    continue
                
                if response is None:
                    continue
                
                # Analyze response for XSS reflection
                findings.extend(self._analyze_response(
                    target, field_name, payload, response, "form field"
                ))
        
        return findings
    
    def _analyze_response(
        self,
        target: Target,
        param_name: str,
        payload: str,
        response: Any,
        param_type: str
    ) -> List[Finding]:
        """Analyze response for XSS indicators.
        
        Args:
            target: Target being tested
            param_name: Name of parameter being tested
            payload: Payload that was injected
            response: Response to analyze
            param_type: Type of parameter (URL parameter, form field)
            
        Returns:
            List of findings
        """
        findings = []
        
        try:
            response_text = response.text
            response_status = response.status_code
            
            # Check for XSS payload reflection
            if detect_xss_reflection(response_text, payload):
                # Determine severity based on context analysis
                severity = self._determine_xss_severity(response_text, payload)
                
                finding = self.create_finding(
                    vulnerability_type=VulnerabilityType.XSS,
                    target=target,
                    evidence=f"XSS payload reflection detected in {param_type} '{param_name}': {payload}",
                    severity=severity,
                    description=f"Cross-Site Scripting (XSS) vulnerability detected in {param_type} '{param_name}' using payload '{payload}'. The payload is reflected in the response without proper encoding.",
                    recommendation=f"Implement proper output encoding for {param_type} '{param_name}'. Use context-aware encoding (HTML, JavaScript, CSS, URL) and implement Content Security Policy (CSP) headers.",
                    parameter=param_name,
                    cwe_id="CWE-79",
                    owasp_category="A03:2021 - Injection",
                    confidence=0.8
                )
                findings.append(finding)
                
                # Log the finding
                self.logger.finding(
                    severity.value,
                    f"XSS in {param_type} '{param_name}' - payload reflection detected"
                )
            
            # Check for additional XSS indicators
            additional_indicators = self._check_additional_indicators(response_text, payload)
            if additional_indicators:
                for indicator in additional_indicators:
                    finding = self.create_finding(
                        vulnerability_type=VulnerabilityType.XSS,
                        target=target,
                        evidence=f"XSS indicator detected: {indicator}",
                        severity=Severity.LOW,
                        description=f"Potential XSS indicator detected in {param_type} '{param_name}': {indicator}. This may indicate incomplete input sanitization.",
                        recommendation=f"Review input validation and output encoding for {param_type} '{param_name}'. Ensure all user inputs are properly sanitized.",
                        parameter=param_name,
                        cwe_id="CWE-79",
                        owasp_category="A03:2021 - Injection",
                        confidence=0.5
                    )
                    findings.append(finding)
        
        except Exception as e:
            self.logger.error(f"Error analyzing response: {str(e)}")
        
        return findings
    
    def _determine_xss_severity(self, response_text: str, payload: str) -> Severity:
        """Determine the severity of an XSS vulnerability based on context.
        
        Args:
            response_text: Response text containing the payload
            payload: XSS payload that was injected
            
        Returns:
            Severity level
        """
        # Check if payload is in dangerous contexts
        if self._is_in_script_context(response_text, payload):
            return Severity.HIGH
        
        if self._is_in_event_handler_context(response_text, payload):
            return Severity.HIGH
        
        if self._is_in_css_context(response_text, payload):
            return Severity.MEDIUM
        
        if self._is_in_html_context(response_text, payload):
            return Severity.MEDIUM
        
        # Default to medium if context can't be determined
        return Severity.MEDIUM
    
    def _is_in_script_context(self, response_text: str, payload: str) -> bool:
        """Check if payload is in a script context.
        
        Args:
            response_text: Response text to analyze
            payload: Payload to check
            
        Returns:
            True if payload is in script context
        """
        # Look for payload within <script> tags
        script_patterns = [
            f'<script>{payload}',
            f'<script type="text/javascript">{payload}',
            f'<script language="javascript">{payload}',
            f'<script>{payload}</script>'
        ]
        
        return any(pattern in response_text for pattern in script_patterns)
    
    def _is_in_event_handler_context(self, response_text: str, payload: str) -> bool:
        """Check if payload is in an event handler context.
        
        Args:
            response_text: Response text to analyze
            payload: Payload to check
            
        Returns:
            True if payload is in event handler context
        """
        # Look for payload in event handler attributes
        event_patterns = [
            f'onload={payload}',
            f'onerror={payload}',
            f'onclick={payload}',
            f'onmouseover={payload}',
            f'onfocus={payload}',
            f'onblur={payload}'
        ]
        
        return any(pattern in response_text for pattern in event_patterns)
    
    def _is_in_css_context(self, response_text: str, payload: str) -> bool:
        """Check if payload is in a CSS context.
        
        Args:
            response_text: Response text to analyze
            payload: Payload to check
            
        Returns:
            True if payload is in CSS context
        """
        # Look for payload in style attributes or <style> tags
        css_patterns = [
            f'style="{payload}',
            f'<style>{payload}',
            f'<style type="text/css">{payload}'
        ]
        
        return any(pattern in response_text for pattern in css_patterns)
    
    def _is_in_html_context(self, response_text: str, payload: str) -> bool:
        """Check if payload is in an HTML context.
        
        Args:
            response_text: Response text to analyze
            payload: Payload to check
            
        Returns:
            True if payload is in HTML context
        """
        # Look for payload in HTML attributes or content
        html_patterns = [
            f'<div>{payload}',
            f'<span>{payload}',
            f'<p>{payload}',
            f'<td>{payload}',
            f'<th>{payload}',
            f'<h1>{payload}',
            f'<h2>{payload}',
            f'<h3>{payload}'
        ]
        
        return any(pattern in response_text for pattern in html_patterns)
    
    def _check_additional_indicators(self, response_text: str, payload: str) -> List[str]:
        """Check for additional XSS indicators.
        
        Args:
            response_text: Response text to analyze
            payload: Payload that was injected
            
        Returns:
            List of additional indicators found
        """
        indicators = []
        
        # Check for unescaped HTML characters
        if '<' in payload and '<' in response_text:
            indicators.append("Unescaped HTML characters")
        
        # Check for unescaped quotes
        if '"' in payload and '"' in response_text:
            indicators.append("Unescaped quotes")
        
        # Check for unescaped ampersands
        if '&' in payload and '&' in response_text:
            indicators.append("Unescaped ampersands")
        
        # Check for incomplete encoding
        if self._has_incomplete_encoding(response_text, payload):
            indicators.append("Incomplete input encoding")
        
        return indicators
    
    def _has_incomplete_encoding(self, response_text: str, payload: str) -> bool:
        """Check if response has incomplete encoding.
        
        Args:
            response_text: Response text to analyze
            payload: Original payload
            
        Returns:
            True if encoding appears incomplete
        """
        # Check if some special characters are encoded but others aren't
        has_encoded = any(
            char in response_text for char in ['&lt;', '&gt;', '&quot;', '&amp;']
        )
        has_raw = any(
            char in response_text for char in ['<', '>', '"', '&']
        )
        
        return has_encoded and has_raw
    
    def get_payloads(self) -> List[str]:
        """Get XSS test payloads.
        
        Returns:
            List of payloads
        """
        return self.payloads.copy()
    
    def add_payload(self, payload: str) -> None:
        """Add a custom payload to the checker.
        
        Args:
            payload: XSS payload to add
        """
        if payload not in self.payloads:
            self.payloads.append(payload)
            self.logger.info(f"Added custom XSS payload: {payload}")
    
    def remove_payload(self, payload: str) -> bool:
        """Remove a payload from the checker.
        
        Args:
            payload: Payload to remove
            
        Returns:
            True if payload was removed
        """
        if payload in self.payloads:
            self.payloads.remove(payload)
            self.logger.info(f"Removed XSS payload: {payload}")
            return True
        return False
