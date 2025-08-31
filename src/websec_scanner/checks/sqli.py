"""SQL Injection vulnerability checker for WebSec Scanner."""

from typing import Any, Dict, List, Optional

from .base import BaseChecker
from ..models import Finding, Target, VulnerabilityType, Severity
from ..utils.http import HTTPClient
from ..utils.signatures import detect_sql_error, get_sql_payloads


class SQLInjectionChecker(BaseChecker):
    """Checker for SQL Injection vulnerabilities."""
    
    def __init__(self):
        """Initialize the SQL injection checker."""
        super().__init__(
            name="SQLInjection",
            description="Detects SQL injection vulnerabilities through parameter testing and error analysis"
        )
        self.payloads = get_sql_payloads()
    
    def get_vulnerability_types(self) -> List[VulnerabilityType]:
        """Get vulnerability types this checker can detect.
        
        Returns:
            List of vulnerability types
        """
        return [VulnerabilityType.SQL_INJECTION]
    
    def validate_target(self, target: Target) -> bool:
        """Validate if target is suitable for SQL injection testing.
        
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
        """Check target for SQL injection vulnerabilities.
        
        Args:
            target: Target to check
            **kwargs: Additional arguments including HTTP client
            
        Returns:
            List of findings
        """
        http_client = kwargs.get('http_client')
        if not http_client:
            self.logger.error("HTTP client required for SQL injection testing")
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
        """Test URL parameters for SQL injection.
        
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
                
                # Analyze response for SQL errors
                findings.extend(self._analyze_response(
                    target, param_name, payload, response, "URL parameter"
                ))
        
        return findings
    
    def _test_form_data(self, target: Target, http_client: HTTPClient) -> List[Finding]:
        """Test form data for SQL injection.
        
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
                
                # Analyze response for SQL errors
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
        """Analyze response for SQL injection indicators.
        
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
            
            # Check for SQL errors in response
            sql_errors = detect_sql_error(response_text)
            
            for db_type, has_error in sql_errors.items():
                if has_error:
                    # High severity - SQL error detected
                    finding = self.create_finding(
                        vulnerability_type=VulnerabilityType.SQL_INJECTION,
                        target=target,
                        evidence=f"SQL error detected in {db_type} response: {payload}",
                        severity=Severity.HIGH,
                        description=f"SQL injection vulnerability detected in {param_type} '{param_name}' using payload '{payload}'. The application returned a {db_type} error, indicating successful SQL injection.",
                        recommendation=f"Implement proper input validation and use parameterized queries or prepared statements for {param_type} '{param_name}'. Sanitize all user inputs and avoid dynamic SQL construction.",
                        parameter=param_name,
                        cwe_id="CWE-89",
                        owasp_category="A03:2021 - Injection",
                        confidence=0.9
                    )
                    findings.append(finding)
                    
                    # Log the finding
                    self.logger.finding(
                        "HIGH",
                        f"SQL Injection in {param_type} '{param_name}' - {db_type} error detected"
                    )
            
            # Check for boolean-based injection indicators
            if not sql_errors and self._check_boolean_injection(target, param_name, payload, http_client):
                finding = self.create_finding(
                    vulnerability_type=VulnerabilityType.SQL_INJECTION,
                    target=target,
                    evidence=f"Boolean-based SQL injection detected in {param_type} '{param_name}'",
                    severity=Severity.MEDIUM,
                    description=f"Potential boolean-based SQL injection detected in {param_type} '{param_name}' using payload '{payload}'. The application shows different behavior based on SQL injection payloads.",
                    recommendation=f"Implement proper input validation and use parameterized queries for {param_type} '{param_name}'. Test thoroughly with various payloads to confirm vulnerability.",
                    parameter=param_name,
                    cwe_id="CWE-89",
                    owasp_category="A03:2021 - Injection",
                    confidence=0.7
                )
                findings.append(finding)
                
                self.logger.finding(
                    "MEDIUM",
                    f"Boolean-based SQL Injection in {param_type} '{param_name}'"
                )
            
            # Check for time-based injection indicators
            if self._check_time_based_injection(target, param_name, payload, http_client):
                finding = self.create_finding(
                    vulnerability_type=VulnerabilityType.SQL_INJECTION,
                    target=target,
                    evidence=f"Time-based SQL injection detected in {param_type} '{param_name}'",
                    severity=Severity.MEDIUM,
                    description=f"Potential time-based SQL injection detected in {param_type} '{param_name}' using payload '{payload}'. The application shows delayed responses indicating successful SQL injection.",
                    recommendation=f"Implement proper input validation and use parameterized queries for {param_type} '{param_name}'. Test response times to confirm vulnerability.",
                    parameter=param_name,
                    cwe_id="CWE-89",
                    owasp_category="A03:2021 - Injection",
                    confidence=0.6
                )
                findings.append(finding)
                
                self.logger.finding(
                    "MEDIUM",
                    f"Time-based SQL Injection in {param_type} '{param_name}'"
                )
        
        except Exception as e:
            self.logger.error(f"Error analyzing response: {str(e)}")
        
        return findings
    
    def _check_boolean_injection(
        self,
        target: Target,
        param_name: str,
        payload: str,
        http_client: HTTPClient
    ) -> bool:
        """Check for boolean-based SQL injection.
        
        Args:
            target: Target to test
            param_name: Parameter name
            payload: Payload used
            http_client: HTTP client
            
        Returns:
            True if boolean injection is detected
        """
        try:
            # Test with true condition
            true_params = target.parameters.copy()
            true_params[param_name] = "1 OR 1=1"
            
            true_response, _ = http_client.make_request(
                target.method,
                str(target.url),
                params=true_params
            )
            
            # Test with false condition
            false_params = target.parameters.copy()
            false_params[param_name] = "1 AND 1=2"
            
            false_response, _ = http_client.make_request(
                target.method,
                str(target.url),
                params=false_params
            )
            
            if true_response and false_response:
                # Compare responses
                true_length = len(true_response.text)
                false_length = len(false_response.text)
                
                # If responses are significantly different, it might indicate injection
                if abs(true_length - false_length) > 100:
                    return True
                
                # Check for different status codes
                if true_response.status_code != false_response.status_code:
                    return True
        
        except Exception as e:
            self.logger.debug(f"Error in boolean injection check: {str(e)}")
        
        return False
    
    def _check_time_based_injection(
        self,
        target: Target,
        param_name: str,
        payload: str,
        http_client: HTTPClient
    ) -> bool:
        """Check for time-based SQL injection.
        
        Args:
            target: Target to test
            param_name: Parameter name
            payload: Payload used
            http_client: HTTP client
            
        Returns:
            True if time-based injection is detected
        """
        try:
            import time
            
            # Test with time delay payload
            delay_params = target.parameters.copy()
            delay_params[param_name] = "1; WAITFOR DELAY '00:00:05'--"
            
            start_time = time.time()
            response, _ = http_client.make_request(
                target.method,
                str(target.url),
                params=delay_params
            )
            end_time = time.time()
            
            if response and (end_time - start_time) > 4:  # 4+ second delay
                return True
        
        except Exception as e:
            self.logger.debug(f"Error in time-based injection check: {str(e)}")
        
        return False
    
    def get_payloads(self) -> List[str]:
        """Get SQL injection test payloads.
        
        Returns:
            List of payloads
        """
        return self.payloads.copy()
    
    def add_payload(self, payload: str) -> None:
        """Add a custom payload to the checker.
        
        Args:
            payload: SQL injection payload to add
        """
        if payload not in self.payloads:
            self.payloads.append(payload)
            self.logger.info(f"Added custom SQL injection payload: {payload}")
    
    def remove_payload(self, payload: str) -> bool:
        """Remove a payload from the checker.
        
        Args:
            payload: Payload to remove
            
        Returns:
            True if payload was removed
        """
        if payload in self.payloads:
            self.payloads.remove(payload)
            self.logger.info(f"Removed SQL injection payload: {payload}")
            return True
        return False
