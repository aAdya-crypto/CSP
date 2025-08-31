"""SSL/TLS vulnerability checker for WebSec Scanner."""

import ssl
import socket
from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

from .base import BaseChecker
from ..models import Finding, Target, VulnerabilityType, Severity


class TLSChecker(BaseChecker):
    """Checker for SSL/TLS security vulnerabilities."""
    
    def __init__(self):
        """Initialize the TLS checker."""
        super().__init__(
            name="TLS",
            description="Detects SSL/TLS security issues including certificate problems and weak configurations"
        )
    
    def get_vulnerability_types(self) -> List[VulnerabilityType]:
        """Get vulnerability types this checker can detect.
        
        Returns:
            List of vulnerability types
        """
        return [VulnerabilityType.SSL_TLS]
    
    def validate_target(self, target: Target) -> bool:
        """Validate if target is suitable for TLS testing.
        
        Args:
            target: Target to validate
            
        Returns:
            True if target is valid
        """
        # TLS checker works with HTTPS URLs
        url_str = str(target.url)
        return url_str.startswith('https://')
    
    def check(self, target: Target, **kwargs: Any) -> List[Finding]:
        """Check target for TLS vulnerabilities.
        
        Args:
            target: Target to check
            **kwargs: Additional arguments
            
        Returns:
            List of findings
        """
        findings = []
        
        try:
            url_str = str(target.url)
            parsed_url = urlparse(url_str)
            hostname = parsed_url.hostname
            port = parsed_url.port or 443
            
            # Check certificate validity
            cert_findings = self._check_certificate(hostname, port)
            findings.extend(cert_findings)
            
            # Check TLS configuration
            tls_findings = self._check_tls_configuration(hostname, port)
            findings.extend(tls_findings)
            
            # Check security headers
            header_findings = self._check_security_headers(target, kwargs.get('http_client'))
            findings.extend(header_findings)
            
        except Exception as e:
            self.logger.error(f"Error in TLS check: {str(e)}")
        
        return findings
    
    def _check_certificate(self, hostname: str, port: int) -> List[Finding]:
        """Check SSL certificate for issues.
        
        Args:
            hostname: Target hostname
            port: Target port
            
        Returns:
            List of certificate-related findings
        """
        findings = []
        
        try:
            # Get certificate
            context = ssl.create_default_context()
            with socket.create_connection((hostname, port), timeout=10) as sock:
                with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                    cert = ssock.getpeercert()
                    
                    # Check certificate expiration
                    findings.extend(self._check_certificate_expiration(hostname, cert))
                    
                    # Check certificate validity
                    findings.extend(self._check_certificate_validity(hostname, cert))
                    
                    # Check certificate chain
                    findings.extend(self._check_certificate_chain(hostname, cert))
                    
        except ssl.SSLError as e:
            finding = self.create_finding(
                vulnerability_type=VulnerabilityType.SSL_TLS,
                target=Target(url=f"https://{hostname}:{port}", method="GET", depth=0),
                evidence=f"SSL/TLS error: {str(e)}",
                severity=Severity.HIGH,
                description=f"SSL/TLS connection failed for {hostname}:{port}. Error: {str(e)}",
                recommendation="Check SSL/TLS configuration, ensure valid certificate is installed, and verify certificate chain.",
                cwe_id="CWE-295",
                owasp_category="A05:2021 - Security Misconfiguration",
                confidence=0.9
            )
            findings.append(finding)
            
        except Exception as e:
            self.logger.debug(f"Error checking certificate for {hostname}: {str(e)}")
        
        return findings
    
    def _check_certificate_expiration(self, hostname: str, cert: Dict[str, Any]) -> List[Finding]:
        """Check certificate expiration.
        
        Args:
            hostname: Target hostname
            cert: Certificate data
            
        Returns:
            List of expiration-related findings
        """
        findings = []
        
        try:
            # Parse certificate dates
            not_after_str = cert.get('notAfter')
            if not_after_str:
                not_after = datetime.strptime(not_after_str, '%b %d %H:%M:%S %Y %Z')
                current_time = datetime.now()
                
                # Check if expired
                if not_after < current_time:
                    finding = self.create_finding(
                        vulnerability_type=VulnerabilityType.SSL_TLS,
                        target=Target(url=f"https://{hostname}", method="GET", depth=0),
                        evidence=f"Certificate expired on {not_after_str}",
                        severity=Severity.HIGH,
                        description=f"SSL certificate for {hostname} has expired on {not_after_str}. This makes the site vulnerable to man-in-the-middle attacks.",
                        recommendation="Renew the SSL certificate immediately and ensure proper certificate lifecycle management.",
                        cwe_id="CWE-295",
                        owasp_category="A05:2021 - Security Misconfiguration",
                        confidence=1.0
                    )
                    findings.append(finding)
                
                # Check if expiring soon (within 30 days)
                elif not_after - current_time < timedelta(days=30):
                    finding = self.create_finding(
                        vulnerability_type=VulnerabilityType.SSL_TLS,
                        target=Target(url=f"https://{hostname}", method="GET", depth=0),
                        evidence=f"Certificate expires on {not_after_str} (within 30 days)",
                        severity=Severity.MEDIUM,
                        description=f"SSL certificate for {hostname} expires on {not_after_str}. Plan for renewal to avoid service disruption.",
                        recommendation="Schedule certificate renewal before expiration date.",
                        cwe_id="CWE-295",
                        owasp_category="A05:2021 - Security Misconfiguration",
                        confidence=0.9
                    )
                    findings.append(finding)
        
        except Exception as e:
            self.logger.debug(f"Error checking certificate expiration: {str(e)}")
        
        return findings
    
    def _check_certificate_validity(self, hostname: str, cert: Dict[str, Any]) -> List[Finding]:
        """Check certificate validity.
        
        Args:
            hostname: Target hostname
            cert: Certificate data
            
        Returns:
            List of validity-related findings
        """
        findings = []
        
        try:
            # Check if certificate is valid for the hostname
            subject_alt_names = cert.get('subjectAltName', ())
            common_name = cert.get('subject', ((('CN', ''),),))[0][0][1]
            
            valid_names = [common_name] + [name[1] for name in subject_alt_names if name[0] == 'DNS']
            
            if hostname not in valid_names and not any(
                self._wildcard_match(hostname, name) for name in valid_names
            ):
                finding = self.create_finding(
                    vulnerability_type=VulnerabilityType.SSL_TLS,
                    target=Target(url=f"https://{hostname}", method="GET", depth=0),
                    evidence=f"Certificate not valid for hostname {hostname}. Valid names: {valid_names}",
                    severity=Severity.HIGH,
                    description=f"SSL certificate for {hostname} is not valid for this hostname. Valid names: {valid_names}",
                    recommendation="Ensure the SSL certificate includes the correct hostname in Subject Alternative Names (SAN) or Common Name (CN).",
                    cwe_id="CWE-295",
                    owasp_category="A05:2021 - Security Misconfiguration",
                    confidence=0.9
                )
                findings.append(finding)
        
        except Exception as e:
            self.logger.debug(f"Error checking certificate validity: {str(e)}")
        
        return findings
    
    def _check_certificate_chain(self, hostname: str, cert: Dict[str, Any]) -> List[Finding]:
        """Check certificate chain.
        
        Args:
            hostname: Target hostname
            cert: Certificate data
            
        Returns:
            List of chain-related findings
        """
        findings = []
        
        try:
            # Check if certificate is self-signed
            issuer = cert.get('issuer', ())
            subject = cert.get('subject', ())
            
            if issuer == subject:
                finding = self.create_finding(
                    vulnerability_type=VulnerabilityType.SSL_TLS,
                    target=Target(url=f"https://{hostname}", method="GET", depth=0),
                    evidence="Self-signed certificate detected",
                    severity=Severity.MEDIUM,
                    description=f"SSL certificate for {hostname} is self-signed. This may indicate a development environment or misconfiguration.",
                    recommendation="Use a certificate from a trusted Certificate Authority (CA) for production environments.",
                    cwe_id="CWE-295",
                    owasp_category="A05:2021 - Security Misconfiguration",
                    confidence=0.8
                )
                findings.append(finding)
        
        except Exception as e:
            self.logger.debug(f"Error checking certificate chain: {str(e)}")
        
        return findings
    
    def _check_tls_configuration(self, hostname: str, port: int) -> List[Finding]:
        """Check TLS configuration for weak protocols and ciphers.
        
        Args:
            hostname: Target hostname
            port: Target port
            
        Returns:
            List of TLS configuration findings
        """
        findings = []
        
        try:
            # Test different TLS versions
            tls_versions = {
                'TLSv1.3': ssl.TLSVersion.TLSv1_3,
                'TLSv1.2': ssl.TLSVersion.TLSv1_2,
                'TLSv1.1': ssl.TLSVersion.TLSv1_1,
                'TLSv1.0': ssl.TLSVersion.TLSv1,
                'SSLv3': None,  # Deprecated
                'SSLv2': None   # Deprecated
            }
            
            supported_versions = []
            for version_name, version_enum in tls_versions.items():
                if version_enum:
                    try:
                        context = ssl.SSLContext(ssl.PROTOCOL_TLS)
                        context.minimum_version = version_enum
                        context.maximum_version = version_enum
                        
                        with socket.create_connection((hostname, port), timeout=10) as sock:
                            with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                                supported_versions.append(version_name)
                    except:
                        pass
            
            # Check for weak protocols
            weak_protocols = ['TLSv1.0', 'TLSv1.1']
            for protocol in weak_protocols:
                if protocol in supported_versions:
                    finding = self.create_finding(
                        vulnerability_type=VulnerabilityType.SSL_TLS,
                        target=Target(url=f"https://{hostname}", method="GET", depth=0),
                        evidence=f"Weak TLS protocol supported: {protocol}",
                        severity=Severity.MEDIUM,
                        description=f"Server {hostname} supports weak TLS protocol {protocol}. This protocol has known vulnerabilities.",
                        recommendation="Disable support for TLS 1.0 and 1.1. Use only TLS 1.2 and 1.3.",
                        cwe_id="CWE-295",
                        owasp_category="A05:2021 - Security Misconfiguration",
                        confidence=0.8
                    )
                    findings.append(finding)
            
            # Check if modern protocols are supported
            modern_protocols = ['TLSv1.2', 'TLSv1.3']
            if not any(protocol in supported_versions for protocol in modern_protocols):
                finding = self.create_finding(
                    vulnerability_type=VulnerabilityType.SSL_TLS,
                    target=Target(url=f"https://{hostname}", method="GET", depth=0),
                    evidence="No modern TLS protocols supported",
                    severity=Severity.HIGH,
                    description=f"Server {hostname} does not support modern TLS protocols (1.2 or 1.3).",
                    recommendation="Enable support for TLS 1.2 and 1.3, and disable older protocols.",
                    cwe_id="CWE-295",
                    owasp_category="A05:2021 - Security Misconfiguration",
                    confidence=0.9
                )
                findings.append(finding)
        
        except Exception as e:
            self.logger.debug(f"Error checking TLS configuration: {str(e)}")
        
        return findings
    
    def _check_security_headers(self, target: Target, http_client: Any) -> List[Finding]:
        """Check for security headers.
        
        Args:
            target: Target to check
            http_client: HTTP client for making requests
            
        Returns:
            List of security header findings
        """
        findings = []
        
        if not http_client:
            return findings
        
        try:
            # Make a request to check headers
            response, error = http_client.make_request('GET', str(target.url))
            if error or not response:
                return findings
            
            headers = response.headers
            
            # Check for HSTS header
            if 'Strict-Transport-Security' not in headers:
                finding = self.create_finding(
                    vulnerability_type=VulnerabilityType.SSL_TLS,
                    target=target,
                    evidence="Missing HSTS header",
                    severity=Severity.LOW,
                    description="HTTP Strict Transport Security (HSTS) header is missing. This header helps protect against protocol downgrade attacks.",
                    recommendation="Implement HSTS header with appropriate max-age value (e.g., 'max-age=31536000; includeSubDomains').",
                    cwe_id="CWE-319",
                    owasp_category="A05:2021 - Security Misconfiguration",
                    confidence=0.7
                )
                findings.append(finding)
            
            # Check for security headers
            security_headers = {
                'X-Content-Type-Options': 'nosniff',
                'X-Frame-Options': 'DENY',
                'X-XSS-Protection': '1; mode=block',
                'Referrer-Policy': 'strict-origin-when-cross-origin'
            }
            
            for header, expected_value in security_headers.items():
                if header not in headers:
                    finding = self.create_finding(
                        vulnerability_type=VulnerabilityType.SSL_TLS,
                        target=target,
                        evidence=f"Missing security header: {header}",
                        severity=Severity.LOW,
                        description=f"Security header {header} is missing. This header helps protect against various attacks.",
                        recommendation=f"Implement {header} header with appropriate value.",
                        cwe_id="CWE-319",
                        owasp_category="A05:2021 - Security Misconfiguration",
                        confidence=0.6
                    )
                    findings.append(finding)
        
        except Exception as e:
            self.logger.debug(f"Error checking security headers: {str(e)}")
        
        return findings
    
    def _wildcard_match(self, hostname: str, pattern: str) -> bool:
        """Check if hostname matches wildcard pattern.
        
        Args:
            hostname: Hostname to check
            pattern: Wildcard pattern
            
        Returns:
            True if hostname matches pattern
        """
        if pattern.startswith('*.'):
            domain = pattern[2:]
            return hostname.endswith(domain) or hostname == domain[1:]
        return hostname == pattern
