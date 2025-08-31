"""Data models for WebSec Scanner."""

from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Optional, Union
from urllib.parse import urlparse

from pydantic import BaseModel, Field, HttpUrl, validator


class Severity(str, Enum):
    """Vulnerability severity levels."""
    
    CRITICAL = "Critical"
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"
    INFO = "Info"


class VulnerabilityType(str, Enum):
    """Types of vulnerabilities that can be detected."""
    
    SQL_INJECTION = "SQL Injection"
    XSS = "Cross-Site Scripting (XSS)"
    CSRF = "Cross-Site Request Forgery"
    SSL_TLS = "SSL/TLS Issues"
    OPEN_REDIRECT = "Open Redirect"
    PATH_TRAVERSAL = "Path Traversal"
    COMMAND_INJECTION = "Command Injection"
    XXE = "XML External Entity"
    SSRF = "Server-Side Request Forgery"
    INSECURE_DESERIALIZATION = "Insecure Deserialization"


class Finding(BaseModel):
    """Represents a security finding."""
    
    id: str = Field(..., description="Unique identifier for the finding")
    type: VulnerabilityType = Field(..., description="Type of vulnerability")
    url: HttpUrl = Field(..., description="URL where the vulnerability was found")
    parameter: Optional[str] = Field(None, description="Parameter name if applicable")
    evidence: str = Field(..., description="Evidence of the vulnerability")
    severity: Severity = Field(..., description="Severity level")
    description: str = Field(..., description="Detailed description")
    recommendation: str = Field(..., description="Recommended fix")
    cwe_id: Optional[str] = Field(None, description="CWE identifier")
    owasp_category: Optional[str] = Field(None, description="OWASP Top 10 category")
    discovered_at: datetime = Field(default_factory=datetime.now)
    confidence: float = Field(..., ge=0.0, le=1.0, description="Confidence level (0.0-1.0)")
    
    class Config:
        """Pydantic configuration."""
        
        use_enum_values = True
        json_encoders = {
            datetime: lambda v: v.isoformat()
        }


class Target(BaseModel):
    """Represents a target for vulnerability scanning."""
    
    url: HttpUrl = Field(..., description="Target URL")
    method: str = Field(default="GET", description="HTTP method")
    parameters: Dict[str, Any] = Field(default_factory=dict, description="URL parameters")
    form_data: Optional[Dict[str, Any]] = Field(None, description="Form data for POST requests")
    source_path: Optional[str] = Field(None, description="Path where this target was discovered")
    depth: int = Field(..., ge=0, description="Crawl depth where target was found")
    
    @validator('method')
    def validate_method(cls, v: str) -> str:
        """Validate HTTP method."""
        valid_methods = ['GET', 'POST', 'PUT', 'DELETE', 'PATCH', 'HEAD', 'OPTIONS']
        if v.upper() not in valid_methods:
            raise ValueError(f"Invalid HTTP method: {v}")
        return v.upper()
    
    def get_normalized_url(self) -> str:
        """Get normalized URL without parameters."""
        parsed = urlparse(str(self.url))
        return f"{parsed.scheme}://{parsed.netloc}{parsed.path}"
    
    def get_full_url(self) -> str:
        """Get full URL with parameters."""
        if not self.parameters:
            return str(self.url)
        
        query_params = "&".join([f"{k}={v}" for k, v in self.parameters.items()])
        separator = "&" if "?" in str(self.url) else "?"
        return f"{self.url}{separator}{query_params}"


class ScanConfig(BaseModel):
    """Configuration for vulnerability scanning."""
    
    base_url: HttpUrl = Field(..., description="Base URL to scan")
    max_depth: int = Field(default=3, ge=1, le=10, description="Maximum crawl depth")
    max_pages: int = Field(default=100, ge=1, le=10000, description="Maximum pages to scan")
    rate_limit: int = Field(default=5, ge=1, le=100, description="Requests per second")
    timeout: int = Field(default=10, ge=1, le=60, description="Request timeout in seconds")
    retries: int = Field(default=3, ge=0, le=10, description="Number of retries")
    user_agent: str = Field(
        default="WebSec-Scanner/1.0.0",
        description="User agent string"
    )
    headers: Dict[str, str] = Field(default_factory=dict, description="Custom HTTP headers")
    cookies: Dict[str, str] = Field(default_factory=dict, description="Custom cookies")
    
    # Scope control
    allow_subdomains: bool = Field(default=False, description="Allow scanning subdomains")
    include_paths: List[str] = Field(default_factory=list, description="Paths to include")
    exclude_paths: List[str] = Field(default_factory=list, description="Paths to exclude")
    
    # Vulnerability checks
    enable_checks: List[VulnerabilityType] = Field(
        default_factory=lambda: list(VulnerabilityType),
        description="Enabled vulnerability checks"
    )
    
    # Crawling options
    respect_robots_txt: bool = Field(default=True, description="Respect robots.txt")
    follow_redirects: bool = Field(default=True, description="Follow HTTP redirects")
    max_redirects: int = Field(default=5, ge=0, le=20, description="Maximum redirects to follow")
    
    # Report options
    output_dir: str = Field(default="./reports", description="Output directory for reports")
    report_formats: List[str] = Field(
        default_factory=lambda: ["json", "html"],
        description="Report formats to generate"
    )
    
    @validator('include_paths', 'exclude_paths')
    def validate_paths(cls, v: List[str]) -> List[str]:
        """Validate path patterns."""
        for path in v:
            if not path.startswith('/'):
                raise ValueError(f"Path must start with '/': {path}")
        return v
    
    def is_path_allowed(self, path: str) -> bool:
        """Check if a path is allowed based on include/exclude rules."""
        if self.exclude_paths and any(path.startswith(exclude) for exclude in self.exclude_paths):
            return False
        
        if self.include_paths:
            return any(path.startswith(include) for include in self.include_paths)
        
        return True


class ScanResult(BaseModel):
    """Results of a vulnerability scan."""
    
    config: ScanConfig = Field(..., description="Configuration used for the scan")
    start_time: datetime = Field(default_factory=datetime.now)
    end_time: Optional[datetime] = Field(None, description="Scan completion time")
    duration: Optional[float] = Field(None, description="Scan duration in seconds")
    
    # Statistics
    total_pages: int = Field(default=0, description="Total pages discovered")
    scanned_pages: int = Field(default=0, description="Pages actually scanned")
    forms_discovered: int = Field(default=0, description="Forms discovered")
    targets_generated: int = Field(default=0, description="Targets generated for testing")
    
    # Findings
    findings: List[Finding] = Field(default_factory=list, description="Security findings")
    
    # Status
    status: str = Field(default="running", description="Scan status")
    error_message: Optional[str] = Field(None, description="Error message if scan failed")
    
    @property
    def findings_by_severity(self) -> Dict[Severity, List[Finding]]:
        """Group findings by severity."""
        grouped: Dict[Severity, List[Finding]] = {
            severity: [] for severity in Severity
        }
        
        for finding in self.findings:
            grouped[finding.severity].append(finding)
        
        return grouped
    
    @property
    def total_findings(self) -> int:
        """Total number of findings."""
        return len(self.findings)
    
    @property
    def critical_findings(self) -> int:
        """Number of critical findings."""
        return len(self.findings_by_severity[Severity.CRITICAL])
    
    @property
    def high_findings(self) -> int:
        """Number of high severity findings."""
        return len(self.findings_by_severity[Severity.HIGH])
    
    @property
    def medium_findings(self) -> int:
        """Number of medium severity findings."""
        return len(self.findings_by_severity[Severity.MEDIUM])
    
    @property
    def low_findings(self) -> int:
        """Number of low severity findings."""
        return len(self.findings_by_severity[Severity.LOW])
    
    @property
    def info_findings(self) -> int:
        """Number of informational findings."""
        return len(self.findings_by_severity[Severity.INFO])
    
    def add_finding(self, finding: Finding) -> None:
        """Add a finding to the scan results."""
        self.findings.append(finding)
    
    def complete_scan(self) -> None:
        """Mark the scan as complete."""
        self.end_time = datetime.now()
        if self.start_time:
            self.duration = (self.end_time - self.start_time).total_seconds()
        self.status = "completed"
    
    def fail_scan(self, error_message: str) -> None:
        """Mark the scan as failed."""
        self.end_time = datetime.now()
        if self.start_time:
            self.duration = (self.end_time - self.start_time).total_seconds()
        self.status = "failed"
        self.error_message = error_message
    
    class Config:
        """Pydantic configuration."""
        
        use_enum_values = True
        json_encoders = {
            datetime: lambda v: v.isoformat()
        }
