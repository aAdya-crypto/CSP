"""Base vulnerability checker class for WebSec Scanner."""

import uuid
from abc import ABC, abstractmethod
from typing import Any, Dict, List, Optional

from ..models import Finding, Target, VulnerabilityType, Severity
from ..utils.logging import get_global_logger


class BaseChecker(ABC):
    """Base class for all vulnerability checkers."""
    
    def __init__(self, name: str, description: str):
        """Initialize the base checker.
        
        Args:
            name: Checker name
            description: Checker description
        """
        self.name = name
        self.description = description
        self.logger = get_global_logger()
        self.enabled = True
    
    @abstractmethod
    def check(self, target: Target, **kwargs: Any) -> List[Finding]:
        """Check a target for vulnerabilities.
        
        Args:
            target: Target to check
            **kwargs: Additional arguments for the check
            
        Returns:
            List of findings
        """
        pass
    
    def create_finding(
        self,
        vulnerability_type: VulnerabilityType,
        target: Target,
        evidence: str,
        severity: Severity,
        description: str,
        recommendation: str,
        parameter: Optional[str] = None,
        cwe_id: Optional[str] = None,
        owasp_category: Optional[str] = None,
        confidence: float = 0.8
    ) -> Finding:
        """Create a finding with proper ID and metadata.
        
        Args:
            vulnerability_type: Type of vulnerability
            target: Target where vulnerability was found
            evidence: Evidence of the vulnerability
            severity: Severity level
            description: Detailed description
            recommendation: Recommended fix
            parameter: Parameter name if applicable
            cwe_id: CWE identifier
            owasp_category: OWASP category
            confidence: Confidence level (0.0-1.0)
            
        Returns:
            Finding instance
        """
        finding_id = f"{self.name}_{vulnerability_type.value.replace(' ', '_')}_{uuid.uuid4().hex[:8]}"
        
        return Finding(
            id=finding_id,
            type=vulnerability_type,
            url=target.url,
            parameter=parameter,
            evidence=evidence,
            severity=severity,
            description=description,
            recommendation=recommendation,
            cwe_id=cwe_id,
            owasp_category=owasp_category,
            confidence=confidence
        )
    
    def log_finding(self, finding: Finding) -> None:
        """Log a finding with appropriate formatting.
        
        Args:
            finding: Finding to log
        """
        self.logger.finding(
            finding.severity.value,
            f"{finding.type.value} in {finding.url}"
        )
    
    def is_enabled(self) -> bool:
        """Check if the checker is enabled.
        
        Returns:
            True if checker is enabled
        """
        return self.enabled
    
    def enable(self) -> None:
        """Enable the checker."""
        self.enabled = True
        self.logger.info(f"Enabled {self.name} checker")
    
    def disable(self) -> None:
        """Disable the checker."""
        self.enabled = False
        self.logger.info(f"Disabled {self.name} checker")
    
    def get_info(self) -> Dict[str, Any]:
        """Get information about the checker.
        
        Returns:
            Dictionary with checker information
        """
        return {
            'name': self.name,
            'description': self.description,
            'enabled': self.enabled,
            'vulnerability_types': self.get_vulnerability_types()
        }
    
    @abstractmethod
    def get_vulnerability_types(self) -> List[VulnerabilityType]:
        """Get the vulnerability types this checker can detect.
        
        Returns:
            List of vulnerability types
        """
        pass
    
    def validate_target(self, target: Target) -> bool:
        """Validate if the target is suitable for this checker.
        
        Args:
            target: Target to validate
            
        Returns:
            True if target is valid
        """
        # Base implementation - subclasses can override
        return True
    
    def pre_check(self, target: Target) -> bool:
        """Pre-check validation and setup.
        
        Args:
            target: Target to check
            
        Returns:
            True if pre-check passes
        """
        if not self.is_enabled():
            return False
        
        if not self.validate_target(target):
            return False
        
        return True
    
    def post_check(self, findings: List[Finding]) -> None:
        """Post-check processing and logging.
        
        Args:
            findings: List of findings from the check
        """
        if findings:
            self.logger.info(f"{self.name} found {len(findings)} vulnerability(ies)")
            for finding in findings:
                self.log_finding(finding)
        else:
            self.logger.debug(f"{self.name} found no vulnerabilities")
    
    def run_check(self, target: Target, **kwargs: Any) -> List[Finding]:
        """Run the complete check process.
        
        Args:
            target: Target to check
            **kwargs: Additional arguments for the check
            
        Returns:
            List of findings
        """
        if not self.pre_check(target):
            return []
        
        try:
            findings = self.check(target, **kwargs)
            self.post_check(findings)
            return findings
        except Exception as e:
            self.logger.error(f"Error in {self.name} checker: {str(e)}")
            return []


class CheckerRegistry:
    """Registry for managing vulnerability checkers."""
    
    def __init__(self):
        """Initialize the checker registry."""
        self._checkers: Dict[str, BaseChecker] = {}
    
    def register(self, checker: BaseChecker) -> None:
        """Register a checker.
        
        Args:
            checker: Checker to register
        """
        self._checkers[checker.name] = checker
    
    def unregister(self, name: str) -> None:
        """Unregister a checker.
        
        Args:
            name: Name of checker to unregister
        """
        if name in self._checkers:
            del self._checkers[name]
    
    def get_checker(self, name: str) -> Optional[BaseChecker]:
        """Get a checker by name.
        
        Args:
            name: Name of the checker
            
        Returns:
            Checker instance or None
        """
        return self._checkers.get(name)
    
    def get_all_checkers(self) -> List[BaseChecker]:
        """Get all registered checkers.
        
        Returns:
            List of all checkers
        """
        return list(self._checkers.values())
    
    def get_enabled_checkers(self) -> List[BaseChecker]:
        """Get all enabled checkers.
        
        Returns:
            List of enabled checkers
        """
        return [checker for checker in self._checkers.values() if checker.is_enabled()]
    
    def get_checkers_by_type(self, vulnerability_type: VulnerabilityType) -> List[BaseChecker]:
        """Get checkers that can detect a specific vulnerability type.
        
        Args:
            vulnerability_type: Vulnerability type to filter by
            
        Returns:
            List of checkers for the vulnerability type
        """
        return [
            checker for checker in self._checkers.values()
            if vulnerability_type in checker.get_vulnerability_types()
        ]
    
    def enable_checker(self, name: str) -> bool:
        """Enable a checker.
        
        Args:
            name: Name of checker to enable
            
        Returns:
            True if checker was enabled
        """
        checker = self.get_checker(name)
        if checker:
            checker.enable()
            return True
        return False
    
    def disable_checker(self, name: str) -> bool:
        """Disable a checker.
        
        Args:
            name: Name of checker to disable
            
        Returns:
            True if checker was disabled
        """
        checker = self.get_checker(name)
        if checker:
            checker.disable()
            return True
        return False
    
    def get_info(self) -> Dict[str, Any]:
        """Get information about all checkers.
        
        Returns:
            Dictionary with checker information
        """
        return {
            name: checker.get_info()
            for name, checker in self._checkers.items()
        }


# Global checker registry
_checker_registry = CheckerRegistry()


def get_checker_registry() -> CheckerRegistry:
    """Get the global checker registry.
    
    Returns:
        Global checker registry instance
    """
    return _checker_registry


def register_checker(checker: BaseChecker) -> None:
    """Register a checker in the global registry.
    
    Args:
        checker: Checker to register
    """
    _checker_registry.register(checker)


def get_checker(name: str) -> Optional[BaseChecker]:
    """Get a checker from the global registry.
    
    Args:
        name: Name of the checker
        
    Returns:
        Checker instance or None
    """
    return _checker_registry.get_checker(name)
