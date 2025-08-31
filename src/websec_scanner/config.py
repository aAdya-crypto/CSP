"""Configuration management for WebSec Scanner."""

import os
from pathlib import Path
from typing import Any, Dict, List, Optional, Union

import yaml
from pydantic import ValidationError

from .models import ScanConfig, VulnerabilityType


class ConfigManager:
    """Manages configuration loading and validation."""
    
    def __init__(self, config_path: Optional[str] = None):
        """Initialize configuration manager.
        
        Args:
            config_path: Path to configuration file
        """
        self.config_path = config_path or self._get_default_config_path()
        self._config: Optional[ScanConfig] = None
    
    def _get_default_config_path(self) -> str:
        """Get default configuration file path."""
        # Check environment variable first
        env_config = os.getenv("WEBSEC_CONFIG_PATH")
        if env_config:
            return env_config
        
        # Check common locations
        common_paths = [
            "./config.yaml",
            "./config.yml",
            "~/.websec-scanner/config.yaml",
            "/etc/websec-scanner/config.yaml",
        ]
        
        for path in common_paths:
            expanded_path = os.path.expanduser(path)
            if os.path.exists(expanded_path):
                return expanded_path
        
        # Return default path
        return "./config.yaml"
    
    def load_config(self, config_path: Optional[str] = None) -> ScanConfig:
        """Load configuration from file.
        
        Args:
            config_path: Optional path to configuration file
            
        Returns:
            Loaded configuration
            
        Raises:
            FileNotFoundError: If configuration file doesn't exist
            yaml.YAMLError: If YAML parsing fails
            ValidationError: If configuration validation fails
        """
        if config_path:
            self.config_path = config_path
        
        if not os.path.exists(self.config_path):
            raise FileNotFoundError(f"Configuration file not found: {self.config_path}")
        
        try:
            with open(self.config_path, 'r', encoding='utf-8') as f:
                config_data = yaml.safe_load(f)
        except yaml.YAMLError as e:
            raise yaml.YAMLError(f"Failed to parse YAML configuration: {e}")
        
        # Convert vulnerability types from strings to enums
        if 'enable_checks' in config_data:
            config_data['enable_checks'] = self._parse_vulnerability_types(
                config_data['enable_checks']
            )
        
        try:
            self._config = ScanConfig(**config_data)
            return self._config
        except ValidationError as e:
            raise ValidationError(f"Configuration validation failed: {e}")
    
    def _parse_vulnerability_types(self, types: List[str]) -> List[VulnerabilityType]:
        """Parse vulnerability type strings to enums.
        
        Args:
            types: List of vulnerability type strings
            
        Returns:
            List of VulnerabilityType enums
        """
        parsed_types = []
        valid_types = {vt.value: vt for vt in VulnerabilityType}
        
        for type_str in types:
            if type_str in valid_types:
                parsed_types.append(valid_types[type_str])
            else:
                # Try to match by name (case-insensitive)
                for vt in VulnerabilityType:
                    if vt.value.lower() == type_str.lower():
                        parsed_types.append(vt)
                        break
                else:
                    raise ValueError(f"Unknown vulnerability type: {type_str}")
        
        return parsed_types
    
    def create_default_config(self, output_path: Optional[str] = None) -> str:
        """Create a default configuration file.
        
        Args:
            output_path: Path to save the default configuration
            
        Returns:
            Path where configuration was saved
        """
        if output_path is None:
            output_path = self.config_path
        
        # Ensure directory exists
        os.makedirs(os.path.dirname(output_path), exist_ok=True)
        
        default_config = {
            'base_url': 'https://example.com',
            'max_depth': 3,
            'max_pages': 100,
            'rate_limit': 5,
            'timeout': 10,
            'retries': 3,
            'user_agent': 'WebSec-Scanner/1.0.0',
            'headers': {},
            'cookies': {},
            'allow_subdomains': False,
            'include_paths': [],
            'exclude_paths': ['/logout', '/static', '/admin'],
            'enable_checks': [vt.value for vt in VulnerabilityType],
            'respect_robots_txt': True,
            'follow_redirects': True,
            'max_redirects': 5,
            'output_dir': './reports',
            'report_formats': ['json', 'html']
        }
        
        with open(output_path, 'w', encoding='utf-8') as f:
            yaml.dump(default_config, f, default_flow_style=False, indent=2)
        
        return output_path
    
    def get_config(self) -> Optional[ScanConfig]:
        """Get the current configuration.
        
        Returns:
            Current configuration or None if not loaded
        """
        return self._config
    
    def update_config(self, updates: Dict[str, Any]) -> ScanConfig:
        """Update configuration with new values.
        
        Args:
            updates: Dictionary of configuration updates
            
        Returns:
            Updated configuration
        """
        if self._config is None:
            raise ValueError("No configuration loaded. Call load_config() first.")
        
        # Convert current config to dict
        config_dict = self._config.dict()
        
        # Apply updates
        for key, value in updates.items():
            if key == 'enable_checks' and isinstance(value, list):
                config_dict[key] = self._parse_vulnerability_types(value)
            else:
                config_dict[key] = value
        
        # Create new config
        self._config = ScanConfig(**config_dict)
        return self._config
    
    def save_config(self, output_path: Optional[str] = None) -> str:
        """Save current configuration to file.
        
        Args:
            output_path: Path to save configuration
            
        Returns:
            Path where configuration was saved
        """
        if self._config is None:
            raise ValueError("No configuration loaded. Call load_config() first.")
        
        if output_path is None:
            output_path = self.config_path
        
        # Ensure directory exists
        os.makedirs(os.path.dirname(output_path), exist_ok=True)
        
        # Convert to dict and handle enums
        config_dict = self._config.dict()
        config_dict['enable_checks'] = [vt.value for vt in config_dict['enable_checks']]
        
        with open(output_path, 'w', encoding='utf-8') as f:
            yaml.dump(config_dict, f, default_flow_style=False, indent=2)
        
        return output_path
    
    def validate_config(self, config: ScanConfig) -> List[str]:
        """Validate configuration and return any issues.
        
        Args:
            config: Configuration to validate
            
        Returns:
            List of validation issues (empty if valid)
        """
        issues = []
        
        # Check URL scheme
        if config.base_url.scheme not in ['http', 'https']:
            issues.append("Base URL must use HTTP or HTTPS scheme")
        
        # Check rate limiting
        if config.rate_limit > 50:
            issues.append("Rate limit is very high and may cause issues")
        
        # Check timeout
        if config.timeout < 5:
            issues.append("Timeout is very low and may cause false positives")
        
        # Check depth and page limits
        if config.max_depth * 10 > config.max_pages:
            issues.append("Max pages may be too low for the specified depth")
        
        # Check output directory
        try:
            os.makedirs(config.output_dir, exist_ok=True)
        except (OSError, PermissionError):
            issues.append(f"Cannot create output directory: {config.output_dir}")
        
        return issues


def load_config_from_file(config_path: str) -> ScanConfig:
    """Load configuration from file (convenience function).
    
    Args:
        config_path: Path to configuration file
        
    Returns:
        Loaded configuration
    """
    manager = ConfigManager(config_path)
    return manager.load_config()


def create_default_config_file(output_path: str = "./config.yaml") -> str:
    """Create a default configuration file (convenience function).
    
    Args:
        output_path: Path to save the default configuration
        
    Returns:
        Path where configuration was saved
    """
    manager = ConfigManager()
    return manager.create_default_config(output_path)
