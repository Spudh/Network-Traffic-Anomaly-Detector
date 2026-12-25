"""
Configuration Manager
Loads and manages application configuration from config.yaml
"""

import yaml
import os
import logging

# Default configuration values
DEFAULTS = {
    'thresholds': {
        'syn_flood_syn_count': 100,
        'syn_flood_ack_ratio': 0.05,
        'syn_flood_time_window': 10,
        'port_scan_port_count': 20,
        'port_scan_time_window': 60,
        'packet_flood_count': 500,
        'packet_flood_time': 1,
        'dns_amplification_threshold': 50,
        'dns_amplification_time': 10,
        'udp_flood_count': 300,
        'udp_flood_time': 5,
    },
    'geoip': {
        'enabled': True,
        'rate_limit_seconds': 1.5,
        'max_batch_query': 10,
        'cache_ttl_hours': 24,
    },
    'dashboard': {
        'auto_refresh_seconds': 5,
        'max_packet_history': 500,
        'max_alerts': 100,
        'alert_cooldown_seconds': 60,
        'traffic_chart_window': 300,
        'top_talkers_count': 10,
    },
    'logging': {
        'level': 'INFO',
        'file': 'logs/security.log',
        'max_file_size_mb': 10,
        'backup_count': 5,
    },
    'pcap': {
        'enabled': True,
        'output_dir': 'captures/',
        'max_file_size_mb': 50,
    },
    'storage': {
        'database_path': 'data/sessions.sqlite3',
        'retention_days': 30,
        'max_packet_events_per_session': 100000,
        'write_queue_size': 5000,
    },
    'network': {
        'interface': None,
        'filter': None,
    },
}


def _deep_merge(base: dict, override: dict) -> dict:
    """Deep merge override into base, returning a new dict."""
    result = base.copy()
    for key, value in override.items():
        if key in result and isinstance(result[key], dict) and isinstance(value, dict):
            result[key] = _deep_merge(result[key], value)
        else:
            result[key] = value
    return result


class Config:
    """Singleton configuration manager."""
    
    _instance = None
    _config = None
    
    def __new__(cls):
        if cls._instance is None:
            cls._instance = super().__new__(cls)
        return cls._instance
    
    def __init__(self):
        if self._config is None:
            self.load()
    
    def load(self, config_path: str = None):
        """
        Load configuration from YAML file.
        Falls back to defaults if file not found.
        
        Args:
            config_path: Path to config.yaml (auto-detected if None)
        """
        if config_path is None:
            # Look for config.yaml in the same directory as this file
            base_dir = os.path.dirname(os.path.abspath(__file__))
            config_path = os.path.join(base_dir, 'config.yaml')
        
        file_config = {}
        if os.path.exists(config_path):
            try:
                with open(config_path, 'r', encoding='utf-8') as f:
                    file_config = yaml.safe_load(f) or {}
            except Exception as e:
                print(f"⚠️ Config file read error: {e}. Using defaults.")
        
        self._config = _deep_merge(DEFAULTS, file_config)
    
    def get(self, *keys, default=None):
        """
        Get a config value using dot-notation-style keys.
        
        Usage:
            config.get('thresholds', 'syn_flood_syn_count')
            config.get('dashboard', 'auto_refresh_seconds')
        """
        value = self._config
        for key in keys:
            if isinstance(value, dict) and key in value:
                value = value[key]
            else:
                return default
        return value
    
    @property
    def thresholds(self) -> dict:
        return self._config.get('thresholds', DEFAULTS['thresholds'])
    
    @property
    def geoip(self) -> dict:
        return self._config.get('geoip', DEFAULTS['geoip'])
    
    @property
    def dashboard(self) -> dict:
        return self._config.get('dashboard', DEFAULTS['dashboard'])
    
    @property
    def logging_config(self) -> dict:
        return self._config.get('logging', DEFAULTS['logging'])
    
    @property
    def pcap(self) -> dict:
        return self._config.get('pcap', DEFAULTS['pcap'])
    
    @property
    def network(self) -> dict:
        return self._config.get('network', DEFAULTS['network'])


def setup_logging(config: Config = None) -> logging.Logger:
    """
    Setup application-wide logging based on config.
    
    Returns:
        logging.Logger: Configured root logger
    """
    if config is None:
        config = Config()
    
    log_config = config.logging_config
    log_level = getattr(logging, log_config.get('level', 'INFO').upper(), logging.INFO)
    log_file = log_config.get('file', 'logs/security.log')
    max_bytes = log_config.get('max_file_size_mb', 10) * 1024 * 1024
    backup_count = log_config.get('backup_count', 5)
    
    # Create log directory if needed
    log_dir = os.path.dirname(log_file)
    if log_dir:
        os.makedirs(log_dir, exist_ok=True)
    
    # Configure root logger
    logger = logging.getLogger('security_camera')
    logger.setLevel(log_level)
    
    # Avoid duplicate handlers on reload
    if logger.handlers:
        logger.handlers.clear()
    
    # File handler with rotation
    from logging.handlers import RotatingFileHandler
    file_handler = RotatingFileHandler(
        log_file, maxBytes=max_bytes, backupCount=backup_count, encoding='utf-8'
    )
    file_handler.setLevel(log_level)
    file_formatter = logging.Formatter(
        '%(asctime)s | %(levelname)-8s | %(name)s | %(message)s',
        datefmt='%Y-%m-%d %H:%M:%S'
    )
    file_handler.setFormatter(file_formatter)
    logger.addHandler(file_handler)
    
    # Console handler
    console_handler = logging.StreamHandler()
    console_handler.setLevel(log_level)
    console_formatter = logging.Formatter(
        '%(asctime)s | %(levelname)-8s | %(message)s',
        datefmt='%H:%M:%S'
    )
    console_handler.setFormatter(console_formatter)
    logger.addHandler(console_handler)
    
    return logger
