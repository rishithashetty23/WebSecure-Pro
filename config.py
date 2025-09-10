import os
from datetime import timedelta

basedir = os.path.abspath(os.path.dirname(__file__))

class Config:
    """Base configuration class"""
    
    # Flask settings
    SECRET_KEY = os.environ.get('SECRET_KEY') or 'websecure-pro-secret-key-vtu-2025-production'
    
    # Database settings
    SQLALCHEMY_DATABASE_URI = os.environ.get('DATABASE_URL') or \
        f'sqlite:///{os.path.join(basedir, "websecure.db")}'
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    SQLALCHEMY_ENGINE_OPTIONS = {
        'pool_pre_ping': True,
        'pool_recycle': 300,
        'pool_timeout': 20,
        'max_overflow': 0,
    }
    
    # Security settings
    WTF_CSRF_ENABLED = True
    WTF_CSRF_TIME_LIMIT = None
    PERMANENT_SESSION_LIFETIME = timedelta(hours=2)
    SESSION_COOKIE_SECURE = True
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = 'Lax'
    
    # Application settings
    MAX_CONTENT_LENGTH = 16 * 1024 * 1024  # 16MB max file upload
    JSON_SORT_KEYS = False
    
    # Scanning configuration
    SCAN_CONFIG = {
        'MAX_SCAN_DEPTH': int(os.environ.get('MAX_SCAN_DEPTH', 3)),
        'MAX_CONCURRENT_REQUESTS': int(os.environ.get('MAX_CONCURRENT_REQUESTS', 10)),
        'REQUEST_TIMEOUT': int(os.environ.get('REQUEST_TIMEOUT', 30)),
        'MAX_URLS_PER_SCAN': int(os.environ.get('MAX_URLS_PER_SCAN', 50)),
        'CRAWL_DELAY': float(os.environ.get('CRAWL_DELAY', 0.5)),
        'USER_AGENT': 'WebSecure-Pro/1.0 (+https://websecure-pro.com/bot)',
        'ALLOWED_SCHEMES': ['http', 'https'],
        'BLOCKED_EXTENSIONS': ['.pdf', '.jpg', '.jpeg', '.png', '.gif', '.css', '.js', '.ico'],
        'MAX_RESPONSE_SIZE': 10 * 1024 * 1024,  # 10MB
    }
    
    # Report settings
    REPORTS_DIR = os.path.join(basedir, 'reports', 'generated')
    MAX_REPORT_SIZE = 50 * 1024 * 1024  # 50MB
    REPORT_FORMATS = ['pdf', 'json', 'csv', 'html']
    REPORTS_RETENTION_DAYS = int(os.environ.get('REPORTS_RETENTION_DAYS', 30))
    
    # Logging configuration
    LOG_TO_STDOUT = os.environ.get('LOG_TO_STDOUT', 'false').lower() == 'true'
    LOG_LEVEL = os.environ.get('LOG_LEVEL', 'INFO')
    
    # API Rate limiting
    RATELIMIT_STORAGE_URL = os.environ.get('REDIS_URL') or 'memory://'
    RATELIMIT_DEFAULT = os.environ.get('RATELIMIT_DEFAULT', '100 per hour')
    RATELIMIT_HEADERS_ENABLED = True
    
    # Email configuration
    MAIL_SERVER = os.environ.get('MAIL_SERVER')
    MAIL_PORT = int(os.environ.get('MAIL_PORT') or 587)
    MAIL_USE_TLS = os.environ.get('MAIL_USE_TLS', 'true').lower() == 'true'
    MAIL_USERNAME = os.environ.get('MAIL_USERNAME')
    MAIL_PASSWORD = os.environ.get('MAIL_PASSWORD')
    ADMINS = os.environ.get('ADMINS', '').split(',') if os.environ.get('ADMINS') else []
    
    # Background task configuration
    SCHEDULER_API_ENABLED = True
    SCHEDULER_TIMEZONE = os.environ.get('TZ', 'UTC')
    
    # Security headers
    SECURITY_HEADERS = {
        'Strict-Transport-Security': 'max-age=31536000; includeSubDomains',
        'X-Content-Type-Options': 'nosniff',
        'X-Frame-Options': 'SAMEORIGIN',
        'X-XSS-Protection': '1; mode=block',
        'Content-Security-Policy': "default-src 'self'; script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; font-src 'self' https://cdnjs.cloudflare.com;",
        'Referrer-Policy': 'strict-origin-when-cross-origin'
    }
    
    @staticmethod
    def init_app(app):
        """Initialize application with configuration"""
        # Add security headers
        @app.after_request
        def add_security_headers(response):
            for header, value in Config.SECURITY_HEADERS.items():
                response.headers[header] = value
            return response

class DevelopmentConfig(Config):
    """Development configuration"""
    DEBUG = True
    TESTING = False
    
    # Disable some security features for development
    SESSION_COOKIE_SECURE = False
    WTF_CSRF_ENABLED = False
    
    # More verbose logging in development
    LOG_LEVEL = 'DEBUG'
    LOG_TO_STDOUT = True
    
    # Development-specific scan settings
    SCAN_CONFIG = Config.SCAN_CONFIG.copy()
    SCAN_CONFIG.update({
        'MAX_SCAN_DEPTH': 2,  # Faster scans for development
        'MAX_CONCURRENT_REQUESTS': 5,
        'MAX_URLS_PER_SCAN': 20,
        'REQUEST_TIMEOUT': 15,
    })
    
    # Relaxed CSP for development
    SECURITY_HEADERS = Config.SECURITY_HEADERS.copy()
    SECURITY_HEADERS['Content-Security-Policy'] = "default-src 'self' 'unsafe-inline' 'unsafe-eval'; script-src 'self' 'unsafe-inline' 'unsafe-eval' https://cdn.jsdelivr.net; style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net;"

class TestingConfig(Config):
    """Testing configuration"""
    TESTING = True
    DEBUG = True
    
    # In-memory database for testing
    SQLALCHEMY_DATABASE_URI = 'sqlite:///:memory:'
    
    # Disable CSRF and security features for testing
    WTF_CSRF_ENABLED = False
    SESSION_COOKIE_SECURE = False
    
    # Fast, minimal scans for testing
    SCAN_CONFIG = Config.SCAN_CONFIG.copy()
    SCAN_CONFIG.update({
        'MAX_SCAN_DEPTH': 1,
        'MAX_CONCURRENT_REQUESTS': 2,
        'REQUEST_TIMEOUT': 10,
        'MAX_URLS_PER_SCAN': 5,
        'CRAWL_DELAY': 0.1,
    })
    
    # Disable rate limiting for tests
    RATELIMIT_ENABLED = False

class ProductionConfig(Config):
    """Production configuration"""
    DEBUG = False
    TESTING = False
    
    # Enhanced security for production
    WTF_CSRF_ENABLED = True
    SESSION_COOKIE_SECURE = True
    
    # Production database (PostgreSQL recommended)
    SQLALCHEMY_DATABASE_URI = os.environ.get('DATABASE_URL') or \
        f'sqlite:///{os.path.join(basedir, "websecure_prod.db")}'
    
    # Enhanced engine options for production
    SQLALCHEMY_ENGINE_OPTIONS = Config.SQLALCHEMY_ENGINE_OPTIONS.copy()
    SQLALCHEMY_ENGINE_OPTIONS.update({
        'pool_size': 10,
        'max_overflow': 20,
    })
    
    # Production logging to file
    LOG_TO_STDOUT = False
    
    @classmethod
    def init_app(cls, app):
        Config.init_app(app)
        
        # Log to syslog in production
        import logging
        from logging.handlers import SysLogHandler
        
        try:
            syslog_handler = SysLogHandler()
            syslog_handler.setLevel(logging.WARNING)
            app.logger.addHandler(syslog_handler)
        except Exception:
            # Fallback to file logging if syslog is not available
            pass

class DockerConfig(ProductionConfig):
    """Docker-specific configuration"""
    
    @classmethod
    def init_app(cls, app):
        ProductionConfig.init_app(app)
        
        # Log to stdout for Docker
        import logging
        logging.basicConfig(
            level=logging.INFO,
            format='%(asctime)s %(levelname)s: %(message)s'
        )

# Configuration mapping
config = {
    'development': DevelopmentConfig,
    'testing': TestingConfig,
    'production': ProductionConfig,
    'docker': DockerConfig,
    'default': DevelopmentConfig
}

