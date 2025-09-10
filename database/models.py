from flask_sqlalchemy import SQLAlchemy
from datetime import datetime, timedelta
from enum import Enum
import json
import hashlib
import uuid

db = SQLAlchemy()

class ScanStatus(Enum):
    """Enumeration for scan status"""
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"
    PAUSED = "paused"

class VulnerabilityType(Enum):
    """Enumeration for vulnerability types"""
    SQL_INJECTION = "sql_injection"
    XSS = "xss"
    DIRECTORY_TRAVERSAL = "directory_traversal"
    SSL_ISSUES = "ssl_issues"
    SECURITY_HEADERS = "security_headers"
    CSRF = "csrf"
    CLICKJACKING = "clickjacking"
    INFORMATION_DISCLOSURE = "information_disclosure"
    BROKEN_AUTHENTICATION = "broken_authentication"
    INSECURE_DESERIALIZATION = "insecure_deserialization"
    USING_COMPONENTS_WITH_VULNERABILITIES = "using_components_with_vulnerabilities"
    INSUFFICIENT_LOGGING = "insufficient_logging"

class SeverityLevel(Enum):
    """Enumeration for vulnerability severity"""
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

class ScanTarget(db.Model):
    """Model for scan targets (reusable target configurations)"""
    __tablename__ = 'scan_targets'
    
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(100), nullable=False)
    base_url = db.Column(db.String(500), nullable=False, index=True)
    description = db.Column(db.Text)
    
    # Target configuration
    max_depth = db.Column(db.Integer, default=3)
    max_urls = db.Column(db.Integer, default=50)
    authentication_required = db.Column(db.Boolean, default=False)
    auth_config = db.Column(db.Text)  # JSON string for auth settings
    
    # Headers and cookies
    custom_headers = db.Column(db.Text)  # JSON string
    custom_cookies = db.Column(db.Text)  # JSON string
    
    # Exclusions
    excluded_paths = db.Column(db.Text)  # JSON array of paths to exclude
    excluded_extensions = db.Column(db.Text)  # JSON array of extensions to exclude
    
    # Timestamps
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    
    # Relationships
    scans = db.relationship('Scan', backref='target', lazy='dynamic')
    
    def to_dict(self):
        return {
            'id': self.id,
            'name': self.name,
            'base_url': self.base_url,
            'description': self.description,
            'max_depth': self.max_depth,
            'max_urls': self.max_urls,
            'authentication_required': self.authentication_required,
            'created_at': self.created_at.isoformat() if self.created_at else None,
            'updated_at': self.updated_at.isoformat() if self.updated_at else None
        }

class Scan(db.Model):
    """Enhanced model for security scans"""
    __tablename__ = 'scans'
    
    # Primary key
    id = db.Column(db.Integer, primary_key=True)
    scan_uuid = db.Column(db.String(36), unique=True, nullable=False, default=lambda: str(uuid.uuid4()))
    
    # Target information
    target_id = db.Column(db.Integer, db.ForeignKey('scan_targets.id'))
    target_url = db.Column(db.String(500), nullable=False, index=True)
    scan_name = db.Column(db.String(100))
    scan_type = db.Column(db.String(50), default='comprehensive')
    status = db.Column(db.Enum(ScanStatus), default=ScanStatus.PENDING, index=True)
    
    # Timestamps
    created_at = db.Column(db.DateTime, default=datetime.utcnow, index=True)
    started_at = db.Column(db.DateTime, index=True)
    completed_at = db.Column(db.DateTime)
    
    # Progress tracking
    progress_percentage = db.Column(db.Integer, default=0)
    current_phase = db.Column(db.String(100))
    urls_discovered = db.Column(db.Integer, default=0)
    urls_scanned = db.Column(db.Integer, default=0)
    current_url = db.Column(db.String(500))
    
    # Results summary
    total_vulnerabilities = db.Column(db.Integer, default=0)
    critical_count = db.Column(db.Integer, default=0)
    high_risk_count = db.Column(db.Integer, default=0)
    medium_risk_count = db.Column(db.Integer, default=0)
    low_risk_count = db.Column(db.Integer, default=0)
    info_count = db.Column(db.Integer, default=0)
    
    # Scan statistics
    total_requests = db.Column(db.Integer, default=0)
    failed_requests = db.Column(db.Integer, default=0)
    avg_response_time = db.Column(db.Float, default=0.0)
    
    # Configuration
    scan_config = db.Column(db.Text)  # JSON string for scan settings
    user_agent = db.Column(db.String(200))
    
    # Error handling and logging
    error_message = db.Column(db.Text)
    warnings = db.Column(db.Text)  # JSON array of warnings
    scan_log = db.Column(db.Text)  # Detailed scan log
    
    # Report information
    report_generated = db.Column(db.Boolean, default=False)
    report_file_path = db.Column(db.String(500))
    report_hash = db.Column(db.String(64))  # SHA-256 hash of report
    
    # Relationships
    vulnerabilities = db.relationship('Vulnerability', 
                                    backref='scan', 
                                    cascade='all, delete-orphan',
                                    lazy='dynamic')
    
    scan_urls = db.relationship('ScannedURL', 
                               backref='scan', 
                               cascade='all, delete-orphan',
                               lazy='dynamic')
    
    def __init__(self, **kwargs):
        super(Scan, self).__init__(**kwargs)
        if not self.user_agent:
            self.user_agent = "WebSecure-Pro/1.0"
        if not self.scan_name:
            self.scan_name = f"Scan of {self.target_url}"
    
    def to_dict(self, include_vulnerabilities=False, include_urls=False):
        """Convert scan to dictionary"""
        result = {
            'id': self.id,
            'scan_uuid': self.scan_uuid,
            'scan_name': self.scan_name,
            'target_url': self.target_url,
            'scan_type': self.scan_type,
            'status': self.status.value,
            'created_at': self.created_at.isoformat() if self.created_at else None,
            'started_at': self.started_at.isoformat() if self.started_at else None,
            'completed_at': self.completed_at.isoformat() if self.completed_at else None,
            'progress_percentage': self.progress_percentage,
            'current_phase': self.current_phase,
            'current_url': self.current_url,
            'urls_discovered': self.urls_discovered,
            'urls_scanned': self.urls_scanned,
            'total_vulnerabilities': self.total_vulnerabilities,
            'vulnerability_counts': {
                'critical': self.critical_count,
                'high': self.high_risk_count,
                'medium': self.medium_risk_count,
                'low': self.low_risk_count,
                'info': self.info_count
            },
            'scan_statistics': {
                'total_requests': self.total_requests,
                'failed_requests': self.failed_requests,
                'avg_response_time': self.avg_response_time
            },
            'scan_config': json.loads(self.scan_config) if self.scan_config else {},
            'error_message': self.error_message,
            'warnings': json.loads(self.warnings) if self.warnings else [],
            'report_generated': self.report_generated,
            'duration': self.get_duration_seconds()
        }
        
        if include_vulnerabilities:
            result['vulnerabilities'] = [v.to_dict() for v in self.vulnerabilities]
        
        if include_urls:
            result['scanned_urls'] = [u.to_dict() for u in self.scan_urls]
        
        return result
    
    def update_progress(self, percentage, phase=None, current_url=None):
        """Update scan progress"""
        self.progress_percentage = min(max(percentage, 0), 100)
        if phase:
            self.current_phase = phase
        if current_url:
            self.current_url = current_url
        db.session.commit()
    
    def get_duration_seconds(self):
        """Calculate scan duration in seconds"""
        if self.started_at and self.completed_at:
            return (self.completed_at - self.started_at).total_seconds()
        elif self.started_at:
            return (datetime.utcnow() - self.started_at).total_seconds()
        return 0
    
    def get_success_rate(self):
        """Calculate request success rate"""
        if self.total_requests > 0:
            return ((self.total_requests - self.failed_requests) / self.total_requests) * 100
        return 0.0
    
    def add_warning(self, warning_message):
        """Add a warning to the scan"""
        warnings = json.loads(self.warnings) if self.warnings else []
        warnings.append({
            'message': warning_message,
            'timestamp': datetime.utcnow().isoformat()
        })
        self.warnings = json.dumps(warnings)
        db.session.commit()
    
    def __repr__(self):
        return f'<Scan {self.id}: {self.target_url}>'

class ScannedURL(db.Model):
    """Model to track URLs discovered and scanned"""
    __tablename__ = 'scanned_urls'
    
    id = db.Column(db.Integer, primary_key=True)
    scan_id = db.Column(db.Integer, db.ForeignKey('scans.id'), nullable=False, index=True)
    url = db.Column(db.String(500), nullable=False, index=True)
    url_hash = db.Column(db.String(64), nullable=False, index=True)  # SHA-256 hash for deduplication
    
    # URL metadata
    discovered_at = db.Column(db.DateTime, default=datetime.utcnow)
    scanned_at = db.Column(db.DateTime)
    http_method = db.Column(db.String(10), default='GET')
    response_status = db.Column(db.Integer)
    response_time = db.Column(db.Float)
    content_type = db.Column(db.String(100))
    content_length = db.Column(db.Integer)
    
    # Scan status for this URL
    scan_status = db.Column(db.String(20), default='discovered')  # discovered, scanning, completed, failed
    error_message = db.Column(db.Text)
    
    # Form information (if applicable)
    has_forms = db.Column(db.Boolean, default=False)
    form_count = db.Column(db.Integer, default=0)
    input_count = db.Column(db.Integer, default=0)
    
    def __init__(self, **kwargs):
        super(ScannedURL, self).__init__(**kwargs)
        if self.url and not self.url_hash:
            self.url_hash = hashlib.sha256(self.url.encode()).hexdigest()
    
    def to_dict(self):
        return {
            'id': self.id,
            'url': self.url,
            'discovered_at': self.discovered_at.isoformat() if self.discovered_at else None,
            'scanned_at': self.scanned_at.isoformat() if self.scanned_at else None,
            'http_method': self.http_method,
            'response_status': self.response_status,
            'response_time': self.response_time,
            'content_type': self.content_type,
            'content_length': self.content_length,
            'scan_status': self.scan_status,
            'has_forms': self.has_forms,
            'form_count': self.form_count,
            'input_count': self.input_count,
            'error_message': self.error_message
        }

class Vulnerability(db.Model):
    """Enhanced model for discovered vulnerabilities"""
    __tablename__ = 'vulnerabilities'
    
    # Primary key
    id = db.Column(db.Integer, primary_key=True)
    vuln_uuid = db.Column(db.String(36), unique=True, nullable=False, default=lambda: str(uuid.uuid4()))
    
    # Foreign keys
    scan_id = db.Column(db.Integer, db.ForeignKey('scans.id'), nullable=False, index=True)
    scanned_url_id = db.Column(db.Integer, db.ForeignKey('scanned_urls.id'))
    
    # Vulnerability classification
    vulnerability_type = db.Column(db.Enum(VulnerabilityType), nullable=False, index=True)
    severity = db.Column(db.Enum(SeverityLevel), nullable=False, index=True)
    title = db.Column(db.String(200), nullable=False)
    description = db.Column(db.Text)
    
    # Location details
    affected_url = db.Column(db.String(500), index=True)
    parameter_name = db.Column(db.String(100))
    http_method = db.Column(db.String(10))
    
    # Technical details
    payload_used = db.Column(db.Text)
    evidence = db.Column(db.Text)  # Response snippet or proof
    request_data = db.Column(db.Text)  # Full request that triggered the vulnerability
    response_data = db.Column(db.Text)  # Relevant response data
    
    # Risk assessment
    cvss_score = db.Column(db.Float)
    cvss_vector = db.Column(db.String(100))
    exploitability = db.Column(db.String(20))  # easy, medium, hard
    impact = db.Column(db.String(20))  # high, medium, low
    
    # OWASP classification
    owasp_category = db.Column(db.String(50))  # e.g., "A03:2021 – Injection"
    cwe_id = db.Column(db.Integer)  # Common Weakness Enumeration ID
    
    # Remediation
    remediation = db.Column(db.Text)
    references = db.Column(db.Text)  # JSON array of reference URLs
    fix_complexity = db.Column(db.String(20))  # low, medium, high
    fix_priority = db.Column(db.String(20))  # immediate, high, medium, low
    
    # Metadata
    discovered_at = db.Column(db.DateTime, default=datetime.utcnow, index=True)
    confidence = db.Column(db.String(20), default='medium')  # high, medium, low
    false_positive = db.Column(db.Boolean, default=False)
    verified = db.Column(db.Boolean, default=False)
    
    # Duplicate detection
    vulnerability_hash = db.Column(db.String(64), index=True)  # Hash for deduplication
    
    def __init__(self, **kwargs):
        super(Vulnerability, self).__init__(**kwargs)
        self._generate_hash()
    
    def _generate_hash(self):
        """Generate hash for duplicate detection"""
        if self.vulnerability_type and self.affected_url and self.parameter_name:
            hash_string = f"{self.vulnerability_type.value}:{self.affected_url}:{self.parameter_name or ''}"
            self.vulnerability_hash = hashlib.sha256(hash_string.encode()).hexdigest()
    
    def to_dict(self, include_technical_details=False):
        """Convert vulnerability to dictionary"""
        result = {
            'id': self.id,
            'vuln_uuid': self.vuln_uuid,
            'scan_id': self.scan_id,
            'vulnerability_type': self.vulnerability_type.value,
            'severity': self.severity.value,
            'title': self.title,
            'description': self.description,
            'affected_url': self.affected_url,
            'parameter_name': self.parameter_name,
            'http_method': self.http_method,
            'cvss_score': self.cvss_score,
            'cvss_vector': self.cvss_vector,
            'exploitability': self.exploitability,
            'impact': self.impact,
            'owasp_category': self.owasp_category,
            'cwe_id': self.cwe_id,
            'remediation': self.remediation,
            'references': json.loads(self.references) if self.references else [],
            'fix_complexity': self.fix_complexity,
            'fix_priority': self.fix_priority,
            'discovered_at': self.discovered_at.isoformat(),
            'confidence': self.confidence,
            'false_positive': self.false_positive,
            'verified': self.verified
        }
        
        if include_technical_details:
            result.update({
                'payload_used': self.payload_used,
                'evidence': self.evidence,
                'request_data': self.request_data,
                'response_data': self.response_data
            })
        
        return result
    
    def get_severity_score(self):
        """Get numeric severity score for sorting"""
        scores = {
            SeverityLevel.CRITICAL: 10,
            SeverityLevel.HIGH: 8,
            SeverityLevel.MEDIUM: 6,
            SeverityLevel.LOW: 4,
            SeverityLevel.INFO: 2
        }
        return scores.get(self.severity, 0)
    
    def calculate_cvss_score(self):
        """Calculate CVSS score based on vulnerability characteristics"""
        base_scores = {
            SeverityLevel.CRITICAL: 9.5,
            SeverityLevel.HIGH: 8.0,
            SeverityLevel.MEDIUM: 6.0,
            SeverityLevel.LOW: 3.5,
            SeverityLevel.INFO: 1.0
        }
        
        base_score = base_scores.get(self.severity, 5.0)
        
        # Adjust based on exploitability
        if self.exploitability == 'easy':
            base_score = min(base_score + 1.0, 10.0)
        elif self.exploitability == 'hard':
            base_score = max(base_score - 1.0, 0.0)
        
        self.cvss_score = round(base_score, 1)
        return self.cvss_score
    
    def __repr__(self):
        return f'<Vulnerability {self.id}: {self.vulnerability_type.value} ({self.severity.value})>'

# Database indexes for performance optimization
db.Index('idx_scan_status_created', Scan.status, Scan.created_at)
db.Index('idx_scan_target_status', Scan.target_url, Scan.status)
db.Index('idx_vulnerability_scan_type_severity', Vulnerability.scan_id, Vulnerability.vulnerability_type, Vulnerability.severity)
db.Index('idx_vulnerability_severity_discovered', Vulnerability.severity, Vulnerability.discovered_at.desc())
db.Index('idx_scanned_url_scan_status', ScannedURL.scan_id, ScannedURL.scan_status)
db.Index('idx_scanned_url_hash', ScannedURL.url_hash)
db.Index('idx_vulnerability_hash', Vulnerability.vulnerability_hash)
