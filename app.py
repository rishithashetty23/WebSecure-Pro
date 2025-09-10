from flask import Flask, render_template, request, jsonify, redirect, url_for
from flask_cors import CORS
import os
import logging
import logging.handlers
import threading
from datetime import datetime
from werkzeug.exceptions import RequestEntityTooLarge
from sqlalchemy import text  # ← ADDED: Fixes SQLAlchemy text expression error

# Import configurations
from config import config

# Import database
from database.models import db
from database.database import DatabaseManager

# Import API blueprints
from api.routes import api_bp
from api.auth import auth_bp

# Configure logging
def setup_logging(app):
    """Setup application logging"""
    if not app.debug and not app.testing:
        if not os.path.exists('logs'):
            os.mkdir('logs')
        
        file_handler = logging.handlers.RotatingFileHandler(
            'logs/websecure.log', maxBytes=10240000, backupCount=10)
        file_handler.setFormatter(logging.Formatter(
            '%(asctime)s %(levelname)s: %(message)s [in %(pathname)s:%(lineno)d]'))
        file_handler.setLevel(logging.INFO)
        app.logger.addHandler(file_handler)
        
        app.logger.setLevel(logging.INFO)
        app.logger.info('WebSecure Pro startup')

def create_app(config_name='default'):
    """Application factory pattern"""
    app = Flask(__name__)
    
    # Load configuration
    app.config.from_object(config[config_name])
    
    # Setup logging
    setup_logging(app)
    
    # Enable CORS for API endpoints
    CORS(app, resources={
        r"/api/*": {
            "origins": "*",
            "methods": ["GET", "POST", "PUT", "DELETE"],
            "allow_headers": ["Content-Type", "Authorization"]
        }
    })
    
    # Initialize extensions
    db.init_app(app)
    
    # ✅ Modern Flask initialization (replaces deprecated @app.before_first_request)
    with app.app_context():
        try:
            db.create_all()
            app.logger.info("Database tables created successfully")
            
            # Create reports directory if it doesn't exist
            reports_dir = app.config.get('REPORTS_DIR', 'reports/generated')
            os.makedirs(reports_dir, exist_ok=True)
            
            # Create logs directory if it doesn't exist
            os.makedirs('logs', exist_ok=True)
            
            app.logger.info("WebSecure Pro initialization complete")
        except Exception as e:
            app.logger.error(f"Failed to initialize application: {str(e)}")
    
    # Register blueprints
    app.register_blueprint(api_bp, url_prefix='/api')
    app.register_blueprint(auth_bp, url_prefix='/auth')
    
    # Main application routes
    @app.route('/')
    def index():
        """Main dashboard page"""
        try:
            stats = DatabaseManager.get_scan_statistics()
            return render_template('dashboard.html', stats=stats)
        except Exception as e:
            app.logger.error(f"Error loading dashboard: {str(e)}")
            return render_template('dashboard.html', stats={
                'total_scans': 0,
                'completed_scans': 0,
                'total_vulnerabilities': 0,
                'recent_scans': []
            })
    
    @app.route('/dashboard')
    def dashboard():
        """Dashboard redirect"""
        return redirect(url_for('index'))
    
    @app.route('/scanner')
    def scanner_page():
        """Scanner interface page"""
        return render_template('scanner.html')
    
    @app.route('/reports')
    def reports_page():
        """Reports listing page"""
        try:
            from database.models import Scan, ScanStatus
            completed_scans = Scan.query.filter_by(
                status=ScanStatus.COMPLETED
            ).order_by(Scan.completed_at.desc()).limit(20).all()
            return render_template('reports.html', scans=completed_scans)
        except Exception as e:
            app.logger.error(f"Error loading reports: {str(e)}")
            return render_template('reports.html', scans=[])
    
    @app.route('/reports/<int:scan_id>')
    def view_report(scan_id):
        """View individual scan report"""
        try:
            from database.models import Scan, Vulnerability
            scan = Scan.query.get_or_404(scan_id)
            vulnerabilities = Vulnerability.query.filter_by(
                scan_id=scan_id
            ).order_by(
                Vulnerability.severity.desc(),
                Vulnerability.discovered_at.desc()
            ).all()
            
            # Group vulnerabilities by type
            vuln_groups = {}
            for vuln in vulnerabilities:
                vuln_type = vuln.vulnerability_type.value
                if vuln_type not in vuln_groups:
                    vuln_groups[vuln_type] = []
                vuln_groups[vuln_type].append(vuln)
            
            return render_template('report_detail.html', 
                                 scan=scan, 
                                 vulnerabilities=vulnerabilities,
                                 vuln_groups=vuln_groups)
        except Exception as e:
            app.logger.error(f"Error loading report {scan_id}: {str(e)}")
            return render_template('error.html', 
                                 message="Report not found", 
                                 code=404), 404
    
    @app.route('/about')
    def about():
        """About page"""
        return render_template('about.html')
    
    # Error handlers
    @app.errorhandler(404)
    def not_found_error(error):
        # Return JSON for API routes, HTML for web pages
        if request.path.startswith('/api/'):
            return jsonify({
                'error': 'Resource not found',
                'code': 404,
                'message': 'The requested resource does not exist'
            }), 404
        else:
            return render_template('error.html', 
                                message="Page not found", 
                                code=404), 404

    @app.errorhandler(500)
    def internal_error(error):
        db.session.rollback()
        if request.path.startswith('/api/'):
            return jsonify({
                'error': 'Internal server error',
                'code': 500,
                'message': 'An unexpected error occurred'
            }), 500
        else:
            return render_template('error.html', 
                                message="Internal server error", 
                                code=500), 500
        
    @app.errorhandler(RequestEntityTooLarge)
    def handle_file_too_large(e):
        return jsonify({'error': 'File too large'}), 413
    
    @app.errorhandler(Exception)
    def handle_exception(e):
        app.logger.error(f"Unhandled exception: {str(e)}")
        if app.debug:
            raise e
        return render_template('error.html', 
                             message="An unexpected error occurred", 
                             code=500), 500
    
    # Context processors for templates
    @app.context_processor
    def utility_processor():
        """Add utility functions to templates"""
        def format_datetime(dt):
            if dt:
                return dt.strftime('%Y-%m-%d %H:%M:%S')
            return 'N/A'
        
        def get_severity_class(severity):
            severity_classes = {
                'critical': 'danger',
                'high': 'danger',
                'medium': 'warning', 
                'low': 'info',
                'info': 'secondary'
            }
            return severity_classes.get(severity.lower(), 'secondary')
        
        def format_duration(start_time, end_time):
            if start_time and end_time:
                duration = end_time - start_time
                return str(duration).split('.')[0]  # Remove microseconds
            return 'N/A'
        
        return dict(
            format_datetime=format_datetime,
            get_severity_class=get_severity_class,
            format_duration=format_duration,
            current_year=datetime.now().year
        )
    
    # ✅ FIXED: Health check endpoint with SQLAlchemy text() wrapper
    @app.route('/health')
    def health_check():
        """Health check endpoint"""
        try:
            # Use text() to wrap raw SQL for SQLAlchemy 1.4+ compatibility
            db.session.execute(text('SELECT 1'))
            return jsonify({
                'status': 'healthy',
                'timestamp': datetime.utcnow().isoformat(),
                'version': '1.0.0'
            })
        except Exception as e:
            app.logger.error(f"Health check failed: {str(e)}")
            return jsonify({
                'status': 'unhealthy',
                'error': str(e),
                'timestamp': datetime.utcnow().isoformat()
            }), 503
    
    return app

# Create application instance
def create_production_app():
    """Create production application with proper configuration"""
    app = create_app(os.getenv('FLASK_ENV', 'development'))
    
    # Additional production configurations
    if not app.debug:
        import logging
        from logging.handlers import SMTPHandler, RotatingFileHandler
        
        # Email error handler for critical errors (if configured)
        if app.config.get('MAIL_SERVER'):
            auth = None
            if app.config.get('MAIL_USERNAME') or app.config.get('MAIL_PASSWORD'):
                auth = (app.config.get('MAIL_USERNAME'),
                       app.config.get('MAIL_PASSWORD'))
            secure = None
            if app.config.get('MAIL_USE_TLS'):
                secure = ()
            mail_handler = SMTPHandler(
                mailhost=(app.config.get('MAIL_SERVER'), app.config.get('MAIL_PORT', 587)),
                fromaddr='no-reply@' + app.config.get('MAIL_SERVER', 'localhost'),
                toaddrs=app.config.get('ADMINS', []),
                subject='WebSecure Pro Failure',
                credentials=auth, secure=secure)
            mail_handler.setLevel(logging.ERROR)
            app.logger.addHandler(mail_handler)
    
    return app

app = create_production_app()

if __name__ == '__main__':
    port = int(os.environ.get('PORT', 5000))
    debug = os.environ.get('FLASK_ENV', 'development') == 'development'
    
    print(f"Starting WebSecure Pro on port {port} (debug={debug})")
    app.run(host='0.0.0.0', port=port, debug=debug, threaded=True)
