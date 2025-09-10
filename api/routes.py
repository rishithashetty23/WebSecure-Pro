from flask import Blueprint, request, jsonify, current_app
from database.database import DatabaseManager
from scanner.core_scanner import WebSecureScanner
import threading
import logging

api_bp = Blueprint('api', __name__)

@api_bp.route('/health', methods=['GET'])
def api_health():
    """API health check"""
    return jsonify({
        'status': 'healthy',
        'api_version': '1.0',
        'timestamp': datetime.utcnow().isoformat()
    })

@api_bp.route('/scan', methods=['POST'])
def start_scan():
    """Start a new vulnerability scan"""
    try:
        data = request.get_json()
        
        if not data or 'url' not in data:
            return jsonify({'error': 'URL is required'}), 400
            
        target_url = data['url']
        scan_type = data.get('scan_type', 'comprehensive')
        scan_name = data.get('scan_name', f'Scan of {target_url}')
        
        # Create scan record
        scan = DatabaseManager.create_scan(target_url, scan_name, scan_type)
        
        # Start background scanning
        def scan_worker():
            with current_app.app_context():
                try:
                    scanner = WebSecureScanner()
                    scanner.scan_website(target_url, scan.id)
                except Exception as e:
                    logging.error(f"Background scan failed: {str(e)}")
                    DatabaseManager.update_scan_status(
                        scan.id, 
                        'FAILED', 
                        error_message=str(e)
                    )
        
        thread = threading.Thread(target=scan_worker)
        thread.daemon = True
        thread.start()
        
        return jsonify({
            'message': 'Scan started successfully',
            'scan_id': scan.id,
            'scan_uuid': str(scan.scan_uuid),
            'status': 'started',
            'estimated_duration_minutes': 30
        }), 201
        
    except Exception as e:
        logging.error(f"Failed to start scan: {str(e)}")
        return jsonify({'error': 'Internal server error'}), 500

@api_bp.route('/scan/<int:scan_id>', methods=['GET'])
def get_scan(scan_id):
    """Get scan details by ID"""
    try:
        scan = DatabaseManager.get_scan_by_id(scan_id)
        if not scan:
            return jsonify({'error': 'Scan not found'}), 404
        
        return jsonify({
            'id': scan.id,
            'target_url': scan.target_url,
            'status': scan.status.value if scan.status else 'unknown',
            'progress_percentage': scan.progress_percentage or 0,
            'created_at': scan.created_at.isoformat() if scan.created_at else None,
            'completed_at': scan.completed_at.isoformat() if scan.completed_at else None,
            'total_vulnerabilities': scan.total_vulnerabilities or 0,
            'scan_name': scan.scan_name,
            'scan_type': scan.scan_type
        })
        
    except Exception as e:
        logging.error(f"Error retrieving scan {scan_id}: {str(e)}")
        return jsonify({'error': 'Internal server error'}), 500

@api_bp.route('/scans', methods=['GET'])
def list_scans():
    """List all scans with pagination"""
    try:
        page = request.args.get('page', 1, type=int)
        limit = request.args.get('limit', 50, type=int)
        
        scans, total_count = DatabaseManager.get_scans_paginated(page, limit)
        
        return jsonify({
            'scans': [{
                'id': scan.id,
                'target_url': scan.target_url,
                'status': scan.status.value if scan.status else 'unknown',
                'created_at': scan.created_at.isoformat() if scan.created_at else None,
                'total_vulnerabilities': scan.total_vulnerabilities or 0,
                'scan_name': scan.scan_name
            } for scan in scans],
            'pagination': {
                'page': page,
                'limit': limit,
                'total_count': total_count,
                'has_more': (page * limit) < total_count
            }
        })
        
    except Exception as e:
        logging.error(f"Error listing scans: {str(e)}")
        return jsonify({'error': 'Internal server error'}), 500

@api_bp.route('/statistics', methods=['GET'])
def get_statistics():
    """Get system statistics"""
    try:
        stats = DatabaseManager.get_scan_statistics()
        return jsonify(stats)
    except Exception as e:
        logging.error(f"Error getting statistics: {str(e)}")
        return jsonify({'error': 'Internal server error'}), 500
