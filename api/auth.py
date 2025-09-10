from flask import Blueprint, request, jsonify, session
from werkzeug.security import generate_password_hash, check_password_hash
from functools import wraps
import secrets
import logging
from datetime import datetime, timedelta

auth_bp = Blueprint('auth', __name__)
logger = logging.getLogger(__name__)

# Simple in-memory user store (in production, use proper database)
USERS = {
    'admin': {
        'password_hash': generate_password_hash('admin123'),  # Change this!
        'role': 'admin',
        'created_at': datetime.utcnow()
    }
}

# API keys for programmatic access
API_KEYS = {
    'websecure-api-key-demo': {
        'user': 'admin',
        'created_at': datetime.utcnow(),
        'last_used': None
    }
}

def require_auth(f):
    """Decorator to require authentication"""
    @wraps(f)
    def decorated_function(*args, **kwargs):
        # Check for API key first
        api_key = request.headers.get('X-API-Key')
        if api_key and api_key in API_KEYS:
            API_KEYS[api_key]['last_used'] = datetime.utcnow()
            return f(*args, **kwargs)
        
        # Check for session authentication
        if 'user_id' in session:
            return f(*args, **kwargs)
        
        return jsonify({'error': 'Authentication required'}), 401
    
    return decorated_function

@auth_bp.route('/login', methods=['POST'])
def login():
    """Simple login endpoint"""
    try:
        data = request.get_json()
        username = data.get('username')
        password = data.get('password')
        
        if not username or not password:
            return jsonify({'error': 'Username and password required'}), 400
        
        user = USERS.get(username)
        if user and check_password_hash(user['password_hash'], password):
            session['user_id'] = username
            session['role'] = user['role']
            session.permanent = True
            
            logger.info(f"User {username} logged in successfully")
            return jsonify({
                'message': 'Login successful',
                'user': username,
                'role': user['role']
            })
        else:
            logger.warning(f"Failed login attempt for user: {username}")
            return jsonify({'error': 'Invalid credentials'}), 401
            
    except Exception as e:
        logger.error(f"Login error: {str(e)}")
        return jsonify({'error': 'Internal server error'}), 500

@auth_bp.route('/logout', methods=['POST'])
def logout():
    """Logout endpoint"""
    user_id = session.get('user_id')
    session.clear()
    
    if user_id:
        logger.info(f"User {user_id} logged out")
        return jsonify({'message': 'Logout successful'})
    else:
        return jsonify({'message': 'No active session'})

@auth_bp.route('/status', methods=['GET'])
def auth_status():
    """Check authentication status"""
    if 'user_id' in session:
        return jsonify({
            'authenticated': True,
            'user': session['user_id'],
            'role': session.get('role', 'user')
        })
    else:
        return jsonify({'authenticated': False})

@auth_bp.route('/generate-api-key', methods=['POST'])
@require_auth
def generate_api_key():
    """Generate new API key"""
    try:
        user_id = session.get('user_id', 'unknown')
        api_key = f"websecure-{secrets.token_urlsafe(32)}"
        
        API_KEYS[api_key] = {
            'user': user_id,
            'created_at': datetime.utcnow(),
            'last_used': None
        }
        
        logger.info(f"Generated API key for user: {user_id}")
        return jsonify({
            'message': 'API key generated successfully',
            'api_key': api_key
        })
        
    except Exception as e:
        logger.error(f"API key generation error: {str(e)}")
        return jsonify({'error': 'Internal server error'}), 500

