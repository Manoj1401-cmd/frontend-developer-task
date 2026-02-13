"""
Bitcoin Sentiment API - Main Application
=========================================
A Flask-based REST API for Bitcoin market sentiment analysis with JWT authentication,
role-based access control, and CRUD operations for notes.

Features:
- User registration & login with JWT authentication
- Role-based access control (admin, analyst, viewer)
- Bitcoin Fear & Greed Index data API
- Notes CRUD operations (secondary entity)
- Input validation and error handling
- API versioning support

Author: Bitcoin Sentiment API
Version: 1.0.0
"""

import os
import re
import pandas as pd
from flask import Flask, jsonify, request
from flask_jwt_extended import (
    JWTManager, create_access_token, create_refresh_token,
    jwt_required, get_jwt_identity, get_jwt
)
from flask_cors import CORS

from models import db, User, Role, Note, init_roles, create_admin_user
from auth import role_required, permission_required, register_error_handlers

# Initialize Flask app
app = Flask(__name__)

# ============== CONFIGURATION ==============

# Secret keys (use environment variables in production!)
app.config['SECRET_KEY'] = os.environ.get('SECRET_KEY', 'your-secret-key-change-in-production')
app.config['JWT_SECRET_KEY'] = os.environ.get('JWT_SECRET_KEY', 'jwt-secret-key-change-in-production')
app.config['JWT_ACCESS_TOKEN_EXPIRES'] = 3600  # 1 hour
app.config['JWT_REFRESH_TOKEN_EXPIRES'] = 86400  # 24 hours

# Database configuration (supports SQLite, PostgreSQL, MySQL)
database_url = os.environ.get('DATABASE_URL', 'sqlite:///bitcoin_api.db')
app.config['SQLALCHEMY_DATABASE_URI'] = database_url
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

# Database pool configuration (for PostgreSQL/MySQL)
if 'postgres' in database_url or 'mysql' in database_url:
    app.config['SQLALCHEMY_ENGINE_OPTIONS'] = {
        'pool_size': 5,
        'pool_recycle': 300,
        'pool_pre_ping': True
    }

# Initialize extensions
CORS(app)
jwt = JWTManager(app)
db.init_app(app)

# Register error handlers
register_error_handlers(app)


# ============== VALIDATION UTILITIES ==============

def validate_register_data(data):
    """Validate registration data"""
    errors = []
    
    if not data:
        return ['No data provided']
    
    required_fields = ['username', 'email', 'password', 'role_name']
    for field in required_fields:
        if field not in data:
            errors.append(f'Missing required field: {field}')
    
    # Username validation
    if 'username' in data:
        if len(data['username']) < 3:
            errors.append('Username must be at least 3 characters')
        if len(data['username']) > 80:
            errors.append('Username must be less than 80 characters')
        if not data['username'].replace('_', '').isalnum():
            errors.append('Username can only contain letters, numbers, and underscores')
    
    # Email validation
    if 'email' in data:
        email_pattern = r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$'
        if not re.match(email_pattern, data['email']):
            errors.append('Invalid email format')
    
    # Password validation
    if 'password' in data:
        if len(data['password']) < 6:
            errors.append('Password must be at least 6 characters')
        if len(data['password']) > 128:
            errors.append('Password must be less than 128 characters')
    
    return errors


def validate_note_data(data, is_update=False):
    """Validate note data"""
    errors = []
    
    if not data:
        return ['No data provided']
    
    if not is_update:
        if 'title' not in data or not data['title'].strip():
            errors.append('Title is required')
        if 'content' not in data or not data['content'].strip():
            errors.append('Content is required')
    
    if 'title' in data and data['title']:
        if len(data['title']) > 200:
            errors.append('Title must be less than 200 characters')
    
    if 'category' in data:
        valid_categories = ['general', 'analysis', 'sentiment', 'alert']
        if data['category'] not in valid_categories:
            errors.append(f'Invalid category. Must be one of: {", ".join(valid_categories)}')
    
    return errors


# ============== HELPER FUNCTIONS ==============

def load_sentiment_data():
    """Load Bitcoin sentiment data from CSV"""
    try:
        df = pd.read_csv('fear_greed_index.csv')
        return df
    except Exception as e:
        print(f"Error loading data: {e}")
        return None


# ============== API VERSIONING ==============

API_VERSION = 'v1'


# ============== AUTH ROUTES ==============

@app.route(f'/api/{API_VERSION}/auth/register', methods=['POST'])
def register():
    """
    Register a new user
    
    Body:
        - username: Unique username (required)
        - email: Valid email address (required)
        - password: Password (min 6 chars) (required)
        - role_name: Role (admin, analyst, viewer) (required)
    """
    data = request.get_json()
    
    # Validate input
    errors = validate_register_data(data)
    if errors:
        return jsonify({'error': 'Validation failed', 'details': errors}), 400
    
    # Check if user already exists
    if User.query.filter_by(username=data['username']).first():
        return jsonify({'error': 'Username already exists'}), 400
    
    if User.query.filter_by(email=data['email']).first():
        return jsonify({'error': 'Email already exists'}), 400
    
    # Get role
    role = Role.query.filter_by(name=data['role_name']).first()
    if not role:
        return jsonify({'error': f'Role "{data["role_name"]}" not found'}), 400
    
    # Create new user
    user = User(
        username=data['username'],
        email=data['email'],
        role_id=role.id
    )
    user.set_password(data['password'])
    
    db.session.add(user)
    db.session.commit()
    
    return jsonify({
        'message': 'User registered successfully',
        'user': {
            'id': user.id,
            'username': user.username,
            'email': user.email,
            'role': role.name
        }
    }), 201


@app.route(f'/api/{API_VERSION}/auth/login', methods=['POST'])
def login():
    """
    Login and get access/refresh tokens
    
    Body:
        - username: Username (required)
        - password: Password (required)
    """
    data = request.get_json()
    
    if not data:
        return jsonify({'error': 'No data provided'}), 400
    
    if 'username' not in data or 'password' not in data:
        return jsonify({'error': 'Username and password are required'}), 400
    
    user = User.query.filter_by(username=data['username']).first()
    
    if not user or not user.check_password(data['password']):
        return jsonify({'error': 'Invalid username or password'}), 401
    
    if not user.is_active:
        return jsonify({'error': 'Account is disabled'}), 403
    
    # Create tokens
    access_token = create_access_token(identity=user.id)
    refresh_token = create_refresh_token(identity=user.id)
    
    return jsonify({
        'message': 'Login successful',
        'access_token': access_token,
        'refresh_token': refresh_token,
        'token_type': 'Bearer',
        'user': {
            'id': user.id,
            'username': user.username,
            'email': user.email,
            'role': user.get_role().name
        }
    }), 200


@app.route(f'/api/{API_VERSION}/auth/refresh', methods=['POST'])
@jwt_required(refresh=True)
def refresh_token():
    """Refresh access token"""
    current_user_id = get_jwt_identity()
    access_token = create_access_token(identity=current_user_id)
    
    return jsonify({
        'access_token': access_token,
        'token_type': 'Bearer'
    }), 200


@app.route(f'/api/{API_VERSION}/auth/me', methods=['GET'])
@jwt_required()
def get_current_user():
    """Get current user info"""
    current_user_id = get_jwt_identity()
    user = User.query.get(current_user_id)
    
    if not user:
        return jsonify({'error': 'User not found'}), 404
    
    return jsonify({
        'user': {
            'id': user.id,
            'username': user.username,
            'email': user.email,
            'role': user.get_role().name,
            'is_active': user.is_active,
            'created_at': user.created_at.isoformat() if user.created_at else None
        }
    }), 200


# ============== SENTIMENT DATA ROUTES ==============

@app.route(f'/api/{API_VERSION}/sentiment', methods=['GET'])
@jwt_required()
@permission_required('read')
def get_sentiment():
    """
    Get all sentiment data (paginated)
    
    Query params:
        - page: Page number (default: 1)
        - per_page: Items per page (default: 50, max: 100)
    """
    page = request.args.get('page', 1, type=int)
    per_page = min(request.args.get('per_page', 50, type=int), 100)
    
    df = load_sentiment_data()
    if df is None:
        return jsonify({'error': 'Failed to load sentiment data'}), 500
    
    # Convert to records and paginate
    total = len(df)
    start = (page - 1) * per_page
    end = start + per_page
    records = df.iloc[start:end].to_dict('records')
    
    return jsonify({
        'data': records,
        'pagination': {
            'page': page,
            'per_page': per_page,
            'total': total,
            'pages': (total + per_page - 1) // per_page
        }
    }), 200


@app.route(f'/api/{API_VERSION}/sentiment/latest', methods=['GET'])
@jwt_required()
@permission_required('read')
def get_latest_sentiment():
    """Get the latest sentiment data"""
    df = load_sentiment_data()
    if df is None:
        return jsonify({'error': 'Failed to load sentiment data'}), 500
    
    if len(df) == 0:
        return jsonify({'error': 'No sentiment data available'}), 404
    
    latest = df.iloc[-1].to_dict()
    return jsonify({
        'data': latest
    }), 200


@app.route(f'/api/{API_VERSION}/sentiment/<date>', methods=['GET'])
@jwt_required()
@permission_required('read')
def get_sentiment_by_date(date):
    """Get sentiment data for a specific date"""
    df = load_sentiment_data()
    if df is None:
        return jsonify({'error': 'Failed to load sentiment data'}), 500
    
    # Try to find the date
    date_col = df.columns[0]  # Assume first column is date
    try:
        result = df[df[date_col] == date]
        if len(result) == 0:
            return jsonify({'error': 'No data found for this date'}), 404
        
        return jsonify({
            'data': result.iloc[0].to_dict()
        }), 200
    except Exception as e:
        return jsonify({'error': f'Invalid date format: {e}'}), 400


# ============== NOTES CRUD ROUTES (Secondary Entity) ==============

@app.route(f'/api/{API_VERSION}/notes', methods=['GET'])
@jwt_required()
@permission_required('read')
def get_notes():
    """
    Get all notes (paginated)
    
    Query params:
        - page: Page number (default: 1)
        - per_page: Items per page (default: 20, max: 100)
        - category: Filter by category
        - search: Search in title and content
    """
    page = request.args.get('page', 1, type=int)
    per_page = min(request.args.get('per_page', 20, type=int), 100)
    category = request.args.get('category')
    search = request.args.get('search')
    
    query = Note.query
    
    # Apply filters
    if category:
        query = query.filter_by(category=category)
    
    if search:
        search_term = f'%{search}%'
        query = query.filter(
            (Note.title.like(search_term)) | 
            (Note.content.like(search_term))
        )
    
    # Order by pinned first, then by creation date
    query = query.order_by(Note.is_pinned.desc(), Note.created_at.desc())
    
    # Paginate
    pagination = query.paginate(page=page, per_page=per_page, error_out=False)
    
    return jsonify({
        'data': [note.to_dict() for note in pagination.items],
        'pagination': {
            'page': page,
            'per_page': per_page,
            'total': pagination.total,
            'pages': pagination.pages,
            'has_next': pagination.has_next,
            'has_prev': pagination.has_prev
        }
    }), 200


@app.route(f'/api/{API_VERSION}/notes/<int:note_id>', methods=['GET'])
@jwt_required()
@permission_required('read')
def get_note(note_id):
    """Get a single note by ID"""
    note = Note.query.get(note_id)
    
    if not note:
        return jsonify({'error': 'Note not found'}), 404
    
    return jsonify({'data': note.to_dict()}), 200


@app.route(f'/api/{API_VERSION}/notes', methods=['POST'])
@jwt_required()
@permission_required('write')
def create_note():
    """
    Create a new note
    
    Body:
        - title: Note title (required)
        - content: Note content (required)
        - category: Note category (general, analysis, sentiment, alert)
        - is_pinned: Whether to pin the note
    """
    data = request.get_json()
    
    # Validate input
    errors = validate_note_data(data)
    if errors:
        return jsonify({'error': 'Validation failed', 'details': errors}), 400
    
    current_user_id = get_jwt_identity()
    
    note = Note(
        title=data['title'].strip(),
        content=data['content'].strip(),
        category=data.get('category', 'general'),
        user_id=current_user_id,
        is_pinned=data.get('is_pinned', False)
    )
    
    db.session.add(note)
    db.session.commit()
    
    return jsonify({
        'message': 'Note created successfully',
        'data': note.to_dict()
    }), 201


@app.route(f'/api/{API_VERSION}/notes/<int:note_id>', methods=['PUT'])
@jwt_required()
@permission_required('write')
def update_note(note_id):
    """
    Update an existing note
    
    Body (all optional):
        - title: Note title
        - content: Note content
        - category: Note category
        - is_pinned: Whether to pin the note
    """
    note = Note.query.get(note_id)
    
    if not note:
        return jsonify({'error': 'Note not found'}), 404
    
    data = request.get_json()
    
    if not data:
        return jsonify({'error': 'No data provided'}), 400
    
    # Validate input
    errors = validate_note_data(data, is_update=True)
    if errors:
        return jsonify({'error': 'Validation failed', 'details': errors}), 400
    
    # Update fields
    if 'title' in data:
        note.title = data['title'].strip()
    if 'content' in data:
        note.content = data['content'].strip()
    if 'category' in data:
        note.category = data['category']
    if 'is_pinned' in data:
        note.is_pinned = data['is_pinned']
    
    db.session.commit()
    
    return jsonify({
        'message': 'Note updated successfully',
        'data': note.to_dict()
    }), 200


@app.route(f'/api/{API_VERSION}/notes/<int:note_id>', methods=['DELETE'])
@jwt_required()
@permission_required('delete')
def delete_note(note_id):
    """Delete a note"""
    note = Note.query.get(note_id)
    
    if not note:
        return jsonify({'error': 'Note not found'}), 404
    
    # Check if user is the author or admin
    current_user_id = get_jwt_identity()
    user = User.query.get(current_user_id)
    
    if note.user_id != current_user_id and user.get_role().name != 'admin':
        return jsonify({'error': 'You can only delete your own notes'}), 403
    
    db.session.delete(note)
    db.session.commit()
    
    return jsonify({'message': 'Note deleted successfully'}), 200


@app.route(f'/api/{API_VERSION}/notes/categories', methods=['GET'])
@jwt_required()
def get_note_categories():
    """Get all note categories"""
    categories = [
        {'name': 'general', 'description': 'General notes'},
        {'name': 'analysis', 'description': 'Market analysis'},
        {'name': 'sentiment', 'description': 'Sentiment tracking'},
        {'name': 'alert', 'description': 'Price alerts and notifications'}
    ]
    return jsonify({'categories': categories}), 200


# ============== ADMIN ROUTES ==============

@app.route(f'/api/{API_VERSION}/users', methods=['GET'])
@jwt_required()
@role_required(['admin'])
def get_users():
    """Get all users (admin only)"""
    users = User.query.all()
    user_list = [{
        'id': user.id,
        'username': user.username,
        'email': user.email,
        'role': user.get_role().name,
        'is_active': user.is_active,
        'created_at': user.created_at.isoformat() if user.created_at else None
    } for user in users]
    
    return jsonify({
        'users': user_list
    }), 200


@app.route(f'/api/{API_VERSION}/users/<int:user_id>', methods=['PUT'])
@jwt_required()
@role_required(['admin'])
def update_user(user_id):
    """Update user (admin only)"""
    user = User.query.get(user_id)
    
    if not user:
        return jsonify({'error': 'User not found'}), 404
    
    data = request.get_json()
    if not data:
        return jsonify({'error': 'No data provided'}), 400
    
    # Update fields
    if 'username' in data:
        user.username = data['username']
    if 'email' in data:
        user.email = data['email']
    if 'role_name' in data:
        role = Role.query.filter_by(name=data['role_name']).first()
        if role:
            user.role_id = role.id
    if 'is_active' in data:
        user.is_active = data['is_active']
    if 'password' in data:
        user.set_password(data['password'])
    
    db.session.commit()
    
    return jsonify({
        'message': 'User updated successfully',
        'user': {
            'id': user.id,
            'username': user.username,
            'email': user.email,
            'role': user.get_role().name,
            'is_active': user.is_active
        }
    }), 200


@app.route(f'/api/{API_VERSION}/users/<int:user_id>', methods=['DELETE'])
@jwt_required()
@role_required(['admin'])
def delete_user(user_id):
    """Delete user (admin only)"""
    user = User.query.get(user_id)
    
    if not user:
        return jsonify({'error': 'User not found'}), 404
    
    db.session.delete(user)
    db.session.commit()
    
    return jsonify({
        'message': 'User deleted successfully'
    }), 200


@app.route(f'/api/{API_VERSION}/roles', methods=['GET'])
@jwt_required()
@role_required(['admin'])
def get_roles():
    """Get all roles (admin only)"""
    roles = Role.query.all()
    role_list = [{
        'id': role.id,
        'name': role.name,
        'description': role.description
    } for role in roles]
    
    return jsonify({
        'roles': role_list
    }), 200


# ============== HEALTH CHECK ==============

@app.route(f'/api/{API_VERSION}/health', methods=['GET'])
def health_check():
    """Health check endpoint (no auth required)"""
    return jsonify({
        'status': 'healthy',
        'message': 'Bitcoin Sentiment API is running',
        'version': API_VERSION,
        'database': database_url.split('://')[0] if '://' in database_url else 'unknown'
    }), 200


@app.route('/api/health', methods=['GET'])
def health_check_legacy():
    """Legacy health check endpoint (redirects to v1)"""
    return jsonify({
        'status': 'healthy',
        'message': 'Use /api/v1/health for current version',
        'version': API_VERSION
    }), 200


# ============== INITIALIZATION ==============

def initialize_database():
    """Initialize the database with tables and default data"""
    with app.app_context():
        # Create all tables
        db.create_all()
        
        # Initialize roles
        init_roles()
        
        # Create default admin user
        create_admin_user()
        
        print("Database initialized successfully!")


# Run initialization when app starts (for development)
if __name__ == '__main__':
    initialize_database()
    
    # Run the Flask app
    app.run(
        host=os.environ.get('HOST', '0.0.0.0'),
        port=int(os.environ.get('PORT', 5000)),
        debug=True
    )
