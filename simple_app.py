"""
Simplified Bitcoin Sentiment API - without pandas dependency
Uses built-in csv module instead
"""

import os
import csv
from datetime import datetime
from flask import Flask, request, jsonify
from werkzeug.security import generate_password_hash, check_password_hash
from flask_jwt_extended import (
    JWTManager, create_access_token, create_refresh_token,
    jwt_required, get_jwt_identity
)
from flask_cors import CORS

# Simple in-memory user storage (for demo without SQLite build issues)
users_db = {}
roles_db = {
    'admin': {'permissions': ['read', 'write', 'delete', 'manage_users', 'manage_data']},
    'analyst': {'permissions': ['read', 'write']},
    'viewer': {'permissions': ['read']}
}

# Simple in-memory notes storage (for demo)
notes_db = []
notes_counter = 1

# Initialize Flask app
app = Flask(__name__)

# Configuration
app.config['SECRET_KEY'] = os.environ.get('SECRET_KEY', 'your-secret-key')
app.config['JWT_SECRET_KEY'] = os.environ.get('JWT_SECRET_KEY', 'jwt-secret-key')
app.config['JWT_ACCESS_TOKEN_EXPIRES'] = 3600
app.config['JWT_REFRESH_TOKEN_EXPIRES'] = 86400

CORS(app)
jwt = JWTManager(app)

# ============== AUTH ROUTES ==============

@app.route('/api/auth/register', methods=['POST'])
def register():
    """Register a new user"""
    data = request.get_json()
    
    if not data:
        return jsonify({'error': 'No data provided'}), 400
    
    username = data.get('username')
    email = data.get('email')
    password = data.get('password')
    role_name = data.get('role_name', 'viewer')
    
    if not all([username, email, password]):
        return jsonify({'error': 'Username, email, and password are required'}), 400
    
    if role_name not in roles_db:
        return jsonify({'error': f'Invalid role. Choose from: {", ".join(roles_db.keys())}'}), 400
    
    if username in users_db:
        return jsonify({'error': 'Username already exists'}), 400
    
    # Store user (simple hash for demo - use proper hashing in production)
    users_db[username] = {
        'username': username,
        'email': email,
        'password': password,  # In production: use generate_password_hash()
        'role': role_name,
        'active': True
    }
    
    return jsonify({
        'message': 'User registered successfully',
        'user': {
            'username': username,
            'email': email,
            'role': role_name
        }
    }), 201

@app.route('/api/auth/login', methods=['POST'])
def login():
    """Login and get access/refresh tokens"""
    data = request.get_json()
    
    if not data:
        return jsonify({'error': 'No data provided'}), 400
    
    username = data.get('username')
    password = data.get('password')
    
    if not username or not password:
        return jsonify({'error': 'Username and password required'}), 400
    
    user = users_db.get(username)
    
    if not user or user['password'] != password:
        return jsonify({'error': 'Invalid username or password'}), 401
    
    if not user['active']:
        return jsonify({'error': 'Account is disabled'}), 403
    
    # Create tokens
    access_token = create_access_token(identity=username)
    refresh_token = create_refresh_token(identity=username)
    
    return jsonify({
        'message': 'Login successful',
        'access_token': access_token,
        'refresh_token': refresh_token,
        'token_type': 'Bearer',
        'user': {
            'username': username,
            'email': user['email'],
            'role': user['role']
        }
    }), 200

@app.route('/api/auth/refresh', methods=['POST'])
@jwt_required(refresh=True)
def refresh_token():
    """Refresh access token"""
    username = get_jwt_identity()
    access_token = create_access_token(identity=username)
    return jsonify({
        'access_token': access_token,
        'token_type': 'Bearer'
    }), 200

@app.route('/api/auth/me', methods=['GET'])
@jwt_required()
def get_current_user():
    """Get current user info"""
    username = get_jwt_identity()
    user = users_db.get(username)
    
    if not user:
        return jsonify({'error': 'User not found'}), 404
    
    return jsonify({
        'user': {
            'username': username,
            'email': user['email'],
            'role': user['role'],
            'active': user['active']
        }
    }), 200

# ============== SENTIMENT DATA ROUTES ==============

def read_csv_data():
    """Read sentiment data from CSV file"""
    try:
        with open('fear_greed_index.csv', 'r') as f:
            reader = csv.DictReader(f)
            return list(reader)
    except Exception as e:
        print(f"Error reading CSV: {e}")
        return []

def check_permission(username, permission):
    """Check if user has permission"""
    user = users_db.get(username)
    if not user:
        return False
    role = user['role']
    return permission in roles_db.get(role, {}).get('permissions', [])

@app.route('/api/sentiment', methods=['GET'])
@jwt_required()
def get_sentiment():
    """Get sentiment data (paginated)"""
    username = get_jwt_identity()
    
    if not check_permission(username, 'read'):
        return jsonify({'error': 'Permission denied'}), 403
    
    page = request.args.get('page', 1, type=int)
    per_page = request.args.get('per_page', 50, type=int)
    
    data = read_csv_data()
    if not data:
        return jsonify({'error': 'Failed to load sentiment data'}), 500
    
    total = len(data)
    start = (page - 1) * per_page
    end = start + per_page
    records = data[start:end]
    
    return jsonify({
        'data': records,
        'pagination': {
            'page': page,
            'per_page': per_page,
            'total': total,
            'pages': (total + per_page - 1) // per_page
        }
    }), 200

@app.route('/api/sentiment/latest', methods=['GET'])
@jwt_required()
def get_latest_sentiment():
    """Get latest sentiment data"""
    username = get_jwt_identity()
    
    if not check_permission(username, 'read'):
        return jsonify({'error': 'Permission denied'}), 403
    
    data = read_csv_data()
    if not data:
        return jsonify({'error': 'No sentiment data available'}), 404
    
    return jsonify({
        'data': data[-1]
    }), 200

@app.route('/api/sentiment/<path:date>', methods=['GET'])
@jwt_required()
def get_sentiment_by_date(date):
    """Get sentiment data for a specific date"""
    username = get_jwt_identity()
    
    if not check_permission(username, 'read'):
        return jsonify({'error': 'Permission denied'}), 403
    
    data = read_csv_data()
    if not data:
        return jsonify({'error': 'Failed to load sentiment data'}), 500
    
    # Find by date
    for record in data:
        if date in str(record).lower():
            return jsonify({'data': record}), 200
    
    return jsonify({'error': 'No data found for this date'}), 404

@app.route('/api/users', methods=['GET'])
@jwt_required()
def get_users():
    """Get all users (admin only)"""
    username = get_jwt_identity()
    
    if not check_permission(username, 'manage_users'):
        return jsonify({'error': 'Admin permission required'}), 403
    
    user_list = [{
        'username': u['username'],
        'email': u['email'],
        'role': u['role'],
        'active': u['active']
    } for u in users_db.values()]
    
    return jsonify({'users': user_list}), 200

@app.route('/api/roles', methods=['GET'])
@jwt_required()
def get_roles():
    """Get all roles"""
    username = get_jwt_identity()
    
    if not check_permission(username, 'manage_users'):
        return jsonify({'error': 'Admin permission required'}), 403
    
    return jsonify({'roles': roles_db}), 200


# ============== NOTES CRUD ROUTES ==============

@app.route('/api/notes', methods=['GET'])
@jwt_required()
def get_notes():
    """
    Get all notes (paginated)
    
    Query params:
        - page: Page number (default: 1)
        - per_page: Items per page (default: 20, max: 100)
        - category: Filter by category
        - search: Search in title and content
    """
    username = get_jwt_identity()
    
    if not check_permission(username, 'read'):
        return jsonify({'error': 'Permission denied'}), 403
    
    page = request.args.get('page', 1, type=int)
    per_page = min(request.args.get('per_page', 20, type=int), 100)
    category = request.args.get('category')
    search = request.args.get('search')
    
    # Filter notes
    filtered_notes = notes_db.copy()
    
    if category:
        filtered_notes = [n for n in filtered_notes if n['category'] == category]
    
    if search:
        search_lower = search.lower()
        filtered_notes = [n for n in filtered_notes if 
                          search_lower in n['title'].lower() or 
                          search_lower in n['content'].lower()]
    
    # Sort by pinned first, then by created_at
    filtered_notes.sort(key=lambda x: (not x['is_pinned'], x['created_at']), reverse=True)
    
    # Paginate
    total = len(filtered_notes)
    start = (page - 1) * per_page
    end = start + per_page
    records = filtered_notes[start:end]
    
    return jsonify({
        'data': records,
        'pagination': {
            'page': page,
            'per_page': per_page,
            'total': total,
            'pages': (total + per_page - 1) // per_page
        }
    }), 200


@app.route('/api/notes/<int:note_id>', methods=['GET'])
@jwt_required()
def get_note(note_id):
    """Get a single note by ID"""
    username = get_jwt_identity()
    
    if not check_permission(username, 'read'):
        return jsonify({'error': 'Permission denied'}), 403
    
    note = next((n for n in notes_db if n['id'] == note_id), None)
    
    if not note:
        return jsonify({'error': 'Note not found'}), 404
    
    return jsonify({'data': note}), 200


@app.route('/api/notes', methods=['POST'])
@jwt_required()
def create_note():
    """
    Create a new note
    
    Body:
        - title: Note title (required)
        - content: Note content (required)
        - category: Note category (general, analysis, sentiment, alert)
        - is_pinned: Whether to pin the note
    """
    username = get_jwt_identity()
    
    if not check_permission(username, 'write'):
        return jsonify({'error': 'Permission denied'}), 403
    
    data = request.get_json()
    
    if not data:
        return jsonify({'error': 'No data provided'}), 400
    
    if not data.get('title') or not data.get('title').strip():
        return jsonify({'error': 'Title is required'}), 400
    
    if not data.get('content') or not data.get('content').strip():
        return jsonify({'error': 'Content is required'}), 400
    
    valid_categories = ['general', 'analysis', 'sentiment', 'alert']
    category = data.get('category', 'general')
    if category not in valid_categories:
        return jsonify({'error': f'Invalid category. Must be one of: {", ".join(valid_categories)}'}), 400
    
    global notes_counter
    
    note = {
        'id': notes_counter,
        'title': data['title'].strip(),
        'content': data['content'].strip(),
        'category': category,
        'user_id': username,
        'author_username': username,
        'is_pinned': data.get('is_pinned', False),
        'created_at': str(datetime.now().isoformat())
    }
    
    notes_db.append(note)
    notes_counter += 1
    
    return jsonify({
        'message': 'Note created successfully',
        'data': note
    }), 201


@app.route('/api/notes/<int:note_id>', methods=['PUT'])
@jwt_required()
def update_note(note_id):
    """
    Update an existing note
    
    Body (all optional):
        - title: Note title
        - content: Note content
        - category: Note category
        - is_pinned: Whether to pin the note
    """
    username = get_jwt_identity()
    
    if not check_permission(username, 'write'):
        return jsonify({'error': 'Permission denied'}), 403
    
    note = next((n for n in notes_db if n['id'] == note_id), None)
    
    if not note:
        return jsonify({'error': 'Note not found'}), 404
    
    data = request.get_json()
    
    if not data:
        return jsonify({'error': 'No data provided'}), 400
    
    # Update fields
    if 'title' in data:
        if not data['title'].strip():
            return jsonify({'error': 'Title cannot be empty'}), 400
        note['title'] = data['title'].strip()
    
    if 'content' in data:
        if not data['content'].strip():
            return jsonify({'error': 'Content cannot be empty'}), 400
        note['content'] = data['content'].strip()
    
    if 'category' in data:
        valid_categories = ['general', 'analysis', 'sentiment', 'alert']
        if data['category'] not in valid_categories:
            return jsonify({'error': f'Invalid category. Must be one of: {", ".join(valid_categories)}'}), 400
        note['category'] = data['category']
    
    if 'is_pinned' in data:
        note['is_pinned'] = data['is_pinned']
    
    note['updated_at'] = str(datetime.now().isoformat())
    
    return jsonify({
        'message': 'Note updated successfully',
        'data': note
    }), 200


@app.route('/api/notes/<int:note_id>', methods=['DELETE'])
@jwt_required()
def delete_note(note_id):
    """Delete a note"""
    username = get_jwt_identity()
    
    if not check_permission(username, 'delete'):
        return jsonify({'error': 'Permission denied'}), 403
    
    global notes_db
    
    note = next((n for n in notes_db if n['id'] == note_id), None)
    
    if not note:
        return jsonify({'error': 'Note not found'}), 404
    
    # Check if user is the author or admin
    user = users_db.get(username)
    role = user['role'] if user else None
    
    if note['user_id'] != username and role != 'admin':
        return jsonify({'error': 'You can only delete your own notes'}), 403
    
    notes_db = [n for n in notes_db if n['id'] != note_id]
    
    return jsonify({'message': 'Note deleted successfully'}), 200


@app.route('/api/notes/categories', methods=['GET'])
@jwt_required()
def get_note_categories():
    """Get all note categories"""
    username = get_jwt_identity()
    
    if not check_permission(username, 'read'):
        return jsonify({'error': 'Permission denied'}), 403
    
    categories = [
        {'name': 'general', 'description': 'General notes'},
        {'name': 'analysis', 'description': 'Market analysis'},
        {'name': 'sentiment', 'description': 'Sentiment tracking'},
        {'name': 'alert', 'description': 'Price alerts and notifications'}
    ]
    return jsonify({'categories': categories}), 200

@app.route('/api/health', methods=['GET'])
def health_check():
    """Health check endpoint"""
    return jsonify({
        'status': 'healthy',
        'message': 'Bitcoin Sentiment API is running'
    }), 200

# Create default admin user
def init_default_users():
    users_db['admin'] = {
        'username': 'admin',
        'email': 'admin@example.com',
        'password': 'admin123',
        'role': 'admin',
        'active': True
    }
    users_db['analyst'] = {
        'username': 'analyst',
        'email': 'analyst@example.com',
        'password': 'analyst123',
        'role': 'analyst',
        'active': True
    }
    users_db['viewer'] = {
        'username': 'viewer',
        'email': 'viewer@example.com',
        'password': 'viewer123',
        'role': 'viewer',
        'active': True
    }
    print("Default users created!")

if __name__ == '__main__':
    init_default_users()
    app.run(
        host=os.environ.get('HOST', '0.0.0.0'),
        port=int(os.environ.get('PORT', 5000)),
        debug=True
    )
