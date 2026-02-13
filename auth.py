from functools import wraps
from flask import jsonify, request
from flask_jwt_extended import jwt_required, get_jwt_identity

def role_required(allowed_roles):
    """
    Decorator to restrict access to specific roles
    
    Args:
        allowed_roles: List of role names allowed to access the endpoint
    """
    def decorator(fn):
        @wraps(fn)
        @jwt_required()
        def wrapper(*args, **kwargs):
            from models import User
            
            # Get current user from JWT identity
            current_user_id = get_jwt_identity()
            user = User.query.get(current_user_id)
            
            if not user:
                return jsonify({
                    'error': 'User not found',
                    'message': 'The user associated with this token no longer exists'
                }), 404
            
            if not user.is_active:
                return jsonify({
                    'error': 'Account disabled',
                    'message': 'Your account has been disabled. Contact an administrator.'
                }), 403
            
            # Check if user's role is in allowed roles
            if user.get_role().name not in allowed_roles:
                return jsonify({
                    'error': 'Access denied',
                    'message': f'This endpoint requires one of the following roles: {", ".join(allowed_roles)}'
                }), 403
            
            return fn(*args, **kwargs)
        return wrapper
    return decorator

def permission_required(required_permission):
    """
    Decorator to restrict access based on specific permissions
    
    Args:
        required_permission: The permission required to access the endpoint
    """
    def decorator(fn):
        @wraps(fn)
        @jwt_required()
        def wrapper(*args, **kwargs):
            from models import User
            
            current_user_id = get_jwt_identity()
            user = User.query.get(current_user_id)
            
            if not user:
                return jsonify({
                    'error': 'User not found',
                    'message': 'The user associated with this token no longer exists'
                }), 404
            
            if not user.is_active:
                return jsonify({
                    'error': 'Account disabled',
                    'message': 'Your account has been disabled. Contact an administrator.'
                }), 403
            
            if not user.has_permission(required_permission):
                return jsonify({
                    'error': 'Insufficient permissions',
                    'message': f'This endpoint requires the "{required_permission}" permission'
                }), 403
            
            return fn(*args, **kwargs)
        return wrapper
    return decorator

# Custom error handlers
def register_error_handlers(app):
    @app.errorhandler(400)
    def bad_request(error):
        return jsonify({
            'error': 'Bad Request',
            'message': str(error.description) if hasattr(error, 'description') else 'Invalid request'
        }), 400
    
    @app.errorhandler(401)
    def unauthorized(error):
        return jsonify({
            'error': 'Unauthorized',
            'message': 'Authentication is required to access this resource'
        }), 401
    
    @app.errorhandler(403)
    def forbidden(error):
        return jsonify({
            'error': 'Forbidden',
            'message': 'You do not have permission to access this resource'
        }), 403
    
    @app.errorhandler(404)
    def not_found(error):
        return jsonify({
            'error': 'Not Found',
            'message': 'The requested resource was not found'
        }), 404
    
    @app.errorhandler(500)
    def internal_error(error):
        return jsonify({
            'error': 'Internal Server Error',
            'message': 'An unexpected error occurred'
        }), 500
