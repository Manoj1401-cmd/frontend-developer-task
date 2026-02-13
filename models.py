from flask_sqlalchemy import SQLAlchemy
from werkzeug.security import generate_password_hash, check_password_hash

db = SQLAlchemy()

# Role definitions
class Role(db.Model):
    __tablename__ = 'roles'
    
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(50), unique=True, nullable=False)
    description = db.Column(db.String(200))
    
    # Relationship to users
    users = db.relationship('User', backref='role', lazy=True)
    
    def __repr__(self):
        return f'<Role {self.name}>'

# User model with role-based access
class User(db.Model):
    __tablename__ = 'users'
    
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    email = db.Column(db.String(120), unique=True, nullable=False)
    password_hash = db.Column(db.String(256), nullable=False)
    role_id = db.Column(db.Integer, db.ForeignKey('roles.id'), nullable=False)
    is_active = db.Column(db.Boolean, default=True)
    created_at = db.Column(db.DateTime, default=db.func.current_timestamp())
    
    def set_password(self, password):
        self.password_hash = generate_password_hash(password)
    
    def check_password(self, password):
        return check_password_hash(self.password_hash, password)
    
    def get_role(self):
        return Role.query.get(self.role_id)
    
    def has_permission(self, permission):
        """Check if user has a specific permission based on role"""
        role = self.get_role()
        if role:
            # Define permissions per role
            permissions = {
                'admin': ['read', 'write', 'delete', 'manage_users', 'manage_data'],
                'analyst': ['read', 'write'],
                'viewer': ['read']
            }
            return permissions.get(role.name, []).__contains__(permission)
        return False
    
    def __repr__(self):
        return f'<User {self.username}>'

# Initialize default roles
def init_roles():
    roles = [
        Role(name='admin', description='Full access to all features'),
        Role(name='analyst', description='Can read and write data'),
        Role(name='viewer', description='Read-only access')
    ]
    for role in roles:
        if not Role.query.filter_by(name=role.name).first():
            db.session.add(role)
    db.session.commit()

# Create default admin user
def create_admin_user():
    admin_role = Role.query.filter_by(name='admin').first()
    if admin_role and not User.query.filter_by(username='admin').first():
        admin = User(
            username='admin',
            email='admin@example.com',
            role_id=admin_role.id
        )
        admin.set_password('admin123')  # Change in production!
        db.session.add(admin)
        db.session.commit()


# ============== NOTES MODEL (Secondary Entity) ==============

class Note(db.Model):
    """
    Bitcoin Analysis Notes - Secondary entity for CRUD operations
    """
    __tablename__ = 'notes'
    
    id = db.Column(db.Integer, primary_key=True)
    title = db.Column(db.String(200), nullable=False)
    content = db.Column(db.Text, nullable=False)
    category = db.Column(db.String(50), default='general')  # general, analysis, sentiment, alert
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=False)
    is_pinned = db.Column(db.Boolean, default=False)
    created_at = db.Column(db.DateTime, default=db.func.current_timestamp())
    updated_at = db.Column(db.DateTime, default=db.func.current_timestamp(), onupdate=db.func.current_timestamp())
    
    # Relationship
    author = db.relationship('User', backref=db.backref('notes', lazy=True))
    
    def __repr__(self):
        return f'<Note {self.id}: {self.title[:20]}>'
    
    def to_dict(self):
        return {
            'id': self.id,
            'title': self.title,
            'content': self.content,
            'category': self.category,
            'user_id': self.user_id,
            'author_username': self.author.username if self.author else None,
            'is_pinned': self.is_pinned,
            'created_at': self.created_at.isoformat() if self.created_at else None,
            'updated_at': self.updated_at.isoformat() if self.updated_at else None
        }
