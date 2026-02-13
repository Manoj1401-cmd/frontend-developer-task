"""
CLI script to initialize the database and manage users
Usage:
    python init_db.py init          - Initialize database with default data
    python init_db.py create_user  - Create a new user
    python init_db.py list_users    - List all users
    python init_db.py reset_db      - Reset the database
"""

import sys
import os

# Add current directory to path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from app import app, initialize_database
from models import db, User, Role

def list_users():
    """List all users in the database"""
    users = User.query.all()
    print("\nUsers in database:")
    print("-" * 60)
    for user in users:
        role = user.get_role()
        print(f"ID: {user.id}")
        print(f"  Username: {user.username}")
        print(f"  Email: {user.email}")
        print(f"  Role: {role.name if role else 'None'}")
        print(f"  Active: {user.is_active}")
        print()

def create_user():
    """Interactive user creation"""
    print("\nCreate new user:")
    print("-" * 30)
    
    username = input("Username: ").strip()
    if not username:
        print("Error: Username is required")
        return
    
    if User.query.filter_by(username=username).first():
        print(f"Error: Username '{username}' already exists")
        return
    
    email = input("Email: ").strip()
    if not email:
        print("Error: Email is required")
        return
    
    if User.query.filter_by(email=email).first():
        print(f"Error: Email '{email}' already exists")
        return
    
    # Show available roles
    roles = Role.query.all()
    print("\nAvailable roles:")
    for role in roles:
        print(f"  - {role.name}: {role.description}")
    
    role_name = input("\nRole (default: viewer): ").strip()
    if not role_name:
        role_name = 'viewer'
    
    role = Role.query.filter_by(name=role_name).first()
    if not role:
        print(f"Error: Role '{role_name}' not found")
        return
    
    password = input("Password: ").strip()
    if not password:
        print("Error: Password is required")
        return
    
    # Create user
    user = User(
        username=username,
        email=email,
        role_id=role.id
    )
    user.set_password(password)
    
    db.session.add(user)
    db.session.commit()
    
    print(f"\nUser '{username}' created successfully!")

def reset_database():
    """Reset the database (delete and recreate)"""
    confirm = input("\nAre you sure you want to reset the database? (yes/no): ").strip().lower()
    if confirm != 'yes':
        print("Database reset cancelled.")
        return
    
    # Drop all tables
    db.drop_all()
    print("Database tables dropped.")
    
    # Recreate tables and default data
    initialize_database()
    print("Database reset complete!")

def main():
    """Main CLI entry point"""
    if len(sys.argv) < 2:
        print(__doc__)
        return
    
    command = sys.argv[1].lower()
    
    with app.app_context():
        if command == 'init':
            initialize_database()
        elif command == 'create_user':
            create_user()
        elif command == 'list_users':
            list_users()
        elif command == 'reset_db':
            reset_database()
        else:
            print(f"Unknown command: {command}")
            print(__doc__)

if __name__ == '__main__':
    main()
