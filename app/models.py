from app import db, login_manager
from flask_login import UserMixin
import enum
from datetime import datetime

@login_manager.user_loader
def load_user(user_id):
    return User.query.get(int(user_id))

# --- Enum Types for MAC and RBAC ---
class ClearanceLevel(enum.Enum):
    PUBLIC = 1
    INTERNAL = 2
    CONFIDENTIAL = 3

class RoleNames(enum.Enum):
    STUDENT = "Student"
    INSTRUCTOR = "Instructor"
    ADMIN = "Admin"
    HR_MANAGER = "HR Manager"

# --- Association Table for User Roles ---
user_roles = db.Table('user_roles',
    db.Column('user_id', db.Integer, db.ForeignKey('user.id'), primary_key=True),
    db.Column('role_id', db.Integer, db.ForeignKey('role.id'), primary_key=True)
)

class User(db.Model, UserMixin):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    email = db.Column(db.String(120), unique=True, nullable=False)
    password_hash = db.Column(db.String(128), nullable=False)

    # MFA
    otp_secret = db.Column(db.String(16), nullable=True)

    # MAC
    clearance = db.Column(db.Enum(ClearanceLevel), default=ClearanceLevel.PUBLIC, nullable=False)

    # RBAC
    roles = db.relationship('Role', secondary=user_roles, lazy='subquery',
                            backref=db.backref('users', lazy=True))

    # Account Lockout
    failed_login_attempts = db.Column(db.Integer, default=0)
    lockout_until = db.Column(db.DateTime, nullable=True)

    department = db.Column(db.String(50), default="General") # For ABAC

    def has_role(self, role_name):
        return any(role.name == role_name for role in self.roles)

class Role(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(50), unique=True, nullable=False)

class SalaryRecord(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    employee_name = db.Column(db.String(100), nullable=False)
    salary = db.Column(db.Float, nullable=False)
    sensitivity = db.Column(db.Enum(ClearanceLevel), default=ClearanceLevel.CONFIDENTIAL)

class Document(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    filename = db.Column(db.String(100), nullable=False)
    owner_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    owner = db.relationship('User', backref='documents')

class DocumentPermission(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    document_id = db.Column(db.Integer, db.ForeignKey('document.id'), nullable=False)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    permission_type = db.Column(db.String(10), nullable=False) # 'view' or 'edit'
    user = db.relationship('User')
    document = db.relationship('Document', backref='permissions')

class AuditLog(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    timestamp = db.Column(db.DateTime, default=datetime.utcnow)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=True)
    ip_address = db.Column(db.String(45))
    action = db.Column(db.String(255), nullable=False)
    user = db.relationship('User', backref='logs')