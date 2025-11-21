from flask import Blueprint, render_template, abort, request, flash, redirect, url_for
from flask_login import login_required, current_user
from app import db
from app.models import SalaryRecord, Document, DocumentPermission, User, ClearanceLevel
from functools import wraps
import datetime

bp = Blueprint('main', __name__)

# --- ACCESS CONTROL DECORATORS (NOW WITH DESCRIPTIONS) ---

def clearance_required(level: ClearanceLevel):
    """Decorator for Mandatory Access Control (MAC)."""
    def decorator(f):
        @wraps(f)
        def decorated_function(*args, **kwargs):
            if not current_user.is_authenticated or current_user.clearance.value < level.value:
                abort(403, description=f"Access denied. Your clearance level is '{current_user.clearance.name}', but this resource requires '{level.name}'.")
            return f(*args, **kwargs)
        return decorated_function
    return decorator

def role_required(role_name: str):
    """Decorator for Role-Based Access Control (RBAC)."""
    def decorator(f):
        @wraps(f)
        def decorated_function(*args, **kwargs):
            if not current_user.is_authenticated or not current_user.has_role(role_name):
                abort(403, description=f"Access denied. This action requires the '{role_name}' role.")
            return f(*args, **kwargs)
        return decorated_function
    return decorator

def is_within_working_hours():
    """Helper function for Rule-Based/Attribute-Based Access Control."""
    now = datetime.datetime.utcnow().time()
    return datetime.time(9, 0) <= now <= datetime.time(17, 0)


# --- ROUTES ---

@bp.route('/')
@bp.route('/dashboard')
@login_required
def dashboard():
    return render_template('dashboard.html', title='Dashboard')

# --- 1. Mandatory Access Control (MAC) Feature ---
@bp.route('/hr/salaries')
@login_required
@clearance_required(ClearanceLevel.CONFIDENTIAL)
def view_salaries():
    salaries = SalaryRecord.query.all()
    return render_template('salaries.html', salaries=salaries)

# --- 2. Discretionary Access Control (DAC) Feature ---
@bp.route('/documents')
@login_required
def documents():
    user_docs = Document.query.filter_by(owner_id=current_user.id).all()
    shared_perms = DocumentPermission.query.filter_by(user_id=current_user.id).all()
    shared_docs = [perm.document for perm in shared_perms]
    users = User.query.filter(User.id != current_user.id).all()
    return render_template('documents.html', user_docs=user_docs, shared_docs=shared_docs, users=users)

@bp.route('/documents/upload', methods=['POST'])
@login_required
def upload_document():
    filename = request.form.get('filename')
    if filename:
        doc = Document(filename=filename, owner_id=current_user.id)
        db.session.add(doc)
        db.session.commit()
        flash('Document uploaded successfully!', 'success')
    return redirect(url_for('main.documents'))

@bp.route('/documents/share', methods=['POST'])
@login_required
def share_document():
    doc_id = request.form.get('document_id')
    user_id = request.form.get('user_id')
    doc = Document.query.get_or_404(doc_id)
    if doc.owner_id != current_user.id:
        abort(403, description="You can only share documents that you own.")
    perm = DocumentPermission(document_id=doc_id, user_id=user_id, permission_type='view')
    db.session.add(perm)
    db.session.commit()
    flash('Document shared successfully!', 'success')
    return redirect(url_for('main.documents'))

# --- 3. Role-Based (RBAC) & 4. Rule-Based (RuBAC) Feature ---
@bp.route('/grades/edit')
@login_required
@role_required('Instructor')
def edit_grades():
    # Rule-Based Check: Deny access outside a specific timeframe (e.g., grading period)
    if not (datetime.date(2025, 12, 1) <= datetime.date.today() <= datetime.date(2025, 12, 20)):
        abort(403, description="Grade modifications are only allowed during the official grading period (Dec 1 - Dec 20).")
    return "<h1>Grade Editing Page</h1><p>Welcome, Instructor. You are accessing this during the grading period.</p>"

# --- 5. Attribute-Based Access Control (ABAC) Feature ---
@bp.route('/reports/finance')
@login_required
def view_finance_report():
    # Set attributes for demonstration
    if current_user.username == 'hrmanager':
        current_user.department = 'Finance'
    else:
        current_user.department = 'Academics'
    
    # Policy Decision Point
    is_authorized = (
        (current_user.has_role('Instructor') or current_user.has_role('HR Manager')) and
        (current_user.department == 'Finance') and
        (is_within_working_hours())
    )

    if not is_authorized:
        abort(403, description="Viewing this report requires the 'Finance' department attribute and access only during working hours (9am-5pm UTC).")
    
    return f"<h1>Finance Department Report</h1><p>Accessed by {current_user.username} with the correct attributes.</p>"