from flask import Blueprint, render_template, flash, redirect, url_for, request
from flask_login import login_required
from app import db
from app.main import role_required
from app.models import User, Role, AuditLog, ClearanceLevel

bp = Blueprint('admin', __name__)

@bp.route('/dashboard')
@login_required
@role_required('Admin')
def dashboard():
    users = User.query.all()
    logs = AuditLog.query.order_by(AuditLog.timestamp.desc()).limit(20).all()
    return render_template('admin/dashboard.html', users=users, logs=logs)

@bp.route('/user/<int:user_id>', methods=['GET', 'POST'])
@login_required
@role_required('Admin')
def manage_user(user_id):
    user = User.query.get_or_404(user_id)
    all_roles = Role.query.all()
    all_clearances = [c for c in ClearanceLevel]

    if request.method == 'POST':
        # Update Roles
        role_ids = request.form.getlist('roles')
        user.roles = Role.query.filter(Role.id.in_(role_ids)).all()

        # Update Clearance Level
        clearance_name = request.form.get('clearance')
        user.clearance = ClearanceLevel[clearance_name]

        db.session.commit()
        flash(f"User {user.username}'s profile has been updated.", 'success')
        return redirect(url_for('admin.dashboard'))

    return render_template('admin/manage_user.html', user=user, all_roles=all_roles, all_clearances=all_clearances)