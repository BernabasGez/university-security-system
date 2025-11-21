from app import create_app, db
from app.models import User, Role, SalaryRecord, ClearanceLevel, RoleNames

app = create_app()

@app.cli.command("init-db")
def init_db_command():
    """Creates the database tables and populates them with initial data."""
    db.create_all()
    print("Database tables created.")

    # Check if roles already exist
    if Role.query.count() == 0:
        print("Creating initial roles...")
        roles = [
            Role(name=RoleNames.STUDENT.value),
            Role(name=RoleNames.INSTRUCTOR.value),
            Role(name=RoleNames.HR_MANAGER.value),
            Role(name=RoleNames.ADMIN.value)
        ]
        db.session.bulk_save_objects(roles)
        db.session.commit()
        print("Roles created.")

    # Check if users already exist
    if User.query.count() == 0:
        from app import bcrypt
        print("Creating initial users...")

        # Admin User
        admin_role = Role.query.filter_by(name=RoleNames.ADMIN.value).first()
        admin = User(
            username='admin',
            email='admin@university.com',
            password_hash=bcrypt.generate_password_hash('AdminPass123!').decode('utf-8'),
            clearance=ClearanceLevel.CONFIDENTIAL # Highest clearance
        )
        admin.roles.append(admin_role)
        db.session.add(admin)

        # HR Manager User
        hr_role = Role.query.filter_by(name=RoleNames.HR_MANAGER.value).first()
        hr_user = User(
            username='hrmanager',
            email='hr@university.com',
            password_hash=bcrypt.generate_password_hash('HrPass123!').decode('utf-8'),
            clearance=ClearanceLevel.CONFIDENTIAL
        )
        hr_user.roles.append(hr_role)
        db.session.add(hr_user)

        # Instructor User
        instructor_role = Role.query.filter_by(name=RoleNames.INSTRUCTOR.value).first()
        instructor = User(
            username='instructor',
            email='instructor@university.com',
            password_hash=bcrypt.generate_password_hash('InstructorPass123!').decode('utf-8'),
            clearance=ClearanceLevel.INTERNAL
        )
        instructor.roles.append(instructor_role)
        db.session.add(instructor)

        # Student User
        student_role = Role.query.filter_by(name=RoleNames.STUDENT.value).first()
        student = User(
            username='student',
            email='student@university.com',
            password_hash=bcrypt.generate_password_hash('StudentPass123!').decode('utf-8'),
            clearance=ClearanceLevel.PUBLIC
        )
        student.roles.append(student_role)
        db.session.add(student)

        db.session.commit()
        print("Initial users created.")

    # Add sample confidential data
    if SalaryRecord.query.count() == 0:
        print("Creating sample salary data...")
        salary1 = SalaryRecord(employee_name='Prof. Alan Turing', salary=120000.0)
        salary2 = SalaryRecord(employee_name='Dr. Grace Hopper', salary=110000.0)
        db.session.add(salary1)
        db.session.add(salary2)
        db.session.commit()
        print("Sample data created.")

    print("Database initialization complete.")

if __name__ == '__main__':
    app.run(debug=True)