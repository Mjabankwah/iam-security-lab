# IAM Security Simulator

A beginner-friendly Flask and SQLite demonstration of identity and access management.

## Features
- Password hashing using Werkzeug
- Admin, Manager, Employee roles
- Admin-only account creation and enable/disable actions
- Five failed logins trigger a five-minute lockout
- Login and administrative action audit logs
- Simple web dashboard

## Run locally
1. Install Python 3.10+.
2. Create a virtual environment: `python -m venv .venv`
3. Activate it: Windows `.venv\Scripts\activate` / macOS or Linux `source .venv/bin/activate`
4. Install dependencies: `pip install -r requirements.txt`
5. Set `FLASK_SECRET_KEY` to a long, randomly generated value before starting the application, and set `IAM_ADMIN_PASSWORD` before initializing a new database.git
6. Start: `python app.py`
7. Open `http://127.0.0.1:5000`.

**Administrator login:** Username `admin`. The initial password is configured through the `IAM_ADMIN_PASSWORD` environment variable.

## Important limitations
Educational local-only simulator, not production-ready. Administrator credentials and Flask secret keys are configured through environment variables. Future improvements include CSRF protection, password reset functionality, stronger login throttling, and production HTTPS configuration. Do not deploy to the public internet or use real employee data.

## Portfolio discussion
Explain authentication vs authorization, why passwords are hashed, why account lockouts matter, why logs help incident response, and what controls would be required before production deployment.
## Project Screenshots

### Login Page
Secure login interface for employee and administrator authentication.

![Login Page](screenshots/login.png)

### Administrator Dashboard
Administrators can create employee accounts, assign roles, and enable or disable user access.

![Administrator Dashboard](screenshots/admin-dashboard.png)

### Employee Dashboard
Employees have restricted access based on their assigned role, demonstrating role-based access control (RBAC).

![Employee Dashboard](screenshots/employee-dashboard.png)

### Security Audit Log
Records successful logins, failed login attempts, account lockouts, and logout events for security monitoring.

![Security Audit Log](screenshots/audit-log.png)
