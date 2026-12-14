# Pandas EDA Exam Portal — Gmail Login and One-Attempt Protection

## Student registration and login
- Students register with their full name, Gmail address ending in `@gmail.com`, and password.
- Each Gmail address can be registered only once (case-insensitive).
- Students log in using their Gmail address and password.
- Passwords are stored as secure password hashes.
- This validates Gmail address format, but does not verify ownership of the inbox. Add OTP or Google Sign-In if ownership verification is required.

## One-attempt security
- Each student account can have only one saved exam submission.
- A database-level unique index on student ID prevents duplicate submissions, including near-simultaneous submissions from different browsers/devices.
- After submission, the same Gmail account cannot start or submit the exam again.
- Logging out or using another browser does not reset the attempt.
- This version enforces one completed attempt per account. It does not reserve a timed active session before submission.

## Admin login
- Username: `admin`
- Password: `Admin@123`

Change `ADMIN_USERNAME` and `ADMIN_PASSWORD` in `app.py` before public deployment.

## Run locally
```bash
pip install -r requirements.txt
python app.py
```
Open `http://127.0.0.1:5000/` to register/login as a student.
Admin login: `http://127.0.0.1:5000/admin/login`

## Existing database migration
The application adds the Gmail and student ID columns automatically when it starts. Old username-only student accounts have no Gmail address; students should register new Gmail-based accounts. Existing submissions without student IDs remain in the admin records and are not assigned to a new Gmail account.

## Deployment security
Use a strong persistent `FLASK_SECRET_KEY`, HTTPS, secure cookies (`COOKIE_SECURE=1`), a persistent database, and a production WSGI server. Do not expose the sample admin credentials publicly. The application should not be run with Flask debug mode enabled.
