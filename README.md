# CareerCanvas

CareerCanvas is a Flask web app for building professional resumes and public portfolio pages. Users register with email verification, enter personal, education, experience, skill, project, and certification details, choose a template, export a PDF, share a read-only public link, and restore earlier versions.

## Features

- Registration with a 6-digit email code (3-minute expiry, 5 attempts, limited resends)
- Login, logout, password change, and password reset by email link (30 minutes)
- Personal details, education, experience, skills, projects, and certifications
- Edit or delete entries
- Three templates: Classic, Modern, Minimal
- PDF download with all sections
- Public portfolio link with the phone number hidden by default
- Version history: the latest 20 versions are kept, and any can be restored

## Requirements

- Python 3.11 or newer
- A Gmail account with 2-Step Verification, for sending emails

## Setup

1. Get the code and enter the folder:
   ```bash
   git clone https://github.com/Ramshiv2798/CareerCanvas-flask.git
   cd CareerCanvas-flask
   ```
2. Create and activate a virtual environment:
   ```bash
   python -m venv venv
   venv\Scripts\activate
   ```
   On macOS or Linux, use `source venv/bin/activate`.
3. Install the packages:
   ```bash
   pip install -r requirements.txt
   ```
4. Copy `.env.example` to `.env` and fill it in:
   ```
   SECRET_KEY=at-least-32-random-characters
   DB_NAME=resume
   FROM_EMAIL=your_sender@gmail.com
   EMAIL_APP_PASSWORD=your_16_character_app_password
   EMAIL_DEV_MODE=0
   APP_ENV=development
   SESSION_COOKIE_SECURE=0
   ```
   Generate a key with:
   ```bash
   python -c "import secrets; print(secrets.token_hex(32))"
   ```
5. Run the app:
   ```bash
   python app.py
   ```
   Open http://127.0.0.1:5000.

### Gmail App Password

1. Turn on 2-Step Verification for the Gmail account.
2. Create a new App Password at https://myaccount.google.com/apppasswords.
3. Paste it into `EMAIL_APP_PASSWORD` in `.env` with no spaces.
4. Restart the app after changing `.env`.

Never share the App Password, and never paste it into chats or logs. If one was exposed, revoke it and create a new one.

### Testing email

Set `EMAIL_DEV_MODE=0` and check both emails:

1. Register a new account. The 6-digit code should arrive in your inbox (check spam).
2. Go to Forgot password, enter the email, and check that the reset link arrives.

The app does not print codes or reset links to the terminal.

## Using the app

**Choose a template:** On the Edit Resume page, pick Classic, Modern, or Minimal from the Template list, then click Save details.

**Add and edit entries:** Use the add form under each section. In Education and Projects, click Edit to change a single entry without deleting it. Click Delete to remove an entry.

**Download a PDF:** On the View Resume page, click Download PDF. The PDF uses the selected template.

**Share a portfolio:** On the View Resume page, in the Public portfolio box:

1. Click Preview what visitors will see. This shows exactly what a visitor can view.
2. Tick "Show my phone number" only if you want the phone number public.
3. Click Create public link. Copy the link and share it.

Visitors see your name, headline, location, summary, and all sections. Your email is never shown. Turning the link off with Turn off public link makes the old link stop working immediately. Creating a new link later gives a new address.

**Restore a version:** Open Versions and click Restore next to a saved version. The current resume is saved as a new version first, so you can restore it again if needed. A restore either completes fully or leaves your resume unchanged.

## Project structure

```
CareerCanvas-flask/
├── app.py                 Routes and request handling
├── config.py              Email settings and message text
├── utils.py               Login check, email sending, reset tokens
├── pdf_export.py          PDF generation with templates
├── database/__init__.py   Schema, migrations, and queries
├── templates/             HTML pages
├── static/style.css       Styles
├── fonts/                 Optional Unicode fonts for PDF
├── .env.example
├── .gitignore
└── requirements.txt
```

### PDF fonts (optional)

For non-English characters, place `NotoSans-Regular.ttf` and `NotoSans-Bold.ttf` in `fonts/`. Without them, the PDF uses Arial on Windows or Helvetica, which cannot show some scripts.

## Routes

| Method | Path | Purpose | Login |
|---|---|---|---|
| GET | `/` | Home | No |
| GET, POST | `/register` | Start registration and send code | No |
| GET, POST | `/verify-otp` | Enter the code | No |
| POST | `/resend-otp` | Send a new code (limited) | No |
| GET, POST | `/login` | Log in | No |
| POST | `/logout` | Log out | Yes |
| GET, POST | `/forgot-password` | Request reset email | No |
| GET, POST | `/reset-password/<token>` | Set new password | No |
| GET, POST | `/password` | Change password | Yes |
| GET, POST | `/form` | Personal details and template | Yes |
| POST | `/builder/<section>/add` | Add an entry | Yes |
| POST | `/builder/<section>/<id>/update` | Edit an entry (Education, Projects) | Yes |
| POST | `/builder/<section>/<id>/delete` | Delete an entry | Yes |
| GET | `/resume` | View resume and sharing settings | Yes |
| GET | `/resume/preview` | Preview the public page | Yes |
| GET | `/resume/download` | Download PDF | Yes |
| POST | `/portfolio/share` | Turn sharing on or off, set phone visibility | Yes |
| GET | `/portfolio/<slug>` | Public portfolio | No |
| GET | `/versions` | Version history | Yes |
| POST | `/versions/<id>/restore` | Restore a version | Yes |

`<section>` is `education`, `experience`, `skills`, `projects`, or `certifications`. Edit is available for `education` and `projects`.

## Security

- Passwords are stored as salted hashes.
- Every form that changes data includes a CSRF token.
- Registration codes are stored in SQLite as keyed hashes, with an expiry, an attempt counter, and a resend limit of one code per minute and five per hour.
- Password reset links are signed, expire after 30 minutes, and stop working once the password changes.
- The forgot-password page gives the same response whether or not the email exists.
- Every query is filtered by the logged-in user's ID.
- The public link uses a random 128-bit token. The phone number is hidden unless the owner chooses to show it.
- Verification codes, passwords, and reset links are not written to the terminal or log files. Development emails are written to the `dev_mail/` folder, which is excluded from Git.

## Deployment

Run with a production server, not `python app.py`:

```bash
gunicorn app:app
```

Set `APP_ENV=production`, `SESSION_COOKIE_SECURE=1`, and `EMAIL_DEV_MODE=0`. Serve the site over HTTPS, and keep the SQLite file on persistent storage.

## Known limitations

- Old free-text education, skills, and experience are not migrated. Users re-enter them as entries.
- Edit is enabled only for Education and Projects.
- The PDF and web layouts share data and colours but are not identical.
- There are no automated tests yet.
- SQLite allows one writer at a time, so it suits small deployments. PostgreSQL is the next step for more traffic.

## Troubleshooting

| Problem | Fix |
|---|---|
| Email not received | Check `FROM_EMAIL`, the App Password, and spam. |
| `Set SECRET_KEY` error | Use a key of at least 32 characters. |
| "Your form expired" message | Reload the page and submit again. |
| Code limit reached | Wait an hour, or register again. |
| Styles outdated | Press Ctrl+F5. |
