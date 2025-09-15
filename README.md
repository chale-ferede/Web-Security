## Web-Security-v1 (Django) — Setup, Usage, and SQLi Demo

### Prerequisites

- Python 3.10+ (tested with 3.11)
- Windows PowerShell or any shell (instructions include Windows-specific commands)

### Extract the project

1. **Unzip the file** to your desired location (e.g., Desktop)
2. **Navigate to the project folder:**

Windows (PowerShell):

```powershell
cd "C:\Users\<YOUR-USERNAME>\Desktop\Web-Security-v1"
```

macOS/Linux:

```bash
cd ~/Desktop/Web-Security-v1
```

### Create and activate a virtual environment

Windows (PowerShell):

```powershell
python -m venv venv
& ./venv/Scripts/Activate.ps1
```

macOS/Linux:

```bash
python3 -m venv venv
source venv/bin/activate
```

### Install dependencies

This project uses Django 4.2.x and standard Django dependencies. If you have a `requirements.txt`, install it directly:

```powershell
pip install -r requirements.txt
```

### Features

This project includes:

- **Time-based Login Attempt Reset**: Accounts automatically unlock after 30 minutes (configurable in `config.json`)
- **Password Change**: Now available from the main system screen (Add Customer page)
- **Password History**: Prevents reusing the last 3 passwords
- **Strong Password Policy**: Configurable via `config.json`
- **Account Lockout**: Protection against brute force attacks (3 failed attempts)

### Password policy

The `config.json` controls min length, required character classes, blocked passwords, password history, and login attempt reset timing.

### Apply migrations

```powershell
python manage.py migrate
```

Create an admin superuser (optional):

```powershell
python manage.py createsuperuser
```

### Run the development server

```powershell
python manage.py runserver
```

Open the app at `http://127.0.0.1:8000/`
