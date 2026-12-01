# SafeMe API

Backend REST API for the **SafeMe** application built with PHP and MySQL (with local/JSON fallback support).

## Project Structure
- `index.php` — Main API entry point and routing
- `save_login.php` — Login / session handling endpoint
- `.htaccess` — Apache rewrite and request configuration
- `.gitignore` — Excludes sensitive configuration, local data, and logs

## Security & Ignored Files
Sensitive and runtime files are excluded via `.gitignore` and should not be committed:
- `db.php`
- `/data`
- `/users_data`
- `*.log`

## Local Setup (XAMPP)
1. Place the project inside `C:\xampp\htdocs\safeme_api`.
2. Start **Apache** and **MySQL** from the XAMPP Control Panel.
3. Configure `db.php` locally with your database credentials.
4.
