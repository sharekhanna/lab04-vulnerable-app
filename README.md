# Vulnerable Application Monorepo (Lab 04)

Welcome to the Lab 04 intentionally vulnerable web application. This application consists of a Flask frontend, a FastAPI backend, and an SQLite database.

⚠️ **WARNING**: This codebase is intentionally vulnerable and should **ONLY** be used for educational and security training purposes. Do not deploy this in a production environment or expose it to the internet.

## Quick Start

1. Ensure Docker and Docker Compose are installed.
2. Build and start the services:

```bash
docker-compose up -d --build
```

3. Access the application at: `http://localhost:5001` (Frontend UI)
4. The backend is available at: `http://localhost:8001`

## Documentation

Please check the `/docs` directory for more information:
- `README.md`: System architecture, startup instructions, and sample credentials.
- `SECURITY_NOTES.md`: Instructor guide to the deliberate vulnerabilities.
- `STUDENT_GUIDE.md`: Lab instructions for students.
