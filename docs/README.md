# Documentation

Welcome to the Lab 04 documentation.

## Running the Application
Use Docker Compose to run the full application stack easily:
```bash
docker-compose up -d --build
```
This will start 2 containers:
- `lab04_frontend` (Flask): Port 5001
- `lab04_backend` (FastAPI): Port 8001

## Default Credentials
The database seeds the following default accounts. Keep in mind that passwords are NOT securely hashed.

| User | Email | Password | Role |
|------|-------|----------|------|
| Admin | admin@vulnerable.lab | admin | Admin |
| Student | student@vulnerable.lab | student | User |
