# Student Lab Guide

Welcome to Lab 04! Today, you are stepping into the shoes of an Application Security Engineer. A new startup has provided you with early access to their application (a Flask/FastAPI/SQLite monorepo). You've been asked to perform a comprehensive security review.

## Objective

Identify, document, and categorize as many vulnerabilities as you can find across the application stack. Use the STRIDE threat model and the OWASP Top 10 to structure your findings.

## Where to Look

### 1. Data Storage & Privacy
Investigate how user and financial data is stored.
- Look at the database schema. Are things encrypted?
- How are passwords saved? Can they be easily cracked?

### 2. Transport & Authentication
Watch the network traffic between the frontend, the backend, and your browser.
- How do credentials travel?
- What kind of tokens are generated and how are they managed?
- Are endpoints protected against brute force?

### 3. Application Defenses (Input Validation)
Experiment with the input fields across the application (Login, Update Profile, About page).
- Can you inject SQL commands to bypass authentication or extract extra data?
- Can you execute arbitrary JavaScript in the browser?

### 4. Configuration & Logging
Review the application's configuration files and operational output.
- What can you see in the terminal output of the backend API?
- Are there any secrets or sensitive keys left in the code repository?

## Deliverables
Create a report outlining:
1. The Vulnerability Name
2. The Location (e.g., File, Endpoint, Line of Code)
3. The Impact (What can an attacker achieve?)
4. A Suggested Remediation strategy.

Good luck mapping the attack surface!
