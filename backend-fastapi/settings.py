# VULNERABILITY: Secrets hardcoded in a configuration file instead of using environment variables
DB_FILE = "lab04.db"

SECRET_KEY = "super_secret_lab04_key_that_should_not_be_here"
DEBUG = True # VULNERABILITY: Debug mode ON in production

# VULNERABILITY: External integration key included directly in source code
ABUSEIPDB_API_KEY = "4cf5c7349133089"
