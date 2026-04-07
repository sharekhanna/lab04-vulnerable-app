import sqlite3
import settings
import os

def get_db_connection():
    """
    Establish a connection to the SQLite database.
    """
    conn = sqlite3.connect(settings.DB_FILE)
    conn.row_factory = sqlite3.Row # To access columns by name like DictCursor
    return conn

def init_db():
    """
    Initializes the SQLite database with tables and seed data if they do not exist.
    """
    # Create the db file if it doesn't exist
    if not os.path.exists(settings.DB_FILE):
        print("[DB INIT] Database file not found. Initializing...")
        conn = get_db_connection()
        try:
            with conn:
                conn.executescript('''
                    CREATE TABLE IF NOT EXISTS users (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        email TEXT NOT NULL UNIQUE,
                        password_hash TEXT NOT NULL, 
                        full_name TEXT,
                        address TEXT,
                        phone TEXT,
                        sin TEXT,       
                        cc_number TEXT, 
                        cc_cvv TEXT,     
                        is_admin BOOLEAN DEFAULT 0,
                        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                    );
                    
                    INSERT INTO users (email, password_hash, full_name, address, phone, sin, cc_number, cc_cvv, is_admin) VALUES
                    ('admin@vulnerable.lab', '21232f297a57a5a743894a0e4a801fc3', 'System Administrator', '123 Hack Way', '555-0000', '123-456-789', '4111222233334444', '123', 1),
                    ('student@vulnerable.lab', 'cd73502828457d15655bbd7a63fb0bc8', 'Alice Student', '456 Learn Ave', '555-1111', '987-654-321', '5111222233334444', '456', 0);
                ''')
            print("[DB INIT] Database initialized successfully.")
        except Exception as e:
            print(f"[DB INIT ERROR] Failed to initialize db: {e}")
        finally:
            conn.close()

def execute_query(query: str):
    """
    Executes a query and returns all results.
    VULNERABILITY: This function directly executes strings without parameterization.
    """
    connection = get_db_connection()
    try:
        cursor = connection.cursor()
        # VULNERABILITY: Executing raw query allows SQL Injection
        cursor.execute(query)
        result = cursor.fetchall()
        # Convert sqlite3.Row to dict for JSON serialization later down the line
        return [dict(row) for row in result]
    finally:
        connection.close()

def execute_insert(query: str):
    """
    Executes an insert/update query.
    """
    connection = get_db_connection()
    try:
        cursor = connection.cursor()
        # VULNERABILITY: Executing raw query allows SQL Injection
        cursor.executescript(query) if ';' in query else cursor.execute(query)
        connection.commit()
        return cursor.lastrowid
    finally:
        connection.close()
