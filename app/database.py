import os # import the build-in os module to read environment variables
import sqlite3 # import sqlite3 library to interact with the local SQlite database.
from pathlib import Path # import lathlib to create parent directories 

# read the database file location from the environment, defaulting 
DB_PATH = os.getenv("DATABASE_PATH", "data/csc510triage.db")


# define a function that opens and configures a connection to the SQLite database.
def get_db() -> sqlite3.Connection:
    # ensure the parent folder exists on disk before opening the database file.
    Path(DB_PATH).parent.mkdir(parents=True, exist_ok=True)

    # open a connection to the SQLite file
    connect = sqlite3.connect(DB_PATH, check_same_thread=False)

    # configure sqLite to return rows as dictionary-like objects accessible by column name.
    connect.row_factory = sqlite3.Row

    # explicitly enable foreign-key enforcement 
    connect.execute("PRAGMA foreign_keys = ON;")

    # return the active configured database connection to the caller.
    return connect


# define a startup initialization function to create the required database tables 
def init_db() -> None:
    # acquire a new database connection.
    conn = get_db()
    # open a transaction context manager so table creation.
    with conn:
        # execute sql to create the 'users' table.
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL CHECK(role IN ('admin', 'user')),
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );
            """
        )
        # execute sql to create the triage_reports table linked to 'users(id)' via owner_id.
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS triage_reports (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                owner_id INTEGER NOT NULL,
                title TEXT NOT NULL,
                source_logs TEXT NOT NULL,
                triage_output TEXT NOT NULL,
                model_name TEXT NOT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (owner_id) REFERENCES users(id) ON DELETE CASCADE
            );
            """
        )
    # close the database connection 
    conn.close()