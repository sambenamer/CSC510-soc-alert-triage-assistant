#!/usr/bin/env python3

#import getpass so the admin password can be typed in the terminal without echo
import getpass
#import sys to exit the script with clear status codes 
import sys
#import bcrypt to securely salt and hash the administrator's password before database storage.
import bcrypt
#import our database connection and schema initialization
from app.database import get_db, init_db

#define the main CLI bootstrap routine for administrator provisioning.
def main() -> None:

    #ensure the database file and tables exist before running any sql queries.
    init_db()

    #open a connection to the SQLite database.
    conn = get_db()

    #query the database to check if any account with role='admin' already exists.
    existing_admin = conn.execute(
        "SELECT id, username FROM users WHERE role = 'admin' LIMIT 1;"
    ).fetchone()

    #if an administrator account already exists, refuse to create another and exit cleanly.
    if existing_admin:
        #inform the operator which admin username is already registered.
        print(f"Admin account already exists ('{existing_admin['username']}'). Exiting.")
        #close the database connection before exiting.
        conn.close()
        #exit with status 0 because this is an expected idempotent check.
        sys.exit(0)

        #prompt the operator to enter the desired administrator username and strip outer whitespace.
    username = input("Enter admin username: ").strip()
    #reject empty usernames immediately.
    if not username:
        #print an error message explaining why setup cannot continue.
        print("Error: Username cannot be empty.")
        #close the database connection.
        conn.close()
        #exit with non-zero error code 1.
        sys.exit(1)

    #prompt securely for the administrator password without showing keystrokes.
    password = getpass.getpass("Enter admin password: ")
    #prompt a second time to confirm the password was typed accurately.
    confirm = getpass.getpass("Confirm admin password: ")

    #verify that the password is non-empty and both entries match identically.
    if not password or password != confirm:
        #report the password mismatch or empty input error.
        print("Error: Passwords do not match or are empty.")
        #close the database connection.
        conn.close()
        #exit with non-zero error code 1.
        sys.exit(1)

    #generate a cryptographic salt and hash the UTF-8 encoded password using bcrypt.
    password_hash = bcrypt.hashpw(
        password.encode("utf-8"), bcrypt.gensalt()
    ).decode("utf-8")

    #attempt to insert the newly created administrator record into the users table.
    try:
        #use a transaction block so the INSERT commits atomically.
        with conn:
            #insert the username, bcrypt password hash, and hardcoded 'admin' role.
            conn.execute(
                "INSERT INTO users (username, password_hash, role) VALUES (?, ?, 'admin');",
                (username, password_hash),
            )
        #confirm successful creation to the operator.
        print(f"Success: Admin user '{username}' created.")
    #catch any unexpected database constraint or I/O errors.
    except Exception as exc:
        #display the error message.
        print(f"Error creating admin user: {exc}")
        #exit with non-zero error code 1.
        sys.exit(1)
    #always close the database connection whether insertion succeeded or failed.
    finally:
        #release the SQLite file lock.
        conn.close()

#execute main() only when this file is run directly as a script from the command line.
if __name__ == "__main__":
    main()