import getpass  # hides password characters in the terminal as the admin types
import sys      # provides process exit codes (0 for success, 1 for error)
import bcrypt   # hashes the admin password with a random salt before database storage
from .database import init_schema, q  # database table initializer and SQL helper


def hash_password(pw: str) -> str:
    """Hash a plaintext password using bcrypt with a newly generated salt."""
    # encode string to UTF-8 bytes, hash with bcrypt salt, and decode back to UTF-8 string for SQL storage
    return bcrypt.hashpw(pw.encode("utf-8"), bcrypt.gensalt()).decode("utf-8")


def create_admin() -> int:
    """Interactively create the single initial admin user if none exists yet."""
    init_schema()  # ensure database tables exist before querying

    # check whether any user with role='admin' already exists in the database
    if q("SELECT 1 FROM users WHERE role = 'admin' LIMIT 1", one=True):
        print("Admin account already exists. Exiting.")  # Inform operator
        return 0  # exit cleanly without modifying anything

    # prompt operator for the admin username and strip accidental leading/trailing spaces
    username = input("Enter admin username: ").strip()
    # prompt securely for the password without echoing keystrokes to the screen
    pw = getpass.getpass("Enter admin password (min 10 chars): ")

    # enforce basic minimum length rules for username and password
    if len(username) < 3 or len(pw) < 10:
        print("Error: Username must be at least 3 characters and password at least 10 characters.")
        return 1  # Exit with failure code

    # ask for password confirmation to prevent typos
    if pw != getpass.getpass("Confirm admin password: "):
        print("Error: Passwords do not match.")
        return 1  # Exit with failure code

    # insert the single admin user into PostgreSQL with role='admin'
    q(
        "INSERT INTO users (username, password_hash, role) VALUES (%s, %s, 'admin')",
        (username, hash_password(pw)),
    )
    print(f"Success: Admin user '{username}' created.")  # confirm account creation
    return 0  # exit with success code


if __name__ == "__main__":
    # run create_admin() 
    sys.exit(create_admin())