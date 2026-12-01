from getpass import getpass

from authentication import login_user, register_user
from config import settings
from database import initialize


def main():
    config = settings()
    initialize(config["DATABASE"])
    while True:
        choice = input("\n1. Register\n2. Sign in\n3. Exit\nChoice: ").strip()
        if choice == "3":
            return
        if choice == "1":
            name = input("Full name: ")
            username = input("Username: ").strip()
            password = getpass("Password: ")
            result = register_user(config, name, username, password, getpass("Confirm password: "))
        elif choice == "2":
            result = login_user(config, input("Username: ").strip(), getpass("Password: "))
        else:
            print("Choose 1, 2 or 3.")
            continue
        print(result.message)


if __name__ == "__main__":
    main()
