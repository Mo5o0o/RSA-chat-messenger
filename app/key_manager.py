# key_manager.py
import os
from Crypto.PublicKey import RSA

class KeyManager:
    def __init__(self, base_directory):
        self.base_directory = base_directory

    def generate_keys(self, key_name, user_directory):
        """Generate RSA public and private keys and save them to a user's directory."""
        key = RSA.generate(2048)
        private_key = key.export_key()
        public_key = key.publickey().export_key()

        # Save keys to predefined directory
        private_key_path = os.path.join(user_directory, f"{key_name}_private.pem")
        public_key_path = os.path.join(user_directory, f"{key_name}_public.pem")

        with open(private_key_path, "wb") as priv_file:
            priv_file.write(private_key)

        with open(public_key_path, "wb") as pub_file:
            pub_file.write(public_key)
