from Crypto.Cipher import PKCS1_OAEP
from Crypto.Signature import pkcs1_15
from Crypto.Hash import SHA256
from Crypto.PublicKey import RSA
import os

from paths import CHAT_DIR

_KEY_ROOT = os.fspath(CHAT_DIR)


class RSAAlgorithm:
    def __init__(self):
        pass

    def encrypt_message(self, full_message, sender_name, recipient_name, sign_message):
        """Encrypt the message using the recipient's public key and sign it if requested."""
        try:
            # Load the recipient's public key
            public_key_path = os.path.join(_KEY_ROOT, recipient_name, f"{recipient_name}_public.pem")
            if not os.path.exists(public_key_path):
                raise FileNotFoundError(f"Public key file not found for {recipient_name} at {public_key_path}")
            
            with open(public_key_path, 'rb') as pub_file:
                public_key = RSA.import_key(pub_file.read())

            # Encrypt the message
            cipher = PKCS1_OAEP.new(public_key)
            encrypted_message = cipher.encrypt(full_message.encode())

            signature = b""
            if sign_message:
                private_key_path = os.path.join(_KEY_ROOT, sender_name, f"{sender_name}_private.pem")
                if not os.path.exists(private_key_path):
                    raise FileNotFoundError(f"Private key file not found for {sender_name} at {private_key_path}")
                
                with open(private_key_path, 'rb') as priv_file:
                    private_key = RSA.import_key(priv_file.read())

                # Sign the message
                hash_obj = SHA256.new(full_message.encode())
                signer = pkcs1_15.new(private_key)
                signature = signer.sign(hash_obj)

            return encrypted_message, signature

        except FileNotFoundError as fnf_error:
            raise Exception(f"File error: {str(fnf_error)}")
        except ValueError as value_error:
            raise Exception(f"Value error: {str(value_error)}")
        except Exception as e:
            raise Exception(f"Encryption failed: {str(e)}")

    def decrypt_message(self, user_name, encrypted_message_path, sender_name, verify_signature):
        """Decrypt the message using the user's private key and verify the signature if available."""
        try:
            # Load the user's private key
            private_key_path = os.path.join(_KEY_ROOT, user_name, f"{user_name}_private.pem")
            if not os.path.exists(private_key_path):
                raise FileNotFoundError(f"Private key file not found for {user_name} at {private_key_path}")
            
            with open(private_key_path, 'rb') as priv_file:
                private_key = RSA.import_key(priv_file.read())

            # Read the encrypted message and signature from file
            if not os.path.exists(encrypted_message_path):
                raise FileNotFoundError(f"Encrypted message file not found at {encrypted_message_path}")

            with open(encrypted_message_path, "rb") as enc_file:
                sig_len = int.from_bytes(enc_file.read(4), 'big')  # Read signature length
                signature = enc_file.read(sig_len) if sig_len > 0 else b""
                encrypted_message = enc_file.read()

            # Decrypt the message (default OAEP hash is SHA1 on both encrypt and decrypt)
            cipher = PKCS1_OAEP.new(private_key)
            try:
                decrypted_message = cipher.decrypt(encrypted_message).decode()
            except ValueError as e:
                if "Incorrect decryption" in str(e):
                    raise ValueError(
                        "Incorrect decryption: use the recipient's private key (Your name = "
                        "Recipient when the message was encrypted), keep the file binary "
                        "(do not re-save in Notepad), or try the copy in outbox if inbox is stale."
                    ) from e
                raise

            # Verify signature if required
            if verify_signature:
                hash_obj = SHA256.new(decrypted_message.encode())
                public_key_path = os.path.join(_KEY_ROOT, sender_name, f"{sender_name}_public.pem")
                if not os.path.exists(public_key_path):
                    raise FileNotFoundError(f"Public key file not found for {sender_name} at {public_key_path}")
                
                with open(public_key_path, 'rb') as pub_file:
                    public_key = RSA.import_key(pub_file.read())

                try:
                    pkcs1_15.new(public_key).verify(hash_obj, signature)
                    return decrypted_message, True
                except (ValueError, TypeError):
                    return decrypted_message, False

            return decrypted_message, False

        except FileNotFoundError as fnf_error:
            raise Exception(f"File error: {str(fnf_error)}")
        except ValueError as value_error:
            raise Exception(f"Value error: {str(value_error)}")
        except Exception as e:
            raise Exception(f"Decryption failed: {str(e)}")
