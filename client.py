"""
P2P Messenger - A secure peer-to-peer messaging client with end-to-end encryption.

This module provides a simple command-line interface for secure messaging using
RSA key exchange and AES-256-GCM encryption.
"""

import base64
import hashlib
import json
import threading
import time
from pathlib import Path
from secrets import token_bytes
from typing import Any

import requests
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


class CryptographyHelper:
    """Helper class for cryptographic operations using RSA and AES."""
    
    AES_KEY_SIZE = 32   # 256-bit AES key
    AES_NONCE_SIZE = 12 # 96-bit nonce for GCM

    def encode_b64(self, data: bytes) -> str:
        """Encode bytes to base64 string."""
        return base64.b64encode(data).decode()

    def decode_b64(self, data_b64: str) -> bytes:
        """Decode base64 string to bytes."""
        return base64.b64decode(data_b64)

    def rsa_generate_keys(self) -> tuple[str, str]:
        """
        Generate RSA key pair.
        
        Returns:
            tuple[str, str]: (private_key_b64, public_key_b64) in DER format
        """
        private_key = rsa.generate_private_key(
            public_exponent=65537, 
            key_size=2048
        )

        private_der = private_key.private_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )

        public_der = private_key.public_key().public_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )

        return self.encode_b64(private_der), self.encode_b64(public_der)

    def rsa_encrypt(self, message: str | bytes, public_key_b64: str) -> str:
        """
        Encrypt message with RSA public key.
        
        Args:
            message: Message to encrypt
            public_key_b64: Base64-encoded public key
            
        Returns:
            str: Base64-encoded ciphertext
        """
        if isinstance(message, str):
            message = message.encode('utf-8')
            
        public_key = serialization.load_der_public_key(
            self.decode_b64(public_key_b64)
        )
        
        ciphertext = public_key.encrypt(
            message,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None,
            ),
        )
        return self.encode_b64(ciphertext)

    def rsa_decrypt(self, ciphertext_b64: str, private_key_b64: str) -> str:
        """
        Decrypt RSA ciphertext.
        
        Args:
            ciphertext_b64: Base64-encoded ciphertext
            private_key_b64: Base64-encoded private key
            
        Returns:
            str: Decrypted message
        """
        private_key = serialization.load_der_private_key(
            self.decode_b64(private_key_b64), 
            password=None
        )
        
        plaintext = private_key.decrypt(
            self.decode_b64(ciphertext_b64),
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None,
            ),
        )
        return plaintext.decode()

    def rsa_sign(self, message: str, private_key_b64: str) -> str:
        """
        Sign message with RSA private key.
        
        Args:
            message: Message to sign
            private_key_b64: Base64-encoded private key
            
        Returns:
            str: Base64-encoded signature
        """
        private_key = serialization.load_der_private_key(
            self.decode_b64(private_key_b64), 
            password=None
        )
        
        signature = private_key.sign(
            message.encode('utf-8'),
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH,
            ),
            hashes.SHA256(),
        )
        return self.encode_b64(signature)

    def rsa_verify(self, signature_b64: str, message: str, public_key_b64: str) -> bool:
        """
        Verify RSA signature.
        
        Args:
            signature_b64: Base64-encoded signature
            message: Original message
            public_key_b64: Base64-encoded public key
            
        Returns:
            bool: True if signature is valid
        """
        try:
            public_key = serialization.load_der_public_key(
                self.decode_b64(public_key_b64)
            )
            
            public_key.verify(
                self.decode_b64(signature_b64),
                message.encode('utf-8'),
                padding.PSS(
                    mgf=padding.MGF1(hashes.SHA256()),
                    salt_length=padding.PSS.MAX_LENGTH,
                ),
                hashes.SHA256(),
            )
            return True
        except Exception as e:
            print(f'RSA verification failed: {e}')
            return False

    def aes_generate_key(self) -> bytes:
        """Generate a random 256-bit AES key."""
        return token_bytes(self.AES_KEY_SIZE)

    def aes_encrypt(self, text: str, key: bytes, aad: bytes | None = None) -> tuple[str, str]:
        """
        Encrypt text with AES-256-GCM.
        
        Args:
            text: Text to encrypt
            key: AES key (32 bytes)
            aad: Additional authenticated data (optional)
            
        Returns:
            tuple[str, str]: (nonce_b64, ciphertext_b64)
        """
        aesgcm = AESGCM(key)
        nonce = token_bytes(self.AES_NONCE_SIZE)
        ciphertext = aesgcm.encrypt(nonce, text.encode('utf-8'), aad)
        return self.encode_b64(nonce), self.encode_b64(ciphertext)

    def aes_decrypt(self, nonce_b64: str, ciphertext_b64: str, key: bytes, aad: bytes | None = None) -> str:
        """
        Decrypt AES-256-GCM ciphertext.
        
        Args:
            nonce_b64: Base64-encoded nonce
            ciphertext_b64: Base64-encoded ciphertext
            key: AES key (32 bytes)
            aad: Additional authenticated data (optional)
            
        Returns:
            str: Decrypted text
        """
        aesgcm = AESGCM(key)
        nonce = self.decode_b64(nonce_b64)
        ciphertext = self.decode_b64(ciphertext_b64)
        plaintext = aesgcm.decrypt(nonce, ciphertext, aad)
        return plaintext.decode('utf-8')


class SecureP2PMessenger(CryptographyHelper):
    """
    Secure P2P messaging client with end-to-end encryption.
    
    Features:
    - RSA key exchange for secure session establishment
    - AES-256-GCM encryption for message confidentiality
    - Persistent or incognito modes
    - Background message polling
    """
    
    HOST = 'http://127.0.0.1:5000'
    CONFIG_FILE = Path('config.json')

    def __init__(self, name: str, host: str | None = None, incognito: bool = True) -> None:
        """
        Initialize P2P messenger client.
        
        Args:
            name: Display name for this client
            incognito: If True, don't save keys to disk
        """
        self.name = name
        self.incognito = incognito
        self.config = self._load_or_create_config()
        self.receiver_hash: str | None = None
        self.user_keys: dict[str, dict[str, str]] = {}
        self.waiting_for_peer: bool = False

        if host:
            self.HOST = host
        
        # Register with server
        if not incognito and self.config.get('secret'):
            print(f'Using existing credentials for {name}')
        else:
            self._register_with_server()

    def _load_or_create_config(self) -> dict[str, Any]:
        """Load or create client configuration with keys."""
        if not self.incognito and self.CONFIG_FILE.exists():
            return json.loads(self.CONFIG_FILE.read_text())

        private_key, public_key = self.rsa_generate_keys()
        config = {
            'private_key': private_key, 
            'public_key': public_key, 
            'secret': None
        }
        
        if not self.incognito:
            self.CONFIG_FILE.write_text(json.dumps(config, indent=2))
            
        return config

    def _register_with_server(self) -> None:
        """Register client with the messaging server."""
        print('Registering with server...')
        
        # Get server challenge
        response = requests.get(self.HOST).json()
        
        # Sign challenge
        private_key = serialization.load_der_private_key(
            self.decode_b64(self.config['private_key']), 
            password=None
        )
        
        signature = private_key.sign(
            response['sha256'].encode(),
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()), 
                salt_length=padding.PSS.MAX_LENGTH
            ),
            hashes.SHA256(),
        )

        # Prepare registration payload
        timestamp = time.time()
        payload = {
            'name': self.name,
            'pub_key': self.config['public_key'],
            'nonce_signature': self.encode_b64(signature),
            'timestamp': timestamp
        }

        # Encrypt payload
        aes_key = self.aes_generate_key()
        payload_string = json.dumps(payload, separators=(',', ':'), sort_keys=True)
        
        payload_signature = private_key.sign(
            payload_string.encode('utf-8'),
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()), 
                salt_length=padding.PSS.MAX_LENGTH
            ),
            hashes.SHA256(),
        )

        iv, encrypted_payload = self.aes_encrypt(payload_string, aes_key)
        
        registration_data = {
            'key': self.rsa_encrypt(aes_key, response['pub_key']),
            'iv': self.rsa_encrypt(self.decode_b64(iv), response['pub_key']),
            'alg': 'AES-256-GCM',
            'timestamp': timestamp,
            'encrypted_payload': encrypted_payload,
            'payload_signature': self.encode_b64(payload_signature)
        }

        # Send registration
        response = requests.post(f'{self.HOST}/register', json=registration_data).json()
        
        self.config['secret'] = response['secret']
        if not self.incognito:
            self.CONFIG_FILE.write_text(json.dumps(self.config, indent=2))
            
        print(f'Registration successful!')
        print(f'Your ID: {response["your_pub_key_hash"]}')
        print(f'Secret: {response["secret"]}')

    def connect_to_user(self, receiver_hash: str) -> bool:
        """
        Initiate secure connection with another user.
        
        Args:
            receiver_hash: Target user's public key hash
            
        Returns:
            bool: True if connection successful
        """
        try:
            # Get receiver's public key
            user_response = requests.get(
                f'{self.HOST}/user/{receiver_hash}'
            ).json()
            
            if 'error' in user_response:
                print(f'User not found: {receiver_hash[:10]}...')
                return False

            # Generate and exchange AES key
            aes_key = self.encode_b64(self.aes_generate_key())
            encrypted_key = self.rsa_encrypt(aes_key, user_response['pub_key'])
            
            key_exchange_data = {
                'type': 'key_exchange',
                'public_key': self.config['public_key'],
                'key': encrypted_key,
                'signature': self.rsa_sign(aes_key, self.config['private_key']),
                'alg': 'AES-256-GCM',
            }

            # Store key for future communication
            self.user_keys[receiver_hash] = {
                'name': user_response['name'],
                'key': aes_key
            }

            # Send key exchange message
            response = requests.post(
                f'{self.HOST}/messages/{self.config["secret"]}',
                json={
                    'receiver_hash': receiver_hash,
                    'message': json.dumps(key_exchange_data)
                }
            )

            if response.status_code == 200:
                self.receiver_hash = receiver_hash
                print(f'Connected to {user_response["name"]} ({receiver_hash[:10]}...)')
                return True
            else:
                print(f'Failed to connect: {response.text}')
                return False
                
        except Exception as e:
            print(f'Connection error: {e}')
            return False

    def send_message(self, message: str) -> bool:
        """
        Send encrypted message to current receiver.
        
        Args:
            message: Message text to send
            
        Returns:
            bool: True if message sent successfully
        """
        if not self.receiver_hash:
            print('No active connection. Use /connect <user_hash> first.')
            return False

        try:
            key = self.decode_b64(self.user_keys[self.receiver_hash]['key'])
            iv, ciphertext = self.aes_encrypt(message, key)
            
            message_data = {
                'type': 'text',
                'message': ciphertext,
                'iv': iv
            }

            response = requests.post(
                f'{self.HOST}/messages/{self.config["secret"]}',
                json={
                    'receiver_hash': self.receiver_hash,
                    'message': json.dumps(message_data)
                }
            )
            
            return response.status_code == 200
            
        except Exception as e:
            print(f'Failed to send message: {e}')
            return False

    def _handle_key_exchange(self, message_data: dict[str, Any]) -> None:
        """Handle incoming key exchange request."""
        sender_hash = message_data['sender_hash']
        
        if not self.waiting_for_peer:
            print(f'Ignoring key exchange request from {sender_hash[:10]}...')
            return
        
        print(f'Key exchange request from {sender_hash[:10]}...')

        # Validate public key hash
        expected_hash = hashlib.sha256(
            message_data['public_key'].encode('utf-8')
        ).hexdigest()
        
        if sender_hash != expected_hash:
            print(f'Invalid public key hash from {sender_hash[:10]}...')
            return

        if message_data['alg'] != 'AES-256-GCM':
            print('Unsupported encryption algorithm')
            return

        # Decrypt and verify key
        try:
            decrypted_key = self.rsa_decrypt(
                message_data['key'], 
                self.config['private_key']
            )
            
            if not self.rsa_verify(
                message_data['signature'], 
                decrypted_key, 
                message_data['public_key']
            ):
                print('Invalid key signature')
                return

            # Get sender info
            user_response = requests.get(
                f'{self.HOST}/user/{sender_hash}'
            ).json()

            # Store key
            self.user_keys[sender_hash] = {
                'name': user_response['name'],
                'key': decrypted_key,
            }
            
            print(f'Key exchange completed with {user_response["name"]} ({sender_hash[:10]}...)')
            self.receiver_hash = sender_hash

            # Reset waiting flag
            self.waiting_for_peer = False

            # Send confirmation message
            self.send_message('Hello! Secure connection established.')
            
        except Exception as e:
            print(f'Key exchange failed: {e}')

    def check_messages(self) -> None:
        """Check for and process new messages from server."""
        try:
            response = requests.get(
                f'{self.HOST}/messages/{self.config["secret"]}'
            ).json()
            
            for msg in response.get('messages', []):
                sender_hash = msg['sender_hash']
                content = json.loads(msg['message'])
                content['sender_hash'] = sender_hash

                if content['type'] == 'key_exchange':
                    self._handle_key_exchange(content)

                elif  content['type'] == 'text' and sender_hash == 'SYSTEM':
                    print(f'(SYSTEM): {content["message"]}')
                    
                elif content['type'] == 'text' and sender_hash in self.user_keys:
                    key = self.decode_b64(self.user_keys[sender_hash]['key'])
                    decrypted_msg = self.aes_decrypt(
                        content['iv'], 
                        content['message'], 
                        key
                    )
                    sender_name = self.user_keys[sender_hash]['name']
                    print(f'{sender_name}({sender_hash[:10]}...): {decrypted_msg}\n>')
                        
                else:
                    print(f'Unknown message type or sender: {content.get("sender_hash", "unknown")}\n>')
                    
        except Exception as e:
            print(f'Error checking messages: {e}')

    def start_message_polling(self, interval: int = 1) -> None:
        """
        Start background thread to poll for messages.
        
        Args:
            interval: Polling interval in seconds
        """
        def poll():
            while True:
                self.check_messages()
                time.sleep(interval)

        thread = threading.Thread(target=poll, daemon=True)
        thread.start()
        print('Message polling started')


def main():
    """Main CLI interface for the P2P messenger."""
    print('=== P2P Secure Messenger ===')
    name = input('Enter your name: ').strip()
    
    if not name:
        print('Name cannot be empty')
        return

    # Initialize client
    client = SecureP2PMessenger(name, incognito=True)
    client.start_message_polling()

    print('\nWelcome to C2C Messenger!')
    print('Commands:')
    print('  /connect <user_hash> - Connect to a user')
    print('  /help - Show commands')
    print('  /quit - Exit')
    print('  /wait - Wait for incoming connections')
    print('  /disconnect - Disconnect from current user')
    print()

    # Main chat loop
    while True:
        try:
            user_input = input('').strip()
            
            if not user_input:
                continue

            # Handle commands
            if user_input.startswith('/'):
                parts = user_input.split(maxsplit=1)
                command = parts[0].lower()

                if command in ('/quit', '/exit'):
                    print('Goodbye!')
                    break

                elif command == '/help':
                    print('Available commands:')
                    print('  /connect <user_hash> - Connect to a user')
                    print('  /disconnect - Disconnect from current user')
                    print('  /help - Show this help')
                    print('  /quit - Exit messenger')
                    print('  /wait - Wait for incoming connections')

                elif command == '/connect':
                    if len(parts) < 2:
                        print('Usage: /connect <user_hash>')
                        continue
                    
                    user_hash = parts[1].strip()
                    client.connect_to_user(user_hash)

                elif command == '/disconnect':
                    client.user_keys.pop(client.receiver_hash, None)
                    print('Disconnected.')
                    client.receiver_hash = None
                    client.waiting_for_peer = False

                elif command == '/wait':
                    print('Waiting for incoming connections...')
                    client.waiting_for_peer = True
                    while client.receiver_hash is None:
                        time.sleep(1)
                    print(f'Connected to {client.user_keys[client.receiver_hash]["name"]}({client.receiver_hash[:10]})...')

                else:
                    print(f'Unknown command: {command}')
            else:
                # Send message
                if not client.send_message(user_input):
                    print('Failed to send message')
                    
        except KeyboardInterrupt:
            print('\nGoodbye!')
            break
        except Exception as e:
            print(f'Error: {e}')


if __name__ == '__main__':
    main()