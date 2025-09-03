import base64
import hashlib
from uuid import UUID, uuid4
import json
import time

from flask import Flask, jsonify, request
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# --- Server Key Generation ---
# Generate an RSA private key for the server.
private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
# Serialize and Base64-encode the private key.
PEM_PRIVATE_KEY = base64.b64encode(
    private_key.private_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption()
    )
).decode('utf-8')

# Derive the public key from the private key.
public_key = private_key.public_key()
# Serialize and Base64-encode the public key.
PEM_PUBLIC_KEY = base64.b64encode(
    public_key.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )
).decode('utf-8')

# Create a SHA256 hash of the public key for identification and verification.
SERVER_PUBLIC_KEY_SHA256 = hashlib.sha256(PEM_PUBLIC_KEY.encode('utf-8')).hexdigest()


# --- Application Setup ---
app = Flask(__name__)

# In-memory data storage (for demonstration purposes).
# TODO: Using global dicts as an in-memory DB is not thread-safe or scalable.
USER_INBOXES: dict[str, list[dict]] = {}  # Stores messages for each user, keyed by public key hash.
SECRET_TO_KEY_HASH: dict[UUID, str] = {}  # Maps session secrets to user public key hashes for auth.
USER: dict = {}                           # Stores user profiles, keyed by public key hash.
# Define how long a timestamp is considered valid (in seconds).
VALIDITY_WINDOW_SECONDS = 30


# --- Cryptography Key Loading ---
try:
    # Load the serialized keys into cryptography objects for use in the application.
    server_public_key = serialization.load_der_public_key(base64.b64decode(PEM_PUBLIC_KEY))
    server_private_key = serialization.load_der_private_key(
        base64.b64decode(PEM_PRIVATE_KEY),
        password=None
    )
except (ValueError, TypeError) as e:
    # Handle potential decoding or loading errors on startup.
    app.logger.error(f'Failed to load server keys: {e}')
    server_public_key = server_private_key = None


# --- API Endpoints ---

@app.route('/', methods=['GET'])
def get_pub_key():
    """Provides the server's public key and its SHA256 hash.
    
    Clients fetch this information to initiate secure communication.
    """
    return jsonify({
        'alg': 'RSA',
        'pub_key': PEM_PUBLIC_KEY,
        'sha256': SERVER_PUBLIC_KEY_SHA256
    }), 200


@app.route('/register', methods=['POST'])
def register():
    """Registers a new client and establishes a session.

    The client sends a payload encrypted with AES, and the AES key/IV are
    in turn encrypted with the server's public RSA key. The server decrypts
    the data, verifies the client's signatures to ensure authenticity and
    integrity, and then registers the user.
    
    Returns:
        A session secret and the client's public key hash upon success.
    """
    try:
        data = request.get_json(force=True)

        # Decrypt the AES key using the server's private RSA key.
        aes_key = server_private_key.decrypt(
            base64.b64decode(data['key']),
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None,
            ),
        )

        # Decrypt the AES initialization vector (IV).
        iv = server_private_key.decrypt(
            base64.b64decode(data['iv']),
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None,
            ),
        )

        # Decrypt the main payload using the AES key and IV.
        aesgcm = AESGCM(aes_key)
        decrypted_payload = aesgcm.decrypt(
            iv,
            base64.b64decode(data['encrypted_payload']),
            None
        )
        payload = json.loads(decrypted_payload.decode('utf-8'))

        # --- REPLAY ATTACK PREVENTION ---
        # check if the timestamp is within the valid window.
        current_server_time = time.time()
        client_timestamp = payload.get('timestamp')

        if client_timestamp is None:
            return jsonify({'error': 'Timestamp is missing'}), 400

        if client_timestamp > current_server_time or (current_server_time - client_timestamp) > VALIDITY_WINDOW_SECONDS:
            return jsonify({'error': 'Timestamp is outside the valid time window'}), 400

        # Load the client's public key from the decrypted payload.
        client_public_key = serialization.load_der_public_key(
            base64.b64decode(payload['pub_key'])
        )

        # Verify that the client signed the server's public key hash (nonce).
        # This proves the client is intentionally registering with this specific server.
        client_public_key.verify(
            base64.b64decode(payload['nonce_signature']),
            SERVER_PUBLIC_KEY_SHA256.encode(),
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH
            ),
            hashes.SHA256()
        )

        # Verify the signature of the entire payload to ensure its integrity.
        payload_string = json.dumps(payload, separators=(',', ':'), sort_keys=True)
        client_public_key.verify(
            base64.b64decode(data['payload_signature']),
            payload_string.encode('utf-8'),
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH
            ),
            hashes.SHA256()
        )

    except InvalidSignature:
        return jsonify({'error': 'Invalid signature'}), 401
    except Exception as e:
        app.logger.error(f'Registration error: {e}')
        return jsonify({'error': f'Invalid request: {str(e)}'}), 400

    # If all checks pass, register the user.
    pub_key_b64 = payload['pub_key']
    pub_key_hash = hashlib.sha256(pub_key_b64.encode('utf-8')).hexdigest()

    USER[pub_key_hash] = {
        'pub_key': pub_key_b64,
        'name': payload['name'],
        'pub_key_hash': pub_key_hash
    }

    # Invalidate any old secrets for this user.
    for secret, key_hash in list(SECRET_TO_KEY_HASH.items()):
        if key_hash == pub_key_hash:
            del SECRET_TO_KEY_HASH[secret]

    # Issue a new secret for the session.
    secret = uuid4()
    SECRET_TO_KEY_HASH[secret] = pub_key_hash

    # Create an inbox for the new user and add a welcome message.
    if pub_key_hash not in USER_INBOXES:
        USER_INBOXES[pub_key_hash] = [{
            'type': 'text',
            'sender_hash': 'SYSTEM',
            'message': json.dumps({
                'type': 'text',
                'message': f'Welcome, {payload["name"]}!',
            })
        }]

    return jsonify({'secret': secret, 'your_pub_key_hash': pub_key_hash}), 201

@app.route('/messages/<uuid:secret>', methods=['GET', 'POST'])
def handle_messages(secret: UUID):
    """Handles sending (POST) and receiving (GET) messages.

    Authentication is performed using the session secret provided in the URL.
    - GET: Retrieves and clears all messages from the user's inbox.
    - POST: Sends a message to another user's inbox.
    """
    # Authenticate the user by their secret.
    if secret not in SECRET_TO_KEY_HASH:
        return jsonify({'error': 'Invalid secret or session expired'}), 401

    sender_key_hash = SECRET_TO_KEY_HASH[secret]

    if request.method == 'POST':
        # --- Send a message ---
        data = request.get_json(force=True)
        if not data or 'receiver_hash' not in data or 'message' not in data:
            return jsonify({'error': 'Missing receiver_hash or message'}), 400

        receiver_hash = data['receiver_hash']
        if receiver_hash not in USER_INBOXES:
            return jsonify({'error': 'Receiver not found'}), 404
        
        # Add the message to the receiver's inbox.
        message = data['message']
        USER_INBOXES[receiver_hash].append({
            'sender_hash': sender_key_hash,
            'message': message
        })
        return jsonify({'status': f'Message sent to {receiver_hash[:10]}...'}), 200

    else:  # GET request
        # --- Retrieve messages ---
        user_inbox = USER_INBOXES.get(sender_key_hash, [])
        messages_to_send = user_inbox[:]  # Create a copy to send to the user.
        user_inbox.clear()                # Clear the original inbox after retrieval.

        return jsonify({'messages': messages_to_send}), 200


@app.route('/user/<pub_key_hash>', methods=['GET'])
def get_user(pub_key_hash: str):
    """Retrieves a user's public profile by their public key hash."""
    user_profile = USER.get(pub_key_hash)
    if not user_profile:
        return jsonify({'error': 'User not found'}), 404
    return jsonify(user_profile), 200


if __name__ == '__main__':
    # Run the Flask application.
    app.run(host='0.0.0.0', port=5000)
