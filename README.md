# Secure File Transfer Application

This Python application allows secure file transfer between two systems using encryption. It uses the Fernet symmetric encryption from the cryptography library to encrypt files before transfer over a TCP socket.

## Features

- Symmetric encryption using Fernet (AES-based)
- Key derivation from password using PBKDF2
- Client-server architecture
- Transfer of any file type
- Graphical user interface for the client

## Requirements

- Python 3.6+
- cryptography library
- tkinter (usually included with Python)

## Installation

1. Clone or download the repository.
2. Install dependencies: `pip install cryptography`

## Usage

The application consists of separate server and client components. Both systems must use the same password for encryption/decryption.

### Server (Command Line)

Run the server on the receiving system:

```bash
python server.py --password YOUR_PASSWORD [--host HOST] [--port PORT]
```

- `--host`: Host to bind to (default: localhost)
- `--port`: Port to listen on (default: 12345)
- `--password`: Shared password for encryption

The server is persistent and will continue accepting transfers until you stop it with Ctrl+C. Received files are saved to the `received/` folder.

### Client (GUI)

Run the client on the sending system:

```bash
python client.py
```

The GUI allows you to:
- Enter host, port, and password
- Browse and select the file to send
- Send the file securely
- Track transfer status and progress

## Example

1. On the receiving system:
   ```bash
   python server.py --password mysecret
   ```

2. On the sending system:
   ```bash
   python client.py
   ```
   Then use the GUI to enter the details and send the file.

The file will be encrypted, sent over the network, received, decrypted, and saved with the same filename on the server.

## Security Notes

- The password must be shared securely between parties beforehand.
- The connection itself is not encrypted (no TLS), only the file data is encrypted.
- For production use, consider additional security measures like TLS for the socket connection.