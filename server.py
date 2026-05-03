import socket
import argparse
import os
from cryptography.fernet import Fernet
from common import generate_key

HEADER_SALT_SIZE = 16
HEADER_KEY_LEN = 4
HEADER_FILENAME_LEN = 4
HEADER_FILESIZE_LEN = 8

def recv_exact(conn, length):
    data = b''
    while len(data) < length:
        chunk = conn.recv(length - len(data))
        if not chunk:
            break
        data += chunk
    return data


def get_save_path(filename):
    save_dir = "received"
    os.makedirs(save_dir, exist_ok=True)
    return os.path.join(save_dir, filename)


def handle_client(conn, addr, password):
    print(f"Connected by {addr}")
    try:
        salt = recv_exact(conn, HEADER_SALT_SIZE)
        if len(salt) != HEADER_SALT_SIZE:
            raise ValueError("Incomplete salt header")

        key_len_bytes = recv_exact(conn, HEADER_KEY_LEN)
        if len(key_len_bytes) != HEADER_KEY_LEN:
            raise ValueError("Incomplete encrypted key length header")
        key_len = int.from_bytes(key_len_bytes, 'big')
        encrypted_file_key = recv_exact(conn, key_len)
        if len(encrypted_file_key) != key_len:
            raise ValueError("Incomplete encrypted file key")

        filename_len_bytes = recv_exact(conn, HEADER_FILENAME_LEN)
        if len(filename_len_bytes) != HEADER_FILENAME_LEN:
            raise ValueError("Incomplete filename length header")
        filename_len = int.from_bytes(filename_len_bytes, 'big')
        filename_bytes = recv_exact(conn, filename_len)
        if len(filename_bytes) != filename_len:
            raise ValueError("Incomplete filename data")
        filename = filename_bytes.decode()

        file_size_bytes = recv_exact(conn, HEADER_FILESIZE_LEN)
        if len(file_size_bytes) != HEADER_FILESIZE_LEN:
            raise ValueError("Incomplete file size header")
        file_size = int.from_bytes(file_size_bytes, 'big')
        if file_size <= 0:
            raise ValueError("Received invalid file size")

        encrypted_data = recv_exact(conn, file_size)
        if len(encrypted_data) != file_size:
            raise ValueError("Incomplete encrypted file data")

        _, root_key = generate_key(password, salt)
        root_fernet = Fernet(root_key)
        file_key = root_fernet.decrypt(encrypted_file_key)
        file_fernet = Fernet(file_key)
        data = file_fernet.decrypt(encrypted_data)

        save_path = get_save_path(filename)
        with open(save_path, 'wb') as file:
            file.write(data)
        print(f"File {filename} received and decrypted to {save_path}.")
    except Exception as e:
        print(f"Error: {type(e).__name__}: {e}")
    finally:
        conn.close()


def server(host, port, password):
    server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server_socket.bind((host, port))
    server_socket.listen(5)
    print(f"Server listening on {host}:{port}")
    print("Press Ctrl+C to stop the server.")
    try:
        while True:
            conn, addr = server_socket.accept()
            handle_client(conn, addr, password)
    except KeyboardInterrupt:
        print("\nServer stopped.")
    finally:
        server_socket.close()

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Secure File Transfer Server")
    parser.add_argument('--host', default='localhost')
    parser.add_argument('--port', type=int, default=12345)
    parser.add_argument('--password', required=True)
    args = parser.parse_args()
    server(args.host, args.port, args.password)