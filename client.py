import socket
import os
import tkinter as tk
from tkinter import filedialog, messagebox, ttk
import tkinter.scrolledtext as scrolledtext
import threading
from cryptography.fernet import Fernet
from common import generate_key

CHUNK_SIZE = 4096
HEADER_SALT_SIZE = 16
HEADER_KEY_LEN = 4
HEADER_FILENAME_LEN = 4
HEADER_FILESIZE_LEN = 8


def client(host, port, file_path, password, progress_callback=None, log_callback=None):
    def log(message):
        if log_callback:
            log_callback(message)

    def progress(value):
        if progress_callback:
            progress_callback(value)

    try:
        if not host.strip():
            raise ValueError("Host cannot be empty")
        if not os.path.isfile(file_path):
            raise FileNotFoundError(file_path)

        log("Preparing file for transfer...")
        filename = os.path.basename(file_path)
        with open(file_path, 'rb') as file:
            data = file.read()

        salt, root_key = generate_key(password)
        root_fernet = Fernet(root_key)
        file_key = Fernet.generate_key()
        file_fernet = Fernet(file_key)

        log("Encrypting file data...")
        encrypted_data = file_fernet.encrypt(data)
        log("Encrypting file key with password-derived key...")
        encrypted_file_key = root_fernet.encrypt(file_key)

        client_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        client_socket.connect((host, port))
        log(f"Connected to {host}:{port}")

        client_socket.send(salt)
        client_socket.send(len(encrypted_file_key).to_bytes(HEADER_KEY_LEN, 'big'))
        client_socket.send(encrypted_file_key)

        filename_bytes = filename.encode()
        client_socket.send(len(filename_bytes).to_bytes(HEADER_FILENAME_LEN, 'big'))
        client_socket.send(filename_bytes)

        client_socket.send(len(encrypted_data).to_bytes(HEADER_FILESIZE_LEN, 'big'))

        total = len(encrypted_data)
        sent = 0
        progress(0)
        log("Sending encrypted file...")
        while sent < total:
            chunk = encrypted_data[sent:sent + CHUNK_SIZE]
            client_socket.sendall(chunk)
            sent += len(chunk)
            progress(int(sent * 100 / total))

        client_socket.close()
        progress(100)
        log("File transfer complete.")
        return f"File {filename} sent successfully."
    except Exception as e:
        error_message = f"{type(e).__name__}: {e}"
        log(f"Error: {error_message}")
        return f"Error: {error_message}"


class ClientGUI:
    def __init__(self, root):
        self.root = root
        self.root.title("Secure File Transfer Client")
        self.root.geometry("480x420")
        self.root.resizable(False, False)

        tk.Label(root, text="Host:").grid(row=0, column=0, padx=10, pady=8, sticky='w')
        self.host_entry = tk.Entry(root, width=30)
        self.host_entry.insert(0, "localhost")
        self.host_entry.grid(row=0, column=1, padx=10, pady=8, sticky='w')

        tk.Label(root, text="Port:").grid(row=1, column=0, padx=10, pady=8, sticky='w')
        self.port_entry = tk.Entry(root, width=30)
        self.port_entry.insert(0, "12345")
        self.port_entry.grid(row=1, column=1, padx=10, pady=8, sticky='w')

        tk.Label(root, text="Password:").grid(row=2, column=0, padx=10, pady=8, sticky='w')
        self.password_entry = tk.Entry(root, show="*", width=30)
        self.password_entry.grid(row=2, column=1, padx=10, pady=8, sticky='w')

        tk.Label(root, text="File:").grid(row=3, column=0, padx=10, pady=8, sticky='w')
        self.file_entry = tk.Entry(root, width=30)
        self.file_entry.grid(row=3, column=1, padx=10, pady=8, sticky='w')
        tk.Button(root, text="Browse", command=self.browse_file).grid(row=3, column=2, padx=10, pady=8)

        self.send_button = tk.Button(root, text="Send File", width=40, command=self.send_file)
        self.send_button.grid(row=4, column=0, columnspan=3, padx=10, pady=10)

        self.progress = ttk.Progressbar(root, maximum=100, length=440)
        self.progress.grid(row=5, column=0, columnspan=3, padx=10, pady=10)

        self.status_text = scrolledtext.ScrolledText(root, state='disabled', width=55, height=10)
        self.status_text.grid(row=6, column=0, columnspan=3, padx=10, pady=10)

        self.log("Ready to send files.")

    def browse_file(self):
        file_path = filedialog.askopenfilename()
        if file_path:
            self.file_entry.delete(0, tk.END)
            self.file_entry.insert(0, file_path)

    def log(self, message):
        self.status_text.config(state='normal')
        self.status_text.insert(tk.END, message + "\n")
        self.status_text.see(tk.END)
        self.status_text.config(state='disabled')

    def update_progress(self, value):
        self.progress['value'] = value

    def send_file(self):
        host = self.host_entry.get().strip()
        password = self.password_entry.get()
        file_path = self.file_entry.get().strip()

        try:
            port = int(self.port_entry.get())
        except ValueError:
            messagebox.showerror("Error", "Port must be a number.")
            return

        if not host or not password or not file_path:
            messagebox.showerror("Error", "Please enter host, password, and select a file.")
            return

        self.send_button.config(state=tk.DISABLED)
        self.progress['value'] = 0
        self.log("Starting transfer...")
        threading.Thread(target=self.perform_send, args=(host, port, file_path, password), daemon=True).start()

    def perform_send(self, host, port, file_path, password):
        result = client(host, port, file_path, password, progress_callback=self.update_progress, log_callback=self.log)
        self.root.after(0, lambda: self.show_result(result))

    def show_result(self, result):
        self.send_button.config(state=tk.NORMAL)
        if result.startswith("Error:"):
            messagebox.showerror("Error", result)
        else:
            messagebox.showinfo("Success", result)


if __name__ == "__main__":
    root = tk.Tk()
    gui = ClientGUI(root)
    root.mainloop()
