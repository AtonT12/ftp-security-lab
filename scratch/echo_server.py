import socket

HOST = "127.0.0.1"
PORT = 5000

# 1. Create socket
with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    # 2. Bind IP and Port
    server.bind((HOST, PORT))
    # 3. Listen
    server.listen()
    print(f"Server listening on {HOST}:{PORT}")

    # 4. Accept client connection
    while True:
        conn, addr = server.accept()
        # 5. Receive data and echo it back
        with conn:
            print(f"Connected by {addr}")
            data = conn.recv(1024)
            if data:
                print(f"Received data: {data.decode()}")
                conn.sendall(data)  # Echo back the received data
# 6. Close connection