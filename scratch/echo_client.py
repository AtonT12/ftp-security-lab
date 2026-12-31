import socket

HOST = "127.0.0.1"
PORT = 5000

# 1. Create socket
message1 = "Hello"
message2 = "World\r\n"
# 2. Connect to server
with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as client:
    client.connect((HOST, PORT))
    # 3. Send message
    client.sendall(message1.encode('utf-8'))
    client.sendall(message2.encode('utf-8'))

    # 4. Receive response
    response = client.recv(1024)
    # 5. Print response
    print(f"Received response: {response.decode('utf-8')}")

# 6. Close connection