"""A PostgreSQL port that has no SSL: it answers every SSLRequest with 'N' (port 15434)."""
import socket
import threading


def one(conn):
    try:
        conn.recv(8)
        conn.sendall(b"N")
        conn.recv(1)  # the client gives up and closes
    except OSError:
        pass
    finally:
        conn.close()


srv = socket.socket()
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", 15434))
srv.listen(8)
while True:
    c, _ = srv.accept()
    threading.Thread(target=one, args=(c,), daemon=True).start()
