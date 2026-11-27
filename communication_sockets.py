import socket
from basic_logger import logger

logger = logger.getLogger(__name__)

# Receives messages.
class Server():

    """_summary_
    Receive messages over UDP/TCP socket connection.
    """

    def __init__(self, queue, my_addr, my_port, my_bc_port):

        self.q = queue

         # configure socket connection
        self.hostname = ""
        self.port = my_port
        self.bc_port = my_bc_port
        self.addr = my_addr
        self.server_sock = socket.socket(family=socket.AF_INET, type=socket.SOCK_STREAM, proto=0, fileno=None)
        self.server_sock.bind((self.hostname, self.port))
        self.server_sock.listen()
        logger.info(f"Listening on {self.hostname}:{self.port}")

    def listen(self):
        # waiting for TCP messages.
        while True:
            client_sock, addr = self.server_sock.accept()
        
            # TODO: if empty bytes object, other peer might have disconncted.
            data = client_sock.recv(32768)
            if (addr == self.addr): # ignore own host's messages
                continue
            else:
                if not data:
                    client_sock.close()
                
                # store data in queue to make data accessible by the PeerAgent class.
                self.q.put(data.decode())
                
            client_sock.close()

    # listen to intivation messages (UDP)
    def listen_for_broadcast(self):
        sock = socket.socket(family=socket.AF_INET, type=socket.SOCK_DGRAM)
        sock.bind(("", self.bc_port))
        while True:
            data, sender_addr = sock.recvfrom(1024)
            if (sender_addr[0] == self.addr): # [0] is IP-address
                continue # ignore own host for broadcast reception
            else:
                logger.info(f"Received broadcast from {sender_addr}: {data}")
                self.q.put(data.decode())

# Sends messages.
class Client():

    """_summary_
    Send messages over UDP/TCP socket connection.
    """

    def __init__(self, my_bc_ip, port, bc_port) -> None:
        self.my_bc_ip = my_bc_ip
        self.dest_port = port
        self.bc_port = bc_port

    # send TCP messages.
    def send(self, addr, message):

        client_sock = socket.socket(family=socket.AF_INET, type=socket.SOCK_STREAM, proto=0, fileno=None)
        
        try:
            client_sock.connect((addr, self.dest_port))
            client_sock.send(message.encode())
        except:
            logger.error("Conncetion lost, try again.") 
            # TODO: error handling logic.

        client_sock.close()

    # send intivation messages (UDP)
    def send_broadcast(self, message):
        sock = socket.socket(family=socket.AF_INET, type=socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        sock.sendto(message.encode(), (self.my_bc_ip, self.bc_port))
        sock.close()
