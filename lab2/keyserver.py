import socket
import json
import threading
import sys

class KeyServer:
    def __init__(self, host='localhost', port=8000):
        self.host = host
        self.port = port
        self.clients = {}  
        self.lock = threading.Lock()
        
    def handle_client(self, conn, addr):
        try:
            data = conn.recv(4096).decode('utf-8')
            request = json.loads(data)
            
            print(f"Kérés érkezett {addr}-ről: {request['action']}")
            
            if request['action'] == 'REGISTER':
                client_id = request['client_id']
                public_key = request['public_key']
                
                with self.lock:
                    self.clients[client_id] = public_key
                    
                print(f"Kliens regisztrálva: {client_id}")
                
                response = {
                    'status': 'OK',
                    'message': f'Client {client_id} registered successfully'
                }
                
            elif request['action'] == 'QUERY':
                client_id = request['client_id']
                
                with self.lock:
                    if client_id in self.clients:
                        public_key = self.clients[client_id]
                        response = {
                            'status': 'OK',
                            'client_id': client_id,
                            'public_key': public_key
                        }
                        print(f"Kulcs lekérdezve: {client_id}")
                    else:
                        response = {
                            'status': 'ERROR',
                            'message': f'Client {client_id} not found'
                        }
                        print(f"Kliens nem található: {client_id}")
            else:
                response = {
                    'status': 'ERROR',
                    'message': 'Unknown action'
                }
            
            conn.sendall(json.dumps(response).encode('utf-8'))
            
        except Exception as e:
            print(f"Hiba a kérés kezelésekor: {e}")
            error_response = {
                'status': 'ERROR',
                'message': str(e)
            }
            conn.sendall(json.dumps(error_response).encode('utf-8'))
        finally:
            conn.close()
    
    def start(self):
        server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server_socket.bind((self.host, self.port))
        server_socket.listen(5)
        
        print(f"KeyServer indítva: {self.host}:{self.port}")
        print("Várakozás kliens kapcsolatokra...")
        
        try:
            while True:
                conn, addr = server_socket.accept()
                print(f"Új kapcsolat: {addr}")
                
                client_thread = threading.Thread(target=self.handle_client, args=(conn, addr))
                client_thread.daemon = True
                client_thread.start()
                
        except KeyboardInterrupt:
            print("KeyServer leállítása...")
            server_socket.close()
            sys.exit(0)

if __name__ == '__main__':
    keyserver = KeyServer(host='localhost', port=8000)
    keyserver.start()