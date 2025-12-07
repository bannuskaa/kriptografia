import socket
import json
import sys
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.backends import default_backend
import threading
import os
import time
from block_cipher import *

class Client:
    def __init__(self, client_id, keyserver_host='localhost', keyserver_port=8000):
        self.client_id = client_id
        self.port = int(client_id)
        self.keyserver_host = keyserver_host
        self.keyserver_port = keyserver_port
        
        self.peer_id = None
        self.peer_port = None
        self.private_key = None
        self.public_key = None
        self.peer_public_key = None
        self.my_secret = None
        self.peer_secret = None
        self.common_key = None
        
        self.supported_ciphers = [
            "Vigenere-CBC-16",
            "Vigenere-CFB-16",
            "DES-CBC-8",
        ]
        self.peer_supported_ciphers = []
        self.agreed_cipher = None
        self.agreed_algorithm = None
        self.agreed_mode = None
        self.agreed_block_size = None
        
        self.connected = False
        self.active_socket = None
        self.server_socket = None
        self.lock = threading.Lock()
        
        self.iv = None
        self.encrypt_func = None
        self.decrypt_func = None
        
        print(f"[Client {self.client_id}] Inicializálva")
        print(f"[Client {self.client_id}] Saját port: {self.port}")
    
    
    def log(self, message):
        print(f"[Client {self.client_id}] {message}")
    
    def send_data(self, sock, data):
        sock.sendall(len(data).to_bytes(4, 'big'))
        sock.sendall(data)
    
    def recv_data(self, sock):
        length = int.from_bytes(sock.recv(4), 'big')
        data = b''
        while len(data) < length:
            chunk = sock.recv(length - len(data))
            if not chunk:
                raise Exception("Kapcsolat megszakadt")
            data += chunk
        return data
    
    
    def generate_rsa_keys(self):
        self.log("RSA-2048 kulcspár generálása...")
        self.private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=2048,
            backend=default_backend()
        )
        self.public_key = self.private_key.public_key()
        self.log("RSA kulcspár generálva")
    
    def get_public_key_pem(self):
        pem = self.public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )
        return pem.decode('utf-8')
    
    def load_public_key_from_pem(self, pem_string):
        return serialization.load_pem_public_key(
            pem_string.encode('utf-8'),
            backend=default_backend()
        )
    
    
    def register_to_keyserver(self):
        self.log("Regisztráció a KeyServer-en...")
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.connect((self.keyserver_host, self.keyserver_port))
            
            request = {
                'action': 'REGISTER',
                'client_id': self.client_id,
                'public_key': self.get_public_key_pem()
            }
            
            sock.sendall(json.dumps(request).encode('utf-8'))
            response = json.loads(sock.recv(4096).decode('utf-8'))
            
            if response['status'] == 'OK':
                self.log("Sikeres regisztráció")
            sock.close()
            return True
        except Exception as e:
            self.log(f"Hiba: {e}")
            return False
    
    def query_peer_public_key(self, peer_id):
        self.log(f"Peer ({peer_id}) nyilvános kulcsának lekérdezése...")
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.connect((self.keyserver_host, self.keyserver_port))
            
            request = {
                'action': 'QUERY',
                'client_id': peer_id
            }
            
            sock.sendall(json.dumps(request).encode('utf-8'))
            response = json.loads(sock.recv(4096).decode('utf-8'))
            
            if response['status'] == 'OK':
                peer_public_key = self.load_public_key_from_pem(response['public_key'])
                self.log("Peer nyilvános kulcs lekérdezve")
                sock.close()
                return peer_public_key
            sock.close()
            return None
        except Exception as e:
            self.log(f"Hiba: {e}")
            return None
    
    
    def start_server(self):
        self.log(f"Szerver indítása a {self.port} porton...")
        
        server_thread = threading.Thread(target=self.run_server, daemon=True)
        server_thread.start()
        
        self.log("Szerver szál elindítva (háttérben fut)")
    
    def run_server(self):
        try:
            self.server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            self.server_socket.bind(('localhost', self.port))
            self.server_socket.listen(1)
            
            self.log(f"Várakozás bejövő kapcsolatra a {self.port} porton...")
            
            while True:
                conn, addr = self.server_socket.accept()
                self.log(f"Bejövő kapcsolat: {addr}")
                
                with self.lock:
                    if not self.connected:
                        self.connected = True
                        self.active_socket = conn
                        self.log("Kapcsolat elfogadva (bejövő)")
                        
                        protocol_thread = threading.Thread(
                            target=self.run_protocol, 
                            args=(conn,),
                            daemon=True
                        )
                        protocol_thread.start()
                    else:
                        self.log("Kapcsolat már létezik, ez elutasítva")
                        conn.close()
        except Exception as e:
            self.log(f"Szerver hiba: {e}")
    
    
    def connect_to_peer(self, peer_id):
        with self.lock:
            if self.connected:
                self.log("Már csatlakozva vagy! Használd először a 'disconnect' parancsot!")
                return False
        
        self.peer_id = peer_id
        self.peer_port = int(peer_id)
        
        self.log(f"Peer ({peer_id}) nyilvános kulcsának lekérdezése...")
        self.peer_public_key = self.query_peer_public_key(peer_id)
        
        if not self.peer_public_key:
            self.log(f"Nem sikerült lekérdezni a peer ({peer_id}) kulcsát!")
            return False
        
        self.log(f"Kapcsolódás a peer-hez (port {self.peer_port})...")
        
        for attempt in range(1, 6):
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.connect(('localhost', self.peer_port))
                
                self.log("Sikeres kapcsolódás!")
                
                with self.lock:
                    if not self.connected:
                        self.connected = True
                        self.active_socket = sock
                        self.log("Kapcsolat elfogadva (kimenő)")
                        
                        protocol_thread = threading.Thread(
                            target=self.run_protocol,
                            args=(sock,),
                            daemon=True
                        )
                        protocol_thread.start()
                        return True
                    else:
                        sock.close()
                        return False
            except Exception as e:
                if attempt < 5:
                    self.log(f"Kapcsolódási kísérlet {attempt}/5 sikertelen, újra...")
                    time.sleep(1)
                else:
                    self.log(f"Nem sikerült kapcsolódni: {e}")
                    return False
    
    
    def run_protocol(self, sock):
        try:
            self.log("=== PROTOKOLL KEZDŐDIK ===")
            
            self.send_hello(sock)
            self.receive_hello(sock)
            
            self.select_common_cipher()
            
            self.generate_random_secret()
            
            self.send_half_secret(sock)
            self.receive_half_secret(sock)
            
            self.generate_common_secret()
            
            self.init_block_cipher()
            
            self.log("=== PROTOKOLL KÉSZ ===")
            self.log("Kapcsolat kész! Használd a 'send <üzenet>' parancsot!")
            
            self.start_message_receiver()
            
        except Exception as e:
            self.log(f"Protokoll hiba: {e}")
            import traceback
            traceback.print_exc()
            self.disconnect()
    
    def send_hello(self, sock):
        self.log("sendHello() küldése...")
        hello_msg = {
            'client_id': self.client_id,
            'blockcipher_list': self.supported_ciphers
        }
        data = json.dumps(hello_msg).encode('utf-8')
        self.send_data(sock, data)
        self.log(f"sendHello() elküldve: {self.supported_ciphers}")
    
    def receive_hello(self, sock):
        self.log("Várakozás peer hello-ra...")
        data = self.recv_data(sock)
        hello_msg = json.loads(data.decode('utf-8'))
        
        incoming_peer_id = hello_msg['client_id']
        self.peer_supported_ciphers = hello_msg['blockcipher_list']
        
        self.log(f"Peer hello fogadva: ID={incoming_peer_id}, Ciphers={self.peer_supported_ciphers}")
        
        if not self.peer_id:
            self.peer_id = incoming_peer_id
            self.peer_port = int(incoming_peer_id)
            self.log(f"Peer azonosítva: {self.peer_id}")
            
            self.log(f"Peer ({self.peer_id}) nyilvános kulcsának lekérdezése...")
            self.peer_public_key = self.query_peer_public_key(self.peer_id)
            
            if not self.peer_public_key:
                raise Exception(f"Nem sikerült lekérdezni a peer ({self.peer_id}) kulcsát!")
    
    def select_common_cipher(self):
        self.log("Közös cipher kiválasztása...")
        for my_cipher in self.supported_ciphers:
            if my_cipher in self.peer_supported_ciphers:
                self.agreed_cipher = my_cipher
                break
        
        if not self.agreed_cipher:
            raise Exception("Nincs közös cipher!")
        
        parts = self.agreed_cipher.split('-')
        self.agreed_algorithm = parts[0]
        self.agreed_mode = parts[1]
        self.agreed_block_size = int(parts[2])
        
        self.log(f"Választott cipher: {self.agreed_cipher}")
    
    def generate_random_secret(self):
        self.my_secret = os.urandom(16)
        self.log(f"Véletlenszerű kulcs generálva: {self.my_secret.hex()[:32]}...")
    
    def send_half_secret(self, sock):
        self.log("sendHalfSecret() küldése...")
        ciphertext = self.peer_public_key.encrypt(
            self.my_secret,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None
            )
        )
        self.send_data(sock, ciphertext)
        self.log("sendHalfSecret() elküldve")
    
    def receive_half_secret(self, sock):
        self.log("Várakozás peer half secret-re...")
        ciphertext = self.recv_data(sock)
        self.peer_secret = self.private_key.decrypt(
            ciphertext,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None
            )
        )
        self.log(f"Peer half secret fogadva: {self.peer_secret.hex()[:32]}...")
    
    def generate_common_secret(self):
        self.log("Közös kulcs generálása...")
        common = bytearray()
        for i in range(16):
            common.append(self.my_secret[i] ^ self.peer_secret[i])
        self.common_key = bytes(common) + bytes(common)
        self.log(f"Közös kulcs: {self.common_key.hex()[:32]}...")
    
    def init_block_cipher(self):
        self.log("Block cipher inicializálása...")
        self.log(f"Algoritmus: {self.agreed_algorithm} {self.agreed_mode}")
        
        encrypt_functions = {
            "ECB": ecb_encrypt, "CBC": cbc_encrypt, "CFB": cfb_encrypt,
            "OFB": ofb_encrypt, "CTR": ctr_encrypt
        }
        
        decrypt_functions = {
            "ECB": ecb_decrypt, "CBC": cbc_decrypt, "CFB": cfb_decrypt,
            "OFB": ofb_encrypt, "CTR": ctr_encrypt
        }
        
        self.encrypt_func = encrypt_functions[self.agreed_mode]
        self.decrypt_func = decrypt_functions[self.agreed_mode]
        self.iv = os.urandom(self.agreed_block_size)
    
    
    def send_message(self, message):
        if not self.connected:
            self.log("Nincs kapcsolat! Használd először a 'connect' parancsot!")
            return False
        
        if not self.common_key:
            self.log("Kulcscsere még nem fejeződött be!")
            return False
        
        try:
            self.log(f"Üzenet küldése ({len(message)} kar)...")
            
            plaintext = message.encode('utf-8')
            padded_data = pad('SF', plaintext, self.agreed_block_size)
            
            vig_key = self.common_key[:16]
            des_key = self.common_key[:8]
            
            ciphertext = self.encrypt_func(
                padded_data, vig_key, des_key,
                self.agreed_block_size, self.agreed_algorithm, self.iv
            )
            
            self.send_data(self.active_socket, self.iv)
            self.send_data(self.active_socket, ciphertext)
            
            self.log(f"Üzenet elküldve! ({len(ciphertext)} byte titkosítva)")
            return True
            
        except Exception as e:
            self.log(f"Hiba üzenet küldése során: {e}")
            return False
    
    def start_message_receiver(self):
        if not self.common_key:
            self.log("HIBA: Nincs közös kulcs, nem lehet fogadó szálat indítani!")
            return
        
        self.log("Fogadó szál indítása...")
        receiver_thread = threading.Thread(target=self.receive_loop, daemon=True)
        receiver_thread.start()
    
    def start_receiver(self):
        receiver_thread = threading.Thread(target=self.receive_loop, daemon=True)
        receiver_thread.start()
    
    def receive_loop(self):
        while self.connected and self.common_key:
            try:
                if not self.active_socket:
                    break
                
                first_data = self.recv_data(self.active_socket)
                
                try:
                    possible_bye = json.loads(first_data.decode('utf-8'))
                    if possible_bye.get('msg') == 'BYE':
                        peer_id = possible_bye.get('from', 'ismeretlen')
                        self.log(f"Peer ({peer_id}) BYE üzenetet küldött")
                        print(f"\n[PEER DISCONNECTED]")
                        print(f"{self.client_id}> ", end='', flush=True)
                        with self.lock:
                            self.connected = False
                        break
                except (json.JSONDecodeError, UnicodeDecodeError):
                    pass
                
                iv = first_data
                ciphertext = self.recv_data(self.active_socket)
                
                vig_key = self.common_key[:16]
                des_key = self.common_key[:8]
                
                decrypted_padded = self.decrypt_func(
                    ciphertext, vig_key, des_key,
                    self.agreed_block_size, self.agreed_algorithm, iv
                )
                
                decrypted_data = unpad('SF', decrypted_padded, self.agreed_block_size)
                message = decrypted_data.decode('utf-8')
                
                print(f"\n[<<< PEER] {message}")
                print(f"{self.client_id}> ", end='', flush=True)
                
            except Exception as e:
                if self.connected:
                    self.log(f"Fogadási hiba: {e}")
                break
    
    def send_bye(self):
        if not self.active_socket:
            return
        
        try:
            self.log("sendBye() küldése...")
            bye_msg = json.dumps({'msg': 'BYE', 'from': self.client_id}).encode('utf-8')
            self.send_data(self.active_socket, bye_msg)
            self.log("sendBye() elküldve")
        except Exception as e:
            self.log(f"sendBye() hiba: {e}")
    
    def disconnect(self):
        self.log("Kapcsolat bontása...")
        
        if self.connected and self.common_key:
            self.send_bye()
        
        with self.lock:
            self.connected = False
            if self.active_socket:
                try:
                    self.active_socket.close()
                except:
                    pass
                self.active_socket = None
        self.log("Kapcsolat lezárva")

    def run_interactive(self):
        print("\n" + "="*60)
        print("PARANCSOK:")
        print("  connect <peer_id>  - Kapcsolódás megadott peer-hez")
        print("  send <üzenet>      - Titkosított üzenet küldése")
        print("  status             - Kapcsolat állapota")
        print("  disconnect         - Kapcsolat bontása")
        print("  exit               - Kilépés")
        print("="*60 + "\n")
        
        while True:
            try:
                cmd = input(f"{self.client_id}> ").strip()
                
                if not cmd:
                    continue
                
                if cmd.startswith("connect "):
                    peer_id = cmd[8:].strip()
                    if peer_id:
                        self.connect_to_peer(peer_id)
                    else:
                        print("Használat: connect <peer_id>")
                        print("Példa: connect 8002")
                
                elif cmd == "connect":
                    print("Használat: connect <peer_id>")
                    print("Példa: connect 8002")
                
                elif cmd.startswith("send "):
                    message = cmd[5:].strip()
                    if message:
                        self.send_message(message)
                    else:
                        print("Használat: send <üzenet>")
                
                elif cmd == "status":
                    if self.connected:
                        print(f"Kapcsolódva a peer-hez ({self.peer_id})")
                        if self.common_key:
                            print(f"Kulcscsere kész, algoritmus: {self.agreed_cipher}")
                        else:
                            print("Kulcscsere folyamatban...")
                    else:
                        print("Nincs kapcsolat")
                
                elif cmd == "disconnect":
                    self.disconnect()
                
                elif cmd == "exit":
                    self.log("Kilépés...")
                    self.disconnect()
                    break
                
                else:
                    print("Ismeretlen parancs!")
                    print("Elérhető parancsok: connect <peer_id>, send <üzenet>, status, disconnect, exit")
            
            except KeyboardInterrupt:
                print("\nKilépés...")
                self.disconnect()
                break
            except Exception as e:
                print(f"Hiba: {e}")


if __name__ == '__main__':
    if len(sys.argv) < 2:
        print("Használat: python client.py <my_id>")
        sys.exit(1)
    
    my_id = sys.argv[1]
    
    client = Client(my_id)
    
    client.generate_rsa_keys()
    
    if not client.register_to_keyserver():
        sys.exit(1)
    
    client.start_server()
    
    time.sleep(1)  
    client.run_interactive()