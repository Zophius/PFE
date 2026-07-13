#!/usr/bin/env python3
import socket
import struct
import os
import uuid

PCAP_PORT = 9998
PCAP_DIR = "pcaps"

if not os.path.exists(PCAP_DIR):
    os.makedirs(PCAP_DIR)

def pcap_receiver():
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(('0.0.0.0', PCAP_PORT))
    server.listen(1)
    print(f"[*] Listening for PCAP streams on port {PCAP_PORT}...")

    while True:
        try:
            client, addr = server.accept()
            print(f"[+] PCAP connection established from {addr}")
            process_stream(client)
        except Exception as e:
            print(f"[!] Receiver error: {e}")

def process_stream(client):
    global_header = b""
    with client:
        while len(global_header) < 24:
            chunk = client.recv(24 - len(global_header))
            if not chunk: return
            global_header += chunk
            
        pcap_buffer = bytearray(global_header)
        packet_count = 0
        
        magic = global_header[:4]
        valid_magics = (b'\xa1\xb2\xc3\xd4', b'\xd4\xc3\xb2\xa1', b'\xa1\xb2\x3c\x4d', b'\x4d\x3c\xb2\xa1')
        if magic not in valid_magics:
            print(f"[!] SECURITY WARNING: Invalid PCAP MAGIC {magic} received. Likely a rogue scanner or traffic")
            return
        
        if magic in (b'\xa1\xb2\xc3\xd4', b'\xa1\xb2\x3c\x4d'):
            endian = '>'
        else:
            endian = '<'
            
        while True:
            pkt_header = b""
            while len(pkt_header) < 16:
                chunk = client.recv(16 - len(pkt_header))
                if not chunk:
                    if len(pcap_buffer) > 24:
                        save_buffer(pcap_buffer)
                    return
                pkt_header += chunk
                
            pcap_buffer.extend(pkt_header)
            
            try:
                incl_len = struct.unpack(endian + 'I', pkt_header[8:12])[0]
            except:
                break
                
            pkt_data = b""
            while len(pkt_data) < incl_len:
                chunk = client.recv(incl_len - len(pkt_data))
                if not chunk: return
                pkt_data += chunk
                
            pcap_buffer.extend(pkt_data)
            packet_count += 1
            
            # Flush every 1k packets For quick test
            if packet_count >= 1000:
                save_buffer(pcap_buffer)
                pcap_buffer = bytearray(global_header)
                packet_count = 0

def save_buffer(buffer):
    if len(buffer) <= 24:
        return
    temp_name = os.path.join(PCAP_DIR, f"stream_{uuid.uuid4().hex[:8]}.pcap")
    try:
        with open(temp_name, 'wb') as f:
            f.write(buffer)
            f.flush()
            os.fsync(f.fileno())
        print(f"[*] Saved PCAP chunk: {temp_name} ({len(buffer)} bytes)")
    except Exception as e:
        print(f"[!] Failed to save PCAP chunk: {e}")

if __name__ == '__main__':
    pcap_receiver()
