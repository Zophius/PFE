#!/usr/bin/python2
# -*- coding: utf-8 -*-

import socket
import subprocess
import time
import threading

BLUE_IP = '192.168.56.103'
LOG_PORT = 9999
PCAP_PORT = 9998

LOG_FILES = [
    '/var/log/auth.log',
    '/var/log/apache2/access.log',
    '/var/log/apache2/error.log',
    '/var/log/vsftpd.log',
    '/var/log/syslog'
]

def connect_socket(port):
    while True:
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.connect((BLUE_IP, port))
            return sock
        except Exception, e:
            print "[!] Connection to port %s failed: %s, retrying in 5s" % (port, e)
            time.sleep(5)

def tail_logs(sock):
    cmd = ['tail', '-F'] + LOG_FILES
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, bufsize=1)
    while True:
        line = proc.stdout.readline()
        if not line:
            break
        try:
            sock.sendall(line)
        except socket.error:
            break
    try:
        proc.terminate()
    except:
        pass
    return False

def stream_pcap(sock):
    """Capture all traffic on eth0 and send raw packets over TCP."""
    cmd = ['tcpdump', '-i', 'eth0', '-w', '-', '-U', 'not port 9998 and not port 9999']
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, bufsize=0)
    while True:
        data = proc.stdout.read(4096)
        if not data:
            break
        try:
            sock.sendall(data)
        except socket.error:
            break
    try:
        proc.terminate()
    except:
        pass

def main():
    def log_thread():
        while True:
            sock = connect_socket(LOG_PORT)
            print "[*] Connected to Blue VM (logs) on port", LOG_PORT
            tail_logs(sock)
            sock.close()
            time.sleep(5)

    def pcap_thread():
        while True:
            sock = connect_socket(PCAP_PORT)
            print "[*] Connected to Blue VM (pcap) on port", PCAP_PORT
            stream_pcap(sock)
            sock.close()
            time.sleep(5)

    t1 = threading.Thread(target=log_thread)
    t2 = threading.Thread(target=pcap_thread)
    t1.daemon = True
    t2.daemon = True
    t1.start()
    t2.start()

    while True:
        time.sleep(60)

if __name__ == '__main__':
    main()
