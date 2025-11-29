import os
import random
import sys
import time
import socket
import json
import threading
import subprocess
import platform
from collections import defaultdict

# Ensure script is run as root for raw socket access (sniffing) and iptables usage
if platform.system() == "Linux" and os.geteuid() != 0:
    print("\n[CRITICAL ERROR] This agent requires ROOT privileges.")
    print("Please run with: sudo python3 agent.py <IP> <PORT>\n")
    sys.exit(1)

# Check for Scapy library to sniff packets at the network interface level
try:
    from scapy.all import sniff, IP
except ImportError:
    print("Error: Scapy not found. Please install it: sudo apt install python3-scapy")
    sys.exit(1)

class Agent:
    def __init__(self, gui_ip, gui_port, threshold_pps=100):
        # Configuration for where to send data (Windows GUI IP and Port)
        self.gui_ip = gui_ip
        self.gui_port = gui_port
        self.threshold_pps = threshold_pps
        
        # State tracking dictionaries and sets
        self.packet_counts = defaultdict(int) # Stores packet count per IP address
        self.blocked_ips = set()              # Local cache of blocked IPs to avoid re-blocking
        self.lock = threading.Lock()          # Thread safety lock for accessing packet_counts
        self.start_time = time.time()
        
        # Mitigation settings 
        self.mitigation_active = False
        self.strategy = "BLOCK" 
        
        # Create UDP Socket for sending lightweight telemetry updates to Windows
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)

    """
    Callback function triggered by Scapy for every captured packet.
    """
    def process_packet(self, packet):
        if IP in packet:
            src_ip = packet[IP].src

            # Return and not count packets towards PPS if IP is fully blocked
            if self.mitigation_active:
                if self.strategy == "BLOCK" and (src_ip in self.blocked_ips):
                    return 

                # Drop 50% of packets
                elif self.strategy == "RATE_LIMIT" and (src_ip in self.blocked_ips):
                    if random.random() < 0.5:
                        return


            # Thread-safe increment of packet count for this source IP
            with self.lock:
                self.packet_counts[src_ip] += 1

    """
    Executes the Block mitigation strategy
    """
    def mitigate(self, ip):
        if not self.mitigation_active:
            return

        # Avoid blocking the same IP twice (redundant system calls)
        if ip in self.blocked_ips:
            return
            
        print(f"[MITIGATION] Blocking IP: {ip}")
        self.blocked_ips.add(ip)
        
        # Execute Linux system command to drop packets from this source
        if self.strategy == "BLOCK":
            try:
                # Appends a rule to the input chain to drop packets from source IP
                cmd = ["iptables", "-A", "INPUT", "-s", ip, "-j", "DROP"]
                subprocess.run(cmd, check=True)
                print(f"[SUCCESS] {ip} blocked via iptables.")
            except Exception as e:
                print(f"[ERROR] Failed to block {ip}: {e}")
        elif self.strategy == "RATE_LIMIT":
            print(f"[MITIGATION] Rate Limiting IP: {ip}")
            

    """
    Runs a TCP server on Port 5556 to receive commands from the GUI
    """
    def control_server(self):
        HOST = '0.0.0.0' # Listen on all interfaces
        PORT = 5556
        server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        
        try:
            server.bind((HOST, PORT))
            server.listen(5)
            print(f"Control Server listening on {HOST}:{PORT}")
            
            while True:
                # Accept connection from GUI
                client, addr = server.accept()
                data = client.recv(1024).decode('utf-8').strip()
                print(f"[CONTROL] Received: {data}")
                
                # Handle Commands
                if data == "ENABLE":
                    self.mitigation_active = True
                    print("Mitigation ENABLED")
                elif data == "DISABLE":
                    self.mitigation_active = False
                    print("Mitigation DISABLED")
                    # Clear internal cache and flush iptables to unblock everyone
                    self.blocked_ips.clear()
                    subprocess.run(["iptables", "-F"], check=False)
                elif data.startswith("STRATEGY:"):
                    self.strategy = data.split(":")[1]
                    print(f"Strategy set to {self.strategy}")
                    # Reset blocks when changing strategy to allow re-testing
                    self.blocked_ips.clear()
                    subprocess.run(["iptables", "-F"], check=False)
                
                client.close()
        except Exception as e:
            print(f"[ERROR] Control Server failed: {e}")

    """
    Calculates PPS every 1 second and sends JSON telemetry to Windows.
    """
    def monitor_loop(self):
        print(f"Agent started. Sending telemetry to {self.gui_ip}:{self.gui_port}")
        
        while True:
            time.sleep(1) # Wait 1 second
            current_time = time.time()
            elapsed = current_time - self.start_time
            
            # Process stats if at least 1 second has passed
            if elapsed >= 1:
                with self.lock:
                    total_pps = sum(self.packet_counts.values())
                    alerts = []
                    
                    # Analyze Traffic per IP to detect attackers
                    for ip, count in self.packet_counts.items():
                        pps = count / elapsed
                        if pps > self.threshold_pps:
                            alert_msg = f"High traffic from {ip}: {pps:.0f} PPS"
                            print(f"[ALERT] {alert_msg}")
                            alerts.append(alert_msg)
                            self.mitigate(ip) # Trigger mitigation if threshold crossed
                    
                    # Prepare JSON Payload for the GUI
                    payload = {
                        "pps": total_pps,
                        "alerts": alerts
                    }
                    
                    # Send UDP Packet
                    try:
                        data = json.dumps(payload).encode('utf-8')
                        self.sock.sendto(data, (self.gui_ip, self.gui_port))
                    except Exception as e:
                        print(f"[ERROR] Telemetry failed: {e}")

                    # Reset counters for the next second of monitoring
                    self.packet_counts.clear()
                    self.start_time = time.time()

    """
    Launches the Control Server and Monitor Loop in separate threads
    then starts the blocking Sniffer on the main thread
    """
    def start(self):
        # Thread 1: Listen for Windows commands (TCP 5556)
        control_thread = threading.Thread(target=self.control_server, daemon=True)
        control_thread.start()

        # Thread 2: Calculate stats and send UDP telemetry (UDP 5555)
        monitor_thread = threading.Thread(target=self.monitor_loop, daemon=True)
        monitor_thread.start()
        
        # Main Thread: Capture Packets using Scapy
        print("Sniffing traffic...")
        # store=False prevents Scapy from keeping packets in memory to avoid memory leaks
        sniff(prn=self.process_packet, store=False)

if __name__ == "__main__":
    # Argument Validation
    if len(sys.argv) != 3:
        print("Usage: sudo python3 agent.py <GUI_IP> <GUI_PORT>")
        sys.exit(1)
        
    gui_ip = sys.argv[1]
    gui_port = int(sys.argv[2])
    
    # Ensure script is run as root for raw socket access (sniffing) and iptables usage
    if platform.system() == "Linux" and os.geteuid() != 0:
        print("Error: Must run as root.")
        sys.exit(1)
        
    agent = Agent(gui_ip, gui_port)
    agent.start()