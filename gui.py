import tkinter as tk
from tkinter import ttk, scrolledtext, messagebox
import threading
import sys
import time
import queue
import socket
import json

"""
Main GUI Application for the DoS Remote Monitor
Inherits from tk.Tk to create the main window
"""
class DoSApp(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("DoS Detection Tool - REMOTE MONITOR")
        self.geometry("900x650")
        
        # Thread-safe queue for log messages (allows background threads to update UI)
        self.log_queue = queue.Queue()
        
        # --- Connection State Variables ---
        self.agent_ip = None           # IP address of the connected Ubuntu Agent
        self.agent_connected = False   # Flag to track connection status
        self.last_packet_time = 0      # Timestamp of the last received heartbeat/packet
        self.remote_pps_history = []   # Stores PPS data points for the graph
        self.remote_lock = threading.Lock() # Lock to prevent data race conditions between threads
        
        # Redirect standard output (print statements) to the GUI log area
        sys.stdout = self.LogRedirector(self.log_queue)
        
        # Initialize UI components
        self._setup_styles()
        self._create_widgets()
        
        # Start the UDP Listener server in a background thread immediately
        self._start_udp_server()
        
        # Start the periodic UI update loop
        self._update_loop()

    """Configures custom styles for the Tkinter widgets"""
    def _setup_styles(self):
        style = ttk.Style()
        style.theme_use('clam') 
        
        bg_color = "#f0f0f0"
        fg_color = "#000000"
        accent_color = "#007acc"
        darker_bg = "#e0e0e0"
        self.configure(bg=bg_color)
        
        # Configure standard elements
        style.configure("TFrame", background=bg_color)
        style.configure("TLabel", background=bg_color, foreground=fg_color, font=("Segoe UI", 10))
        style.configure("TLabelframe", background=bg_color, foreground=fg_color, bordercolor="#cccccc")
        style.configure("TLabelframe.Label", background=bg_color, foreground=accent_color, font=("Segoe UI", 10, "bold"))
        
        # Configure Button states
        style.configure("TButton", font=("Segoe UI", 10), background=darker_bg, foreground=fg_color, borderwidth=1)
        style.map("TButton", background=[("active", accent_color)], foreground=[("active", "white")])
        
        # Custom styles for headers and status
        style.configure("Header.TLabel", font=("Segoe UI", 14, "bold"), foreground=accent_color)
        style.configure("Status.TLabel", font=("Segoe UI", 10, "bold"), foreground="#666666")

    """Helper class to capture sys.stdout and send it to a thread-safe queue"""
    class LogRedirector:
        def __init__(self, queue):
            self.queue = queue
            self.terminal = sys.__stdout__
        def write(self, message):
            self.terminal.write(message) # Print to console
            self.queue.put(message)      # Send to GUI
        def flush(self):
            self.terminal.flush()

    """
    Starts a background thread to listen for UDP telemetry from the Agent
    Listens on Port 5555
    """
    def _start_udp_server(self):
        def udp_listener():
            HOST = '0.0.0.0' # Listen on all network interfaces
            PORT = 5555
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            try:
                sock.bind((HOST, PORT))
                print(f"[GUI] Listening for Agent telemetry on {HOST}:{PORT}")
                
                while True:
                    # Blocking call to receive data (buffer size 4096 bytes)
                    data, addr = sock.recvfrom(4096)
                    self.last_packet_time = time.time() # Update heartbeat timestamp
                    
                    # Detect new connections or IP changes
                    if not self.agent_connected or self.agent_ip != addr[0]:
                        self.agent_ip = addr[0]
                        self.agent_connected = True
                        
                    try:
                        # Attempt to decode JSON telemetry
                        decoded_data = data.decode('utf-8')
                        payload = json.loads(decoded_data)
                        
                        pps = payload.get("pps", 0)
                        alerts = payload.get("alerts", [])
                        
                        # Safely update history with lock
                        with self.remote_lock:
                            self.remote_pps_history.append(pps)
                            if len(self.remote_pps_history) > 60:
                                self.remote_pps_history.pop(0) # Keep rolling window of 60 seconds
                        
                        # Print any alerts received from Agent
                        for alert in alerts:
                            print(f"[REMOTE ALERT] {alert}")
                    
                    except UnicodeDecodeError:
                        # Catch raw binary data (e.g. if Attacker hits this port by mistake)
                        pass
                    except json.JSONDecodeError:
                        pass
                        
            except Exception as e:
                print(f"[ERROR] UDP Server failed: {e}")

        # Daemon thread ensures it closes when the main app closes
        t = threading.Thread(target=udp_listener, daemon=True)
        t.start()

    """Builds the GUI layout"""
    def _create_widgets(self):
        # Main Container
        main_frame = ttk.Frame(self, padding="20")
        main_frame.pack(fill=tk.BOTH, expand=True)
        
        # --- Header Section ---
        header_frame = ttk.Frame(main_frame)
        header_frame.pack(fill=tk.X, pady=(0, 10))
        
        ttk.Label(header_frame, text="Network Traffic Monitor", style="Header.TLabel").pack(side=tk.LEFT)
        
        # Status Label (Top Right)
        self.status_var = tk.StringVar(value="Status: Waiting for Agent...")
        self.lbl_status = ttk.Label(header_frame, textvariable=self.status_var, style="Status.TLabel")
        self.lbl_status.pack(side=tk.RIGHT, padx=10)
        
        # --- Control Panel Section ---
        control_frame = ttk.LabelFrame(main_frame, text="Remote Control", padding="10")
        control_frame.pack(fill=tk.X, pady=5)
        
        ttk.Label(control_frame, text="Mitigation:").pack(side=tk.LEFT, padx=5)
        
        # Mitigation Checkbox
        self.mitigation_active = tk.BooleanVar(value=False)
        self.cb_active = ttk.Checkbutton(control_frame, text="Enable Protection", variable=self.mitigation_active, 
                                        command=self.toggle_mitigation)
        self.cb_active.pack(side=tk.LEFT, padx=5)
        
        # Strategy Radio Buttons
        self.strategy_var = tk.StringVar(value="block")
        self.rb_block = ttk.Radiobutton(control_frame, text="Block IP", variable=self.strategy_var, 
                                       value="block", command=self.update_strategy)
        self.rb_block.pack(side=tk.LEFT, padx=5)
        
        self.rb_limit = ttk.Radiobutton(control_frame, text="Rate Limit", variable=self.strategy_var, 
                                       value="rate_limit", command=self.update_strategy)
        self.rb_limit.pack(side=tk.LEFT, padx=5)

        # Help Button
        self.btn_help = ttk.Button(control_frame, text="?", width=3, command=self.show_help)
        self.btn_help.pack(side=tk.RIGHT, padx=5)

        # --- Graph Section ---
        graph_frame = ttk.LabelFrame(main_frame, text="Real-Time Traffic (PPS)", padding="10")
        graph_frame.pack(fill=tk.BOTH, expand=True, pady=10)
        
        self.canvas = tk.Canvas(graph_frame, bg="white", height=250, highlightthickness=1, highlightbackground="#cccccc")
        self.canvas.pack(fill=tk.BOTH, expand=True)
        
        # --- Logs Section ---
        log_frame = ttk.LabelFrame(main_frame, text="System Logs", padding="10")
        log_frame.pack(fill=tk.BOTH, expand=True, pady=5)
        
        self.log_area = scrolledtext.ScrolledText(log_frame, height=8, state='disabled', 
                                                bg="white", fg="black", font=("Consolas", 9), borderwidth=1, relief="solid")
        self.log_area.pack(fill=tk.BOTH, expand=True)
        
        # Disable controls until a connection is established
        self.cb_active.config(state=tk.DISABLED)
        self.rb_block.config(state=tk.DISABLED)
        self.rb_limit.config(state=tk.DISABLED)

    """Displays help instructions"""
    def show_help(self):
        msg = (
            "DoS Tool Help\n\n"
            "1. Run 'sudo python3 agent.py <WIN_IP> 5555' on Ubuntu.\n"
            "2. Wait for Status to turn Green.\n"
            "3. Attack the Ubuntu VM from Kali by running 'python3 attacker.py <UBUNTU_IP> <PORT> <TIME_SEC>'.\n"
            "4. Use 'Enable Protection' here to block attackers."

            "\n\nDefinition of Key Terms\n\n"
            "PPS: Packets per second.\n"
            "PPB: Packets per byte.\n"
            "Blocking: Prevents the attack from reaching the server by blocking the IP adress.\n"
            "Rate Limiting: Reduces the rate at which packets are sent to the server."
        )
        messagebox.showinfo("Help", msg)

    """Checks for connection timeout (5s) and updates UI enable/disable state"""
    def update_ui_connection_state(self):
        current_time = time.time()
        
        # If no packet for 5 seconds, assume disconnected
        if self.agent_connected and (current_time - self.last_packet_time > 5):
            self.agent_connected = False
            self.agent_ip = None
            print("[GUI] Connection lost. Waiting for Agent...")
        
        # If connected to agent VM
        if self.agent_connected:
            self.status_var.set(f"Status: Connected to {self.agent_ip}")
            self.lbl_status.config(foreground="green")
            # Enable Controls
            self.cb_active.config(state=tk.NORMAL)
            self.rb_block.config(state=tk.NORMAL)
            self.rb_limit.config(state=tk.NORMAL)
        else:
            self.status_var.set("Status: Waiting for Agent Telemetry...")
            self.lbl_status.config(foreground="red")
            # Disable Controls
            self.cb_active.config(state=tk.DISABLED)
            self.rb_block.config(state=tk.DISABLED)
            self.rb_limit.config(state=tk.DISABLED)
            
            # Clear graph if disconnected
            with self.remote_lock:
                self.remote_pps_history.clear()

    """Sends ENABLE/DISABLE commands to the Agent via TCP to toggle a mitigation strategy"""
    def toggle_mitigation(self):
        active = self.mitigation_active.get()
        
        # Send Strategy first to ensure Agent is in correct mode
        strategy = self.strategy_var.get().upper()
        self.send_agent_command(f"STRATEGY:{strategy}")
        time.sleep(0.1) 
        
        # Send Activation Command
        cmd = "ENABLE" if active else "DISABLE"
        self.send_agent_command(cmd)

    """Sends the selected strategy to the Agent"""
    def update_strategy(self):
        strategy = self.strategy_var.get()
        self.send_agent_command(f"STRATEGY:{strategy.upper()}")

    """Establishes a temporary TCP connection to port 5556 on Agent to send a command"""
    def send_agent_command(self, cmd):
        if not self.agent_ip:
            print("[GUI] Error: No Agent connected.")
            return
            
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(2)
            # Connect to Agent's Control Server
            s.connect((self.agent_ip, 5556))
            s.send(cmd.encode('utf-8'))
            s.close()
            print(f"[REMOTE COMMAND] Sent to {self.agent_ip}: {cmd}")
        except ConnectionRefusedError:
            print(f"[ERROR] Connection Refused by {self.agent_ip}. Check Firewall on VM!")
        except Exception as e:
            print(f"[ERROR] Failed to send command to {self.agent_ip}: {e}")

    """Plots the PPS history graph on the Canvas"""
    def _draw_graph(self, data):
        self.canvas.delete("all")
        w = self.canvas.winfo_width()
        h = self.canvas.winfo_height()
        margin_left = 50 
        margin_bottom = 30
        graph_h = h - margin_bottom
        
        # Check if data to plot the graph is available
        if not data:
            self.canvas.create_text(w/2, h/2, text="Waiting for data...", fill="#999999")
            return
            
        current_pps = data[-1] if data else 0
        peak_val = max(data) if max(data) > 0 else 100
        max_val = peak_val * 1.2 # Add 20% headroom
        
        # --- Draw Grid Lines ---
        steps = [0, 0.25, 0.5, 0.75, 1.0]
        for step in steps:
            y_pos = graph_h - (step * (peak_val / max_val) * graph_h)
            val = peak_val * step
            self.canvas.create_line(margin_left, y_pos, w, y_pos, fill="#e0e0e0", dash=(2, 4))
            self.canvas.create_text(45, y_pos, text=f"{val:,.0f}", fill="#666666", anchor="e", font=("Segoe UI", 8))

        # --- Draw Data Line ---
        points = []
        step_x = (w - margin_left) / 60 
        
        for i, val in enumerate(data[-60:]):
            x = margin_left + (i * step_x)
            y = graph_h - (val / max_val * graph_h)
            points.append(x)
            points.append(y)
            
        if len(points) >= 4:
            self.canvas.create_line(points, fill="#007acc", width=2)
            # Fill area under curve
            points_poly = [points[0], graph_h] + points + [points[-2], graph_h]
            self.canvas.create_polygon(points_poly, fill="#e6f2ff", outline="")

        # Draw Current PPS Text
        self.canvas.create_text(w-15, 15, text=f"{current_pps:,.0f} PPS", fill="#007acc", anchor="ne", font=("Segoe UI", 16, "bold"))

    """Main periodic update loop (runs on Main UI Thread)"""
    def _update_loop(self):
        # Update status based on last packet time
        self.update_ui_connection_state()
        
        # Process any pending logs from threads
        while not self.log_queue.empty():
            msg = self.log_queue.get()
            self.log_area.config(state='normal')
            self.log_area.insert(tk.END, msg)
            self.log_area.see(tk.END)
            self.log_area.config(state='disabled')
            
        # Get latest data for graph
        with self.remote_lock:
            data = list(self.remote_pps_history)
                
        # Redraw graph
        self._draw_graph(data)
        
        # Schedule next update in 100ms
        self.after(100, self._update_loop)