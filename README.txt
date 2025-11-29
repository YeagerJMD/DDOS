DoS Detection & Mitigation Simulation: Setup Guide

This guide covers the complete installation and configuration required to run the Distributed Denial of Service (DoS) simulation across three machines:
1. Windows Host (Monitor/GUI)
2. Ubuntu Server VM (The Victim/Agent)
3. Kali Linux VM (The Attacker)

Part 1: Host Machine Prerequisites (Windows)
To run the GUI and Python scripts properly on your Windows machine, we will use Anaconda to manage the environment and Npcap to allow packet capturing.

    1. Install Anaconda
        - Download the Minicona GUI Installer for Windows from anaconda.com/download. You do not need to sign in simply scroll down and click the link titled “Windows 64-Bit Graphical Installer“.
        - Run the installer. Use the default settings but be sure to check the “Register Miniconda3 as my default Python 3.13” checkbox.
        - Once installed, open "Anaconda Prompt" from your Start Menu.

    2. Create the Python Environment
    In the Anaconda Prompt, run the following commands to create a clean environment for this project:
        - # Create an environment named 'dos_sim' running Python 3.9
        - conda create -n dos_sim python=3.9 -y

        - # Activate the environment
        - conda activate dos_sim

    3. Install Required Packages
    While inside the dos_sim environment, install the necessary libraries. We need scapy for packet handling and tk for the GUI.
        - # Install Scapy
        - pip install scapy

        - # Verify Tkinter is installed (Standard in Anaconda, but good to check)
        - python -m tkinter
        A small window should pop up. Close it to continue.

    4. Install Npcap (Critical for Windows Scapy)
    Scapy on Windows requires a driver to sniff packets.
        1. Download Npcap from npcap.com.
        2. Run the installer.
        3. IMPORTANT: During installation, check the box "Install Npcap in WinPcap API-compatible Mode". Scapy relies on this specific mode.


Part 2: VirtualBox Network Configuration
For this simulation to work, all three machines (Windows, Ubuntu, Kali) must be on the same network (like devices connected to the same Wi-Fi).

1. Configure Ubuntu VM Network
    1. Open VirtualBox and select your Ubuntu VM.
    2. Click Settings > Network.
    3. Change "Attached to" from NAT to Bridged Adapter.
    4. Name: Select your computer's active internet adapter (e.g., "Intel(R) Wi-Fi 6 AX201" or "Realtek PCIe GbE").
    5. Expand Advanced > Promiscuous Mode: Set to Allow All.
    6. Click OK.

2. Configure Kali VM Network
    1. Select your Kali VM.
    2. Click Settings > Network.
    3. Change "Attached to" from NAT to Bridged Adapter.
    4. Name: Select the same adapter you chose for Ubuntu.
    5. Promiscuous Mode: Allow All.
    6. Click OK.

3. Verify Connectivity
Start both VMs. On each machine (Windows, Ubuntu, Kali), open a terminal/command prompt and find the IP address:
    - Windows: ipconfig (Look for IPv4 Address of your Wi-Fi/Ethernet)
    - Ubuntu/Kali: ip a (Look for inet 192.168.x.x)

Test: From Kali, try to ping <Windows_IP> and ping <Ubuntu_IP>. If you get a reply, you are ready.


Part 3: Running the Simulation
Follow this exact order to ensure connections are established correctly.

Step 1: Start the Monitor (Windows Host)
    1. Navigate to the project folder and copy folder path
    2. Open Anaconda Prompt.
    3. Navigate to your folder: cd path\to\your\folder.
    4. Activate environment: conda activate dos_sim.
    5. Run the application: 
        - python main.py
    6. The GUI will open. It will say "Status: Waiting for Agent ...".

Step 2: Start the Agent (Ubuntu VM)
    1. Transfer agent.py to your Ubuntu VM (drag and drop, email, or copy-paste content).
    2. Open the Terminal in Ubuntu.
    3. Install Python Scapy:
        - sudo apt update
        - sudo apt install python3-scapy
    4. Run the apache server:
        - sudo systemctl start apache2
    To verify that apache is running. In the Windows Host machine open a browser and navigate to the IP address of the Ubuntu server. You should see “Apache2 Default Page”
    5. Run the Agent (replace <WINDOWS_IP> with your actual Windows IP):
        - # Syntax: sudo python3 agent.py <WINDOWS_IP> <PORT>
        - sudo python3 agent.py 192.168.1.5 5555
    6. Check Windows: The GUI Status should turn GREEN ("Connected to 192.168.x.x") and observe the traffic displayed on the graph.

Step 3: Launch the Attack (Kali VM)
    1. Transfer attacker.py to your Kali VM.
    2. Open the Terminal in Kali.
    3. Run the Attack targeting the Ubuntu IP (replace <UBUNTU_IP> with actual Ubuntu IP):
        - # Syntax: python3 attacker.py <TARGET_IP> <PORT> <DURATION>
        - python3 attacker.py 192.168.1.6 9999 60
    (Note: Use port 9999 or 80. Do NOT use port 5555).

Step 4: Mitigate
    1. Watch the Windows GUI. You will see the PPS Graph spike to 1000+.
    2. Click the "Enable Protection" checkbox on the Windows GUI.
    3. Watch the logs. You will see [REMOTE COMMAND] Sent: ENABLE.
    4. Watch the graph. The PPS should drop to nearly 0 as the Ubuntu Agent blocks the traffic.

Step 5: Close the connection
    1. In Ubuntu terminal press Ctrl + C 
        - This will stop the program. You will see this reflected in the GUI status should return to "Status: Waiting for Agent ...".
    2. Stop the Apache server by running:
        - sudo systemctl start apache2
    3. You may close all VMs.


Troubleshooting

1. "Waiting for Agent..." never changes to Connected.
    - Firewall: The Windows Firewall is likely blocking UDP Port 5555.
        1. Open "Windows Defender Firewall with Advanced Security".
        2. Create an Inbound Rule for UDP Port 5555.
        3. Allow the connection for Domain, Private, and Public.
    - IP Address: Ensure Ubuntu is sending to the correct Windows IP (check ipconfig again).

2. Graph doesn't drop when "Enable Protection" is clicked.
    - Ensure agent.py was run with sudo (required for iptables).

3. "Scapy not found" error.
    - Windows: pip install scapy inside your Conda environment.
    - Ubuntu: sudo apt install python3-scapy.