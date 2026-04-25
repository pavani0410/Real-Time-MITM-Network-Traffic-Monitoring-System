# Real-Time MITM Network Traffic Monitoring System

## Overview
This project implements a real-time network traffic monitoring system using a Man-in-the-Middle (MITM) technique based on ARP spoofing. It demonstrates how vulnerabilities in the Address Resolution Protocol (ARP) can be exploited to intercept and analyze network traffic within a Local Area Network (LAN).

The system captures DNS queries and IP-level communication using packet sniffing and displays the results on a live web dashboard.

## Features
- ARP spoofing to simulate MITM attack
- Real-time packet capture using Scapy
- DNS and IP traffic analysis
- Asynchronous processing for improved performance
- Live dashboard using Flask and Server-Sent Events (SSE)
- Displays visited domains, active IP connections, and packet statistics

## How It Works

1. ARP Spoofing  
   Fake ARP replies are sent to both the victim and the router, associating the attacker's MAC address with their IP addresses and placing the attacker in the middle.

2. Packet Capture  
   Network packets are captured using Scapy and filtered to focus on traffic associated with the victim device.

3. Data Processing  
   DNS queries and IP connections are extracted, duplicates are removed, local traffic is filtered, and reverse DNS resolution is performed.

4. Backend Communication  
   Processed data is sent to a Flask server using HTTP POST requests.

5. Real-Time Visualization  
   The server streams updates to the frontend using Server-Sent Events, and the dashboard updates dynamically.

## Architecture

Victim Device → Attacker (MITM) → Router → Internet  
                       ↓  
               Packet Capture (Scapy)  
                       ↓  
               Data Processing  
                       ↓  
               Flask Backend (/update)  
                       ↓  
               SSE Streaming (/stream)  
                       ↓  
               Web Dashboard (index.html)

## Tech Stack
- Python
- Scapy
- Flask
- HTML, CSS, JavaScript
- Server-Sent Events (SSE)

## Installation

1. Clone the repository
git clone https://github.com/your-username/mitm-network-monitor.git  
cd mitm-network-monitor  

2. Install dependencies
pip install scapy flask requests  

## Usage

Step 1: Run the server  
python server.py  

Step 2: Run the sniffer (Administrator or sudo required)  
python arp_spoof_web.py  

Step 3: Open the dashboard  
http://localhost:5000  

## Sample Output
- DNS logs showing domains such as www.bing.com  
- IP logs showing external connections such as 142.250.x.x  
- Real-time statistics including packet count, domains, and connections  

## Limitations
- Cannot decrypt HTTPS traffic; only metadata is visible  
- Works only within the same network  
- May not function on secured networks with ARP protection  
- Background traffic may introduce noise  

## Learning Outcomes
- Understanding ARP protocol vulnerabilities  
- Practical implementation of MITM attacks  
- Packet-level network analysis using Scapy  
- Real-time data streaming using Flask and SSE  
- Network security and monitoring concepts  

## Disclaimer
This project is intended for educational purposes only.  
Do not use this tool on networks without proper authorization.

## Author
PAVANI R 

## License
This project is for academic and educational use only.
