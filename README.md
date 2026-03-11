Java Network Sentinel: 7-Day Packet Sniffer 🛡️📡

A high-performance, low-level network security tool built in Java. This project demonstrates the ability to bypass standard networking stacks to capture, decode, and analyze raw packets directly from the Network Interface Card (NIC).


🚀 Project Overview

This tool was built over a 7-day roadmap to explore the depths of network communication. It allows for real-time traffic monitoring, protocol dissection, and forensic logging.


📅 The 7-Day Roadmap Breakdown

Here is the step-by-step journey of how this sniffer was constructed:


Day 1: Environment & Bridge Layer

-Goal: Connect the JVM to the host OS network stack.

-Tasks: Installed Npcap/libpcap drivers and configured Maven with the Pcap4j library.

-Outcome: Created InterfaceFinder.java to programmatically list physical and virtual NICs.


Day 2: The Live Capture Handle

-Goal: Open a "Live Handle" (the faucet) for data.

-Tasks: Implemented openLive() with Promiscuous Mode enabled to see all traffic on the wire.

-Outcome: Successfully printed raw hexadecimal signatures of incoming packets.


Day 3: Data Link Layer (Layer 2)

-Goal: Identify hardware-to-hardware communication.

-Tasks: Parsed the Ethernet Header to extract 48-bit Source and Destination MAC addresses.

-Outcome: Identified the EtherType field to determine if the next layer was IPv4 or ARP.


Day 4: Network Layer (Layer 3)

-Goal: Extract logical addressing and routing data.

-Tasks: Unpacked the IPv4 Header. Extracted Source/Destination IP addresses.

-Outcome: Analyzed Time-to-Live (TTL) values and identified the inner protocol (TCP/UDP/ICMP).


Day 5: Transport Layer (Layer 4)

-Goal: Identify the specific applications generating traffic.

-Tasks: Decoded TCP and UDP headers to extract Source and Destination Port numbers.

-Outcome: Successfully distinguished between HTTPS (443), DNS (53), and HTTP (80) traffic.


Day 6: Deep Packet Inspection (DPI)

-Goal: Visualize the "actual" data inside the packet.

-Tasks: Built a custom Hex-Dump Engine.

-Outcome: Created a side-by-side view of Hexadecimal values and their printable ASCII equivalents (ASCII filtering).


Day 7: Professional Persistence & Filtering

-Goal: Make the tool industry-compatible.

-Tasks: Implemented BPF (Berkeley Packet Filter) support and PcapDumper integration.

-Outcome: Enabled saving captures to .pcap files for forensic analysis in Wireshark.



🛠️ Technical Features

1. Multi-Layer Dissection

L2: MAC address extraction and EtherType identification.

L3: IP address parsing and unsigned integer TTL conversion.

L4: TCP/UDP port mapping and protocol identification.


2. Forensic Visualization

The tool includes a custom Hex-Dump Engine that mimics the Wireshark interface, showing side-by-side Hexadecimal values and printable ASCII characters for payload inspection.


3. Industry Compatibility

BPF Filtering: Supports kernel-level optimization (e.g., tcp port 443).

PCAP Logging: Exports raw data into standard .pcap files.


🧠 Challenges & Solutions

-Signed Byte Issue: Java's signed byte type caused TTL values to appear negative. I resolved this using Byte.toUnsignedInt() to ensure a 0–255 range.

-Native Interop: Configured Pcap4j via JNA to communicate with native C drivers (Npcap on Windows).

-Interactive Selection: Built a dynamic selector to handle multiple network adapters (Wi-Fi 6, Virtual VMnet, Loopback).


🖥️ Getting Started

Prerequisites

-Java 21 or higher.

-Maven for dependency management.

-Npcap (Windows) or libpcap (Linux/Mac) installed in WinPcap compatibility mode.


Installation & Execution

-Clone the repository.

-Run mvn clean install to download dependencies.

-Execute the sniffer with Administrative/Sudo privileges:

-mvn exec:java -Dexec.mainClass="com.example.LiveSniffer"


Choose your active interface and enter a filter (e.g., udp).

🔮 Future Scope

-ARP Spoofing Detection: Automated alerts for Man-in-the-Middle attacks.

-Traffic Graphing: Visualizing bandwidth consumption per IP in real-time.

-Encrypted Traffic Analysis: Identifying patterns in TLS handshakes.


Created as a comprehensive study of network security and systems programming.