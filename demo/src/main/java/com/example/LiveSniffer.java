package com.example;

import java.util.List;
import java.util.Scanner;

import org.pcap4j.core.BpfProgram.BpfCompileMode;
import org.pcap4j.core.PcapDumper;
import org.pcap4j.core.PcapHandle;
import org.pcap4j.core.PcapNetworkInterface;
import org.pcap4j.core.PcapNetworkInterface.PromiscuousMode;
import org.pcap4j.core.Pcaps;
import org.pcap4j.packet.IpV4Packet;
import org.pcap4j.packet.Packet;
import org.pcap4j.packet.TcpPacket;
import org.pcap4j.packet.UdpPacket;

public class LiveSniffer {

    public static void main(String[] args) throws Exception {
        List<PcapNetworkInterface> allDevs = Pcaps.findAllDevs();
        if (allDevs == null || allDevs.isEmpty()) {
            System.out.println("No interfaces found.");
            return;
        }

        System.out.println("\n--- Available Network Interfaces ---");
        for (int i = 0; i < allDevs.size(); i++) {
            PcapNetworkInterface dev = allDevs.get(i);
            System.out.println("[" + i + "] " + dev.getName() + " (" + dev.getDescription() + ")");
        }

        Scanner scanner = new Scanner(System.in);
        System.out.print("\nEnter interface number: ");
        int choice = scanner.nextInt();
        scanner.nextLine(); // Consume newline

        PcapNetworkInterface nif = allDevs.get(choice);
        
        // DAY 7 FEATURE: Filtering
        System.out.print("\nEnter BPF Filter (e.g., 'tcp port 443', 'udp', or leave empty for all): ");
        String filter = scanner.nextLine();

        System.out.println("\n--- Day 7: Filtering & PCAP Logging ---");
        System.out.println("Sniffing on: " + nif.getDescription());

        int snapshotLength = 65536;
        int readTimeout = 10;
        
        try (PcapHandle handle = nif.openLive(snapshotLength, PromiscuousMode.PROMISCUOUS, readTimeout)) {
            
            // Apply filter if provided
            if (filter != null && !filter.isEmpty()) {
                handle.setFilter(filter, BpfCompileMode.OPTIMIZE);
                System.out.println("Filter applied: " + filter);
            }

            // DAY 7 FEATURE: Pcap Dumper (Saving to file)
            String dumpFile = "captured_traffic.pcap";
            PcapDumper dumper = handle.dumpOpen(dumpFile);
            System.out.println("Saving packets to: " + dumpFile);

            int packetCount = 0;
            int maxPackets = 20; 
            
            System.out.println("Listening... (Will capture " + maxPackets + " packets)");

            while (packetCount < maxPackets) {
                Packet packet = handle.getNextPacket();
                if (packet != null) {
                    packetCount++;
                    
                    // Save to file
                    dumper.dump(packet, handle.getTimestamp());

                    System.out.println("\n" + "=".repeat(60));
                    System.out.println("[Packet #" + packetCount + " | Size: " + packet.length() + " bytes]");

                    // Summary Logic
                    if (packet.contains(IpV4Packet.class)) {
                        IpV4Packet ip = packet.get(IpV4Packet.class);
                        String transport = "OTHER";
                        int srcP = 0, dstP = 0;

                        if (packet.contains(TcpPacket.class)) {
                            TcpPacket tcp = packet.get(TcpPacket.class);
                            transport = "TCP";
                            srcP = tcp.getHeader().getSrcPort().valueAsInt();
                            dstP = tcp.getHeader().getDstPort().valueAsInt();
                        } else if (packet.contains(UdpPacket.class)) {
                            UdpPacket udp = packet.get(UdpPacket.class);
                            transport = "UDP";
                            srcP = udp.getHeader().getSrcPort().valueAsInt();
                            dstP = udp.getHeader().getDstPort().valueAsInt();
                        }

                        System.out.println(String.format(" Path: %s:%d -> %s:%d (%s)", 
                            ip.getHeader().getSrcAddr().getHostAddress(), srcP,
                            ip.getHeader().getDstAddr().getHostAddress(), dstP, transport));
                    }

                    // Hex Dump Logic
                    displayHexDump(packet.getRawData());
                }
            }
            dumper.close();
            System.out.println("\n" + "=".repeat(60));
            System.out.println("Success! Captured data saved to " + dumpFile);
            System.out.println("You can now open this file in Wireshark.");
        }
        scanner.close();
    }

    private static void displayHexDump(byte[] data) {
        int limit = Math.min(data.length, 64); // Reduced for cleaner Day 7 output
        for (int i = 0; i < limit; i += 16) {
            System.out.print(String.format("%04X  ", i));
            for (int j = 0; j < 16; j++) {
                if (i + j < limit) System.out.print(String.format("%02X ", data[i + j]));
                else System.out.print("   ");
            }
            System.out.print(" | ");
            for (int j = 0; j < 16; j++) {
                if (i + j < limit) {
                    byte b = data[i + j];
                    System.out.print((b >= 32 && b <= 126) ? (char) b : ".");
                }
            }
            System.out.println();
        }
    }
}