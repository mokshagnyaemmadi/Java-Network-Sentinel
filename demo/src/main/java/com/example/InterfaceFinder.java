package com.example;

import org.pcap4j.core.PcapNetworkInterface;
import org.pcap4j.core.Pcaps;
import java.util.List;

public class InterfaceFinder {
    public static void main(String[] args) throws Exception {
        // Retrieve the list of all network interfaces
        List<PcapNetworkInterface> allDevs = Pcaps.findAllDevs();
        
        System.out.println("Available Network Interfaces:");
        for (PcapNetworkInterface dev : allDevs) {
            System.out.println("Name: " + dev.getName() + " | Description: " + dev.getDescription());
        }
    }
}
