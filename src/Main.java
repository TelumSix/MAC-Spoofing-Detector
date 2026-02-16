import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.net.InetAddress;
import java.net.NetworkInterface;
import java.util.*;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public class Main {
    private static final Map<String, String> macToIpMap = new HashMap<>();
    private static final Map<String, Set<String>> ipToMacMap = new HashMap<>();
    private static final Map<String, String> vendorPrefixes = new HashMap<>();
    
    static {
        // Common MAC vendor prefixes (OUI - first 3 octets)
        vendorPrefixes.put("00:50:56", "VMware");
        vendorPrefixes.put("00:0C:29", "VMware");
        vendorPrefixes.put("00:05:69", "VMware");
        vendorPrefixes.put("00:1C:14", "VMware");
        vendorPrefixes.put("08:00:27", "VirtualBox");
        vendorPrefixes.put("00:15:5D", "Microsoft Hyper-V");
        vendorPrefixes.put("00:16:3E", "Xen");
        vendorPrefixes.put("00:1A:A0", "Dell");
        vendorPrefixes.put("00:1B:21", "HP");
        vendorPrefixes.put("00:50:F2", "Microsoft");
        vendorPrefixes.put("00:03:FF", "Microsoft");
    }

    public static void main(String[] args) {
        System.out.println("=== MAC Spoofing Detector ===\n");
        
        try {
            // Step 1: Scan local network interfaces
            System.out.println("[1] Scanning local network interfaces...");
            scanLocalInterfaces();
            
            // Step 2: Scan ARP cache
            System.out.println("\n[2] Scanning ARP cache...");
            scanArpCache();
            
            // Step 3: Analyze for spoofing indicators
            System.out.println("\n[3] Analyzing for MAC spoofing indicators...");
            detectSpoofing();
            
            System.out.println("\n=== Scan Complete ===");
            
        } catch (Exception e) {
            System.err.println("Error during MAC spoofing detection: " + e.getMessage());
            e.printStackTrace();
        }
    }
    
    private static void scanLocalInterfaces() throws Exception {
        Enumeration<NetworkInterface> interfaces = NetworkInterface.getNetworkInterfaces();
        
        while (interfaces.hasMoreElements()) {
            NetworkInterface ni = interfaces.nextElement();
            
            if (ni.isUp() && !ni.isLoopback()) {
                byte[] mac = ni.getHardwareAddress();
                
                if (mac != null) {
                    String macAddress = formatMacAddress(mac);
                    
                    Enumeration<InetAddress> addresses = ni.getInetAddresses();
                    while (addresses.hasMoreElements()) {
                        InetAddress addr = addresses.nextElement();
                        if (addr.getAddress().length == 4) { // IPv4 only
                            String ip = addr.getHostAddress();
                            System.out.println("  Interface: " + ni.getDisplayName());
                            System.out.println("    IP: " + ip);
                            System.out.println("    MAC: " + macAddress);
                            
                            // Check if locally administered
                            if (isLocallyAdministered(mac)) {
                                System.out.println("    WARNING: Locally administered MAC (possible spoofing)");
                            }
                            
                            // Check vendor
                            String vendor = getVendor(macAddress);
                            if (vendor != null) {
                                System.out.println("    Vendor: " + vendor);
                            }
                            
                            macToIpMap.put(macAddress, ip);
                            ipToMacMap.computeIfAbsent(ip, k -> new HashSet<>()).add(macAddress);
                        }
                    }
                }
            }
        }
    }
    
    private static void scanArpCache() throws Exception {
        String os = System.getProperty("os.name").toLowerCase();
        String command;
        
        if (os.contains("win")) {
            command = "arp -a";
        } else if (os.contains("nix") || os.contains("nux") || os.contains("mac")) {
            command = "arp -n";
        } else {
            System.out.println("  Unsupported OS for ARP scanning");
            return;
        }
        
    Process process;
    if (os.contains("win")) {
        process = Runtime.getRuntime().exec(new String[]{"cmd", "/c", command});
    } else {
        process = Runtime.getRuntime().exec(new String[]{"sh", "-c", command});
    }
    
    BufferedReader reader = new BufferedReader(new InputStreamReader(process.getInputStream()));
    String line;
    Pattern pattern = Pattern.compile("(\\d+\\.\\d+\\.\\d+\\.\\d+)\\s+([0-9a-fA-F]{2}[:-][0-9a-fA-F]{2}[:-][0-9a-fA-F]{2}[:-][0-9a-fA-F]{2}[:-][0-9a-fA-F]{2}[:-][0-9a-fA-F]{2})");
    
    int count = 0;
    while ((line = reader.readLine()) != null) {
            Matcher matcher = pattern.matcher(line);
            if (matcher.find()) {
                String ip = matcher.group(1);
                String mac = matcher.group(2).toUpperCase().replace('-', ':');
                
                System.out.println("  IP: " + ip + " -> MAC: " + mac);
                
                // Track associations
                if (macToIpMap.containsKey(mac) && !macToIpMap.get(mac).equals(ip)) {
                    System.out.println("    ALERT: MAC " + mac + " associated with multiple IPs!");
                }
                
                macToIpMap.put(mac, ip);
                ipToMacMap.computeIfAbsent(ip, k -> new HashSet<>()).add(mac);
                
                count++;
            }
        }
        
        process.waitFor();
        System.out.println("  Total ARP entries found: " + count);
        if (count == 0) {
            System.out.println("  No ARP entries found.");
        }
        reader.close();
    }
    
    private static void detectSpoofing() {
        
        // Check for duplicate MACs with different IPs
        System.out.println("\n  Checking for MAC address conflicts...");
        Map<String, List<String>> macDuplicates = new HashMap<>();
        for (Map.Entry<String, String> entry : macToIpMap.entrySet()) {
            String mac = entry.getKey();
            String ip = entry.getValue();
            // Exclude broadcast MAC address
            if (!mac.equals("FF:FF:FF:FF:FF:FF")) {
                macDuplicates.computeIfAbsent(mac, k -> new ArrayList<>()).add(ip);
            }
        }
        
        boolean macConflictFound = false;
        for (Map.Entry<String, List<String>> entry : macDuplicates.entrySet()) {
            if (entry.getValue().size() > 1) {
                System.out.println("  SPOOFING DETECTED: MAC " + entry.getKey() + 
                                   " is associated with multiple IPs: " + entry.getValue());
                macConflictFound = true;
            }
        }
        if (!macConflictFound) {
            System.out.println("  No MAC address conflicts detected.");
        }
        
        // Check for IPs with multiple MACs
        System.out.println("\n  Checking for IP address conflicts...");
        boolean ipConflictFound = false;
        for (Map.Entry<String, Set<String>> entry : ipToMacMap.entrySet()) {
            if (entry.getValue().size() > 1) {
                System.out.println("  SPOOFING DETECTED: IP " + entry.getKey() + 
                                   " is associated with multiple MACs: " + entry.getValue());
                ipConflictFound = true;
            }
        }
        if (!ipConflictFound) {
            System.out.println("  No IP address conflicts detected.");
        }
        
        // Check for suspicious MAC patterns
        System.out.println("\n  Checking for suspicious MAC patterns...");
        boolean suspiciousPatternFound = false;
        for (String mac : macToIpMap.keySet()) {
            // Check for sequential patterns (e.g., 00:00:00:00:00:01)
            if (mac.matches("00:00:00:00:00:[0-9A-F]{2}")) {
                System.out.println("  SUSPICIOUS: MAC " + mac + " follows a sequential pattern");
                suspiciousPatternFound = true;
            }
            
            // Check for common spoofing patterns (all same digits)
            if (mac.matches("(([0-9A-F])\\2:)\\{5\\}([0-9A-F])\\3") || 
                mac.equals("00:00:00:00:00:00")) {
                System.out.println("  SUSPICIOUS: MAC " + mac + " has unusual pattern");
                suspiciousPatternFound = true;
            }
        }
        if (!suspiciousPatternFound) {
            System.out.println("  No suspicious MAC patterns detected.");
        }
    }
    
    private static String formatMacAddress(byte[] mac) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < mac.length; i++) {
            sb.append(String.format("%02X", mac[i]));
            if (i < mac.length - 1) {
                sb.append(":");
            }
        }
        return sb.toString();
    }
    
    private static boolean isLocallyAdministered(byte[] mac) {
        // Check if the second least significant bit of the first octet is set
        return (mac[0] & 0x02) != 0;
    }
    
    private static String getVendor(String mac) {
        String prefix = mac.substring(0, 8); // First 3 octets
        return vendorPrefixes.get(prefix);
    }
}