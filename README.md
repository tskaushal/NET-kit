NetKit: Professional Network Diagnostics CLI

NetKit is a comprehensive "Swiss Army Knife" for network engineers and developers. Written in Go, it provides a high-performance, concurrent suite of tools for scanning, monitoring, and geolocating network targets directly from your terminal.
🚀 Key Features

    Concurrent Port Scanner: High-speed TCP port scanning using a configurable thread pool (semaphore pattern).

    Service Monitor: Real-time uptime tracking with visual indicators (🟢/🔴) and response time analytics.

    Advanced Ping: Detailed packet statistics including jitter (min/max/avg) and loss percentage.

    IP Geolocation: Integrated lookup for IP addresses including ISP data, coordinates, and distance calculations.

    Bulk Processing: Support for batch Geolocation processing from text files with built-in rate limiting.

    Result Export: Save diagnostics and scans directly to JSON for further analysis.

🛠️ Installation

    Clone the repository:
    Bash

    git clone https://github.com/yourusername/netkit.git
    cd netkit

    Install dependencies:
    Bash

    go mod tidy

    Build the binary:
    Bash

    go build -o netkit main.go

📖 Usage Guide
1. Port Scanning

Scan a range of ports on a target host.
Bash

./netkit scan google.com --start 1 --end 1000 --threads 200 --output results.json

2. Service Monitoring

Monitor a specific service for a set duration to check for stability.
Bash

./netkit monitor 127.0.0.1:8080 --duration 120

3. IP Geolocation

Find where an IP is located. It even calculates the distance from Hyderabad!
Bash

./netkit geo 8.8.8.8 --verbose

4. Advanced Ping

Perform a sequence of pings to check latency and packet loss.
Bash

./netkit ping 1.1.1.1 --count 10 --interval 2
