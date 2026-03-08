# 🛠️ NetKit
### Professional Network Diagnostics CLI

**NetKit** is a comprehensive "Swiss Army Knife" for network engineers and developers. Written in **Go**, it provides a high-performance, concurrent suite of tools for scanning, monitoring, and geolocating network targets directly from your terminal.

---

### 🚀 Key Features

* **Concurrent Port Scanner:** High-speed TCP port scanning using a configurable thread pool (semaphore pattern).
* **Service Monitor:** Real-time uptime tracking with visual indicators (🟢/🔴) and response time analytics.
* **Advanced Ping:** Detailed packet statistics including jitter (min/max/avg) and loss percentage.
* **IP Geolocation:** Integrated lookup for IP addresses including ISP data, coordinates, and distance from **Hyderabad**.
* **Bulk Processing:** Support for batch Geolocation processing from text files with built-in rate limiting.
* **Result Export:** Save diagnostics and scans directly to JSON for further analysis.

---

### 📥 Installation

```bash
# Clone the repository
git clone [https://github.com/yourusername/netkit.git](https://github.com/yourusername/netkit.git)
cd netkit

# Install dependencies
go mod tidy

# Build the binary
go build -o netkit main.go
