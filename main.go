package main

import (
	"encoding/json"
	"fmt"
	"io"
	"log"
	"math"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/spf13/cobra"
)

type NetworkStats struct {
	Host         string    `json:"host"`
	Port         int       `json:"port"`
	Status       string    `json:"status"`
	ResponseTime int64     `json:"response_time_ms"`
	Timestamp    time.Time `json:"timestamp"`
}

type ScanResult struct {
	Target    string         `json:"target"`
	OpenPorts []int          `json:"open_ports"`
	Stats     []NetworkStats `json:"detailed_stats"`
	Duration  time.Duration  `json:"scan_duration"`
}

type LocationInfo struct {
	IP          string  `json:"ip"`
	Country     string  `json:"country"`
	CountryCode string  `json:"country_code"`
	Region      string  `json:"region"`
	City        string  `json:"city"`
	Latitude    float64 `json:"latitude"`
	Longitude   float64 `json:"longitude"`
	ISP         string  `json:"isp"`
	Timezone    string  `json:"timezone"`
	Source      string  `json:"source"`
}

type GeoIPResponse struct {
	Status      string  `json:"status"`
	Country     string  `json:"country"`
	CountryCode string  `json:"countryCode"`
	Region      string  `json:"region"`
	RegionName  string  `json:"regionName"`
	City        string  `json:"city"`
	Zip         string  `json:"zip"`
	Lat         float64 `json:"lat"`
	Lon         float64 `json:"lon"`
	Timezone    string  `json:"timezone"`
	ISP         string  `json:"isp"`
	Org         string  `json:"org"`
	AS          string  `json:"as"`
	Query       string  `json:"query"`
}

var rootCmd = &cobra.Command{
	Use:   "netkit",
	Short: "Network Swiss Army Knife - Professional network diagnostics tool",
	Long:  `A comprehensive CLI tool for network scanning, monitoring, and diagnostics`,
}

var scanCmd = &cobra.Command{
	Use:   "scan [host]",
	Short: "Scan ports on target host",
	Args:  cobra.ExactArgs(1),
	Run: func(cmd *cobra.Command, args []string) {
		target := args[0]
		startPort, _ := cmd.Flags().GetInt("start")
		endPort, _ := cmd.Flags().GetInt("end")
		threads, _ := cmd.Flags().GetInt("threads")
		output, _ := cmd.Flags().GetString("output")

		fmt.Printf("🔍 Scanning %s (ports %d-%d) with %d threads...\n",
			target, startPort, endPort, threads)

		result := portScan(target, startPort, endPort, threads)

		if output != "" {
			saveResults(result, output)
			fmt.Printf("📁 Results saved to %s\n", output)
		}

		displayScanResults(result)
	},
}

var pingCmd = &cobra.Command{
	Use:   "ping [host]",
	Short: "Advanced ping with statistics",
	Args:  cobra.ExactArgs(1),
	Run: func(cmd *cobra.Command, args []string) {
		target := args[0]
		count, _ := cmd.Flags().GetInt("count")
		interval, _ := cmd.Flags().GetInt("interval")

		fmt.Printf("🏓 Pinging %s (%d packets, %ds interval)...\n",
			target, count, interval)

		advancedPing(target, count, interval)
	},
}

var monitorCmd = &cobra.Command{
	Use:   "monitor [host:port]",
	Short: "Monitor service availability",
	Args:  cobra.ExactArgs(1),
	Run: func(cmd *cobra.Command, args []string) {
		target := args[0]
		duration, _ := cmd.Flags().GetInt("duration")

		fmt.Printf("📊 Monitoring %s for %d seconds...\n", target, duration)
		monitorService(target, duration)
	},
}

var traceCmd = &cobra.Command{
	Use:   "trace [host]",
	Short: "Trace network route to host",
	Args:  cobra.ExactArgs(1),
	Run: func(cmd *cobra.Command, args []string) {
		target := args[0]
		fmt.Printf("🛣️  Tracing route to %s...\n", target)
		traceRoute(target)
	},
}

var geoCmd = &cobra.Command{
	Use:   "geo [ip]",
	Short: "Get geolocation information for IP address",
	Args:  cobra.ExactArgs(1),
	Run: func(cmd *cobra.Command, args []string) {
		ip := args[0]
		verbose, _ := cmd.Flags().GetBool("verbose")
		source, _ := cmd.Flags().GetString("source")
		output, _ := cmd.Flags().GetString("output")

		fmt.Printf("🌍 Looking up geolocation for %s...\n", ip)

		var location LocationInfo
		var err error

		switch source {
		case "free":
			location, err = getLocationFromFreeAPI(ip)
		case "ipapi":
			location, err = getLocationFromIPAPI(ip)
		default:
			location, err = getLocationFromFreeAPI(ip)
		}

		if err != nil {
			fmt.Printf("❌ Error: %v\n", err)
			return
		}

		displayLocationInfo(location, verbose)

		if output != "" {
			saveLocationResults(location, output)
			fmt.Printf("📁 Results saved to %s\n", output)
		}
	},
}

var bulkGeoCmd = &cobra.Command{
	Use:   "bulk-geo [file]",
	Short: "Get geolocation for multiple IPs from file",
	Args:  cobra.ExactArgs(1),
	Run: func(cmd *cobra.Command, args []string) {
		filename := args[0]
		output, _ := cmd.Flags().GetString("output")
		delay, _ := cmd.Flags().GetInt("delay")

		fmt.Printf("📋 Processing IP addresses from %s...\n", filename)

		ips, err := readIPsFromFile(filename)
		if err != nil {
			fmt.Printf("❌ Error reading file: %v\n", err)
			return
		}

		var results []LocationInfo
		for i, ip := range ips {
			fmt.Printf("Processing %d/%d: %s", i+1, len(ips), ip)

			location, err := getLocationFromFreeAPI(strings.TrimSpace(ip))
			if err != nil {
				fmt.Printf(" ❌ Failed\n")
				continue
			}

			results = append(results, location)
			fmt.Printf(" ✅ %s, %s\n", location.City, location.Country)

			// Rate limiting - be nice to free APIs
			if delay > 0 && i < len(ips)-1 {
				time.Sleep(time.Duration(delay) * time.Millisecond)
			}
		}

		if output != "" {
			data, _ := json.MarshalIndent(results, "", "  ")
			os.WriteFile(output, data, 0644)
			fmt.Printf("📁 Results saved to %s\n", output)
		}
	},
}

func portScan(host string, startPort, endPort, threads int) ScanResult {
	start := time.Now()
	var wg sync.WaitGroup
	var mutex sync.Mutex

	result := ScanResult{
		Target:    host,
		OpenPorts: []int{},
		Stats:     []NetworkStats{},
	}

	semaphore := make(chan struct{}, threads)

	for port := startPort; port <= endPort; port++ {
		wg.Add(1)
		go func(p int) {
			defer wg.Done()
			semaphore <- struct{}{}
			defer func() { <-semaphore }()

			scanStart := time.Now()
			conn, err := net.DialTimeout("tcp", fmt.Sprintf("%s:%d", host, p), 2*time.Second)
			scanDuration := time.Since(scanStart).Milliseconds()

			stat := NetworkStats{
				Host:         host,
				Port:         p,
				ResponseTime: scanDuration,
				Timestamp:    time.Now(),
			}

			mutex.Lock()
			if err == nil {
				conn.Close()
				result.OpenPorts = append(result.OpenPorts, p)
				stat.Status = "open"
				fmt.Printf("✅ Port %d: OPEN (%dms)\n", p, scanDuration)
			} else {
				stat.Status = "closed"
			}
			result.Stats = append(result.Stats, stat)
			mutex.Unlock()
		}(port)
	}

	wg.Wait()
	result.Duration = time.Since(start)
	return result
}

func advancedPing(host string, count, interval int) {
	var totalTime int64
	var successCount int
	var minTime, maxTime int64 = 9999, 0

	fmt.Printf("PING %s:\n", host)
	fmt.Println("─────────────────────────────────────")

	for i := 0; i < count; i++ {
		start := time.Now()
		conn, err := net.DialTimeout("tcp", host+":80", 3*time.Second)
		duration := time.Since(start).Milliseconds()

		if err == nil {
			conn.Close()
			successCount++
			totalTime += duration
			if duration < minTime {
				minTime = duration
			}
			if duration > maxTime {
				maxTime = duration
			}
			fmt.Printf("✅ Ping %d: %dms\n", i+1, duration)
		} else {
			fmt.Printf("❌ Ping %d: Request timeout\n", i+1)
		}

		if i < count-1 {
			time.Sleep(time.Duration(interval) * time.Second)
		}
	}

	fmt.Println("─────────────────────────────────────")
	fmt.Printf("📈 Statistics:\n")
	fmt.Printf("   Packets sent: %d, Received: %d, Lost: %d (%.1f%% loss)\n",
		count, successCount, count-successCount,
		float64(count-successCount)/float64(count)*100)

	if successCount > 0 {
		avgTime := totalTime / int64(successCount)
		fmt.Printf("   Min: %dms, Max: %dms, Avg: %dms\n", minTime, maxTime, avgTime)
	}
}

func monitorService(target string, duration int) {
	parts := strings.Split(target, ":")
	if len(parts) != 2 {
		fmt.Println("❌ Invalid target format. Use host:port")
		return
	}

	host, portStr := parts[0], parts[1]
	port, err := strconv.Atoi(portStr)
	if err != nil {
		fmt.Println("❌ Invalid port number")
		return
	}

	var upCount, downCount int
	var responseTimes []int64

	endTime := time.Now().Add(time.Duration(duration) * time.Second)

	fmt.Printf("Service: %s | Status: ", target)

	for time.Now().Before(endTime) {
		start := time.Now()
		conn, err := net.DialTimeout("tcp", fmt.Sprintf("%s:%d", host, port), 2*time.Second)
		responseTime := time.Since(start).Milliseconds()

		if err == nil {
			conn.Close()
			upCount++
			responseTimes = append(responseTimes, responseTime)
			fmt.Print("🟢")
		} else {
			downCount++
			fmt.Print("🔴")
		}

		time.Sleep(1 * time.Second)
	}

	totalChecks := upCount + downCount
	uptime := float64(upCount) / float64(totalChecks) * 100

	fmt.Printf("\n\n📊 Monitoring Summary:\n")
	fmt.Printf("   Total checks: %d\n", totalChecks)
	fmt.Printf("   Uptime: %.2f%% (%d/%d)\n", uptime, upCount, totalChecks)
	fmt.Printf("   Downtime: %.2f%% (%d/%d)\n", 100-uptime, downCount, totalChecks)

	if len(responseTimes) > 0 {
		var total int64
		for _, rt := range responseTimes {
			total += rt
		}
		avgResponse := total / int64(len(responseTimes))
		fmt.Printf("   Avg response time: %dms\n", avgResponse)
	}
}

func traceRoute(host string) {
	// Simplified traceroute using TCP connect with increasing timeouts
	fmt.Printf("Traceroute to %s:\n", host)
	fmt.Println("─────────────────────────────────────")

	for i := 1; i <= 10; i++ {
		start := time.Now()
		timeout := time.Duration(i*500) * time.Millisecond

		conn, err := net.DialTimeout("tcp", host+":80", timeout)
		duration := time.Since(start)

		if err == nil {
			conn.Close()
			fmt.Printf("%2d. %s (%v)\n", i, host, duration)
			break
		} else {
			fmt.Printf("%2d. * * * (timeout)\n", i)
		}
	}
}

// Free API approach (no API key needed)
func getLocationFromFreeAPI(ip string) (LocationInfo, error) {
	// Using ip-api.com free service
	url := fmt.Sprintf("http://ip-api.com/json/%s?fields=status,message,continent,continentCode,country,countryCode,region,regionName,city,district,zip,lat,lon,timezone,offset,currency,isp,org,as,asname,reverse,mobile,proxy,hosting,query", ip)

	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Get(url)
	if err != nil {
		return LocationInfo{}, fmt.Errorf("failed to make request: %v", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return LocationInfo{}, fmt.Errorf("failed to read response: %v", err)
	}

	var geoResp GeoIPResponse
	if err := json.Unmarshal(body, &geoResp); err != nil {
		return LocationInfo{}, fmt.Errorf("failed to parse response: %v", err)
	}

	if geoResp.Status != "success" {
		return LocationInfo{}, fmt.Errorf("API error: invalid IP or rate limited")
	}

	return LocationInfo{
		IP:          geoResp.Query,
		Country:     geoResp.Country,
		CountryCode: geoResp.CountryCode,
		Region:      geoResp.RegionName,
		City:        geoResp.City,
		Latitude:    geoResp.Lat,
		Longitude:   geoResp.Lon,
		ISP:         geoResp.ISP,
		Timezone:    geoResp.Timezone,
		Source:      "ip-api.com",
	}, nil
}

// Alternative API with more features
func getLocationFromIPAPI(ip string) (LocationInfo, error) {
	// Using ipapi.co free tier
	url := fmt.Sprintf("https://ipapi.co/%s/json/", ip)

	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Get(url)
	if err != nil {
		return LocationInfo{}, fmt.Errorf("failed to make request: %v", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return LocationInfo{}, fmt.Errorf("failed to read response: %v", err)
	}

	var result map[string]interface{}
	if err := json.Unmarshal(body, &result); err != nil {
		return LocationInfo{}, fmt.Errorf("failed to parse response: %v", err)
	}

	return LocationInfo{
		IP:          getString(result, "ip"),
		Country:     getString(result, "country_name"),
		CountryCode: getString(result, "country_code"),
		Region:      getString(result, "region"),
		City:        getString(result, "city"),
		Latitude:    getFloat(result, "latitude"),
		Longitude:   getFloat(result, "longitude"),
		ISP:         getString(result, "org"),
		Timezone:    getString(result, "timezone"),
		Source:      "ipapi.co",
	}, nil
}

// Helper functions for type conversion
func getString(m map[string]interface{}, key string) string {
	if val, ok := m[key]; ok && val != nil {
		if str, ok := val.(string); ok {
			return str
		}
	}
	return ""
}

func getFloat(m map[string]interface{}, key string) float64 {
	if val, ok := m[key]; ok && val != nil {
		if f, ok := val.(float64); ok {
			return f
		}
	}
	return 0.0
}

func displayLocationInfo(location LocationInfo, verbose bool) {
	fmt.Printf("\n🎯 Geolocation Results:\n")
	fmt.Println("─────────────────────────────────────")
	fmt.Printf("🌐 IP Address: %s\n", location.IP)
	fmt.Printf("🏳️  Country: %s (%s)\n", location.Country, location.CountryCode)
	fmt.Printf("🏙️  City: %s, %s\n", location.City, location.Region)
	fmt.Printf("📍 Coordinates: %.4f, %.4f\n", location.Latitude, location.Longitude)
	fmt.Printf("🌐 ISP: %s\n", location.ISP)
	fmt.Printf("🕐 Timezone: %s\n", location.Timezone)
	fmt.Printf("📊 Data Source: %s\n", location.Source)

	if verbose {
		fmt.Printf("\n🔗 Useful Links:\n")
		fmt.Printf("   Google Maps: https://maps.google.com/?q=%.4f,%.4f\n",
			location.Latitude, location.Longitude)
		fmt.Printf("   IP Info: https://whatismyipaddress.com/ip/%s\n", location.IP)
	}

	// Show distance from your location (Hyderabad)
	hyderabadLat, hyderabadLon := 17.3850, 78.4867
	distance := calculateDistance(location.Latitude, location.Longitude,
		hyderabadLat, hyderabadLon)
	fmt.Printf("📏 Distance from Hyderabad: %.0f km\n", distance)
}

// Calculate distance between two coordinates using Haversine formula
func calculateDistance(lat1, lon1, lat2, lon2 float64) float64 {
	const R = 6371 // Earth's radius in kilometers

	lat1Rad := lat1 * (math.Pi / 180)
	lon1Rad := lon1 * (math.Pi / 180)
	lat2Rad := lat2 * (math.Pi / 180)
	lon2Rad := lon2 * (math.Pi / 180)

	dlat := lat2Rad - lat1Rad
	dlon := lon2Rad - lon1Rad

	a := math.Sin(dlat/2)*math.Sin(dlat/2) +
		math.Cos(lat1Rad)*math.Cos(lat2Rad)*math.Sin(dlon/2)*math.Sin(dlon/2)
	c := 2 * math.Atan2(math.Sqrt(a), math.Sqrt(1-a))

	return R * c
}

func saveLocationResults(location LocationInfo, filename string) {
	data, err := json.MarshalIndent(location, "", "  ")
	if err != nil {
		log.Printf("Error marshaling location results: %v", err)
		return
	}

	err = os.WriteFile(filename, data, 0644)
	if err != nil {
		log.Printf("Error saving location results: %v", err)
	}
}

func readIPsFromFile(filename string) ([]string, error) {
	data, err := os.ReadFile(filename)
	if err != nil {
		return nil, err
	}

	lines := strings.Split(string(data), "\n")
	var ips []string

	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line != "" && !strings.HasPrefix(line, "#") {
			ips = append(ips, line)
		}
	}

	return ips, nil
}

func displayScanResults(result ScanResult) {
	fmt.Printf("\n🎯 Scan Results for %s:\n", result.Target)
	fmt.Println("─────────────────────────────────────")
	fmt.Printf("⏱️  Scan duration: %v\n", result.Duration)
	fmt.Printf("🔓 Open ports found: %d\n", len(result.OpenPorts))

	if len(result.OpenPorts) > 0 {
		fmt.Printf("📋 Open ports: %v\n", result.OpenPorts)

		// Show top 5 fastest responding ports
		fmt.Printf("\n⚡ Fastest responding ports:\n")
		for i, stat := range result.Stats {
			if stat.Status == "open" && i < 5 {
				fmt.Printf("   Port %d: %dms\n", stat.Port, stat.ResponseTime)
			}
		}
	}
}

func saveResults(result ScanResult, filename string) {
	data, err := json.MarshalIndent(result, "", "  ")
	if err != nil {
		log.Printf("Error marshaling results: %v", err)
		return
	}

	err = os.WriteFile(filename, data, 0644)
	if err != nil {
		log.Printf("Error saving results: %v", err)
	}
}

func init() {
	// Scan command flags
	scanCmd.Flags().Int("start", 1, "Start port")
	scanCmd.Flags().Int("end", 1000, "End port")
	scanCmd.Flags().Int("threads", 100, "Number of threads")
	scanCmd.Flags().String("output", "", "Output file for results (JSON)")

	// Ping command flags
	pingCmd.Flags().Int("count", 4, "Number of pings")
	pingCmd.Flags().Int("interval", 1, "Interval between pings (seconds)")

	// Monitor command flags
	monitorCmd.Flags().Int("duration", 60, "Monitoring duration (seconds)")

	// Geo command flags
	geoCmd.Flags().Bool("verbose", false, "Show additional information")
	geoCmd.Flags().String("source", "free", "Data source (free, ipapi)")
	geoCmd.Flags().String("output", "", "Output file for results (JSON)")

	// Bulk geo command flags
	bulkGeoCmd.Flags().String("output", "", "Output file for results (JSON)")
	bulkGeoCmd.Flags().Int("delay", 1000, "Delay between requests (ms)")

	// Add commands to root
	rootCmd.AddCommand(scanCmd)
	rootCmd.AddCommand(pingCmd)
	rootCmd.AddCommand(monitorCmd)
	rootCmd.AddCommand(traceCmd)
	rootCmd.AddCommand(geoCmd)
	rootCmd.AddCommand(bulkGeoCmd)
}

func main() {
	if err := rootCmd.Execute(); err != nil {
		fmt.Println(err)
		os.Exit(1)
	}
}
