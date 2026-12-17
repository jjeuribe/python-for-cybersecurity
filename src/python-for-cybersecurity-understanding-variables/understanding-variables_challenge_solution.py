# Network configuration
NETWORK_TIMEOUT = 5
MAX_RETRIES = 3

# Network target information
target_hostname = "web-server-01"
target_ip_address = "192.168.56.101"
target_os = "Linux"
primary_service = "HTTPS"
target_port = 443
connection_encrypted = True

# Display network reconnaissance profile
print("=== Network Recon Target ===")
print()
print("Hostname:", target_hostname)
print("IP Address:", target_ip_address)
print("Operating System:", target_os)
print("Primary Service:", primary_service)
print("Port:", target_port)
print("Encrypted:", connection_encrypted)
print("Timeout:", NETWORK_TIMEOUT)
print("Maximum Retries:", MAX_RETRIES)
