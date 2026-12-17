# Horizontal separators
TOTAL_WIDTH = 45
DIVIDER = "=" * TOTAL_WIDTH

# Header formatting
DASHBOARD_HEADER_TITLE = "NETWORK RECON PROFILE"
right_edge = (TOTAL_WIDTH - len(DASHBOARD_HEADER_TITLE)) // 2

# Collect target information
print("[*] Collecting target information...")

print()
target_hostname = input("Enter hostname: ")
target_ip_address = input("Enter IP address: ")
target_os = input("Enter operating system: ")
primary_service = input("Enter primary service: ")
target_port = int(input("Enter port: "))
connection_encrypted = input("Is the connection encrypted? ")

print()
print("[+] Target profile created")

# Display network reconnaissance profile
print()
print(DIVIDER)
print(" " * right_edge, DASHBOARD_HEADER_TITLE, sep="")
print(DIVIDER)

print()
print("Hostname:", target_hostname)
print("IP Address:", target_ip_address)
print("Operating System:", target_os)
print("Primary Service:", primary_service)
print("Port:", target_port)
print("Encrypted:", connection_encrypted)

print()
print(DIVIDER)
